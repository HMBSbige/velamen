use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, File};
use std::io::{Read, Seek};
use std::ops::Range;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, ensure};
use velamen_format::{DIGEST_LEN, Hasher, Index};
use velamen_pack::PackageInfo;
use velamen_pe::{
    DirectoryIndex, DllCharacteristics, FileCharacteristics, FileHeader, PeFile, PeHeaders,
    Structure,
};

use super::product::{Product, read_at};
use crate::hex;
use crate::samples::entry::{Entry, Expectations, Run};
use crate::samples::walk;

#[derive(Debug, Default)]
pub(super) struct Pairing {
    pub(super) problems: Vec<String>,
    /// The package's directories by their paths in it; empty when it could not be read.
    pub(super) directories: BTreeSet<String>,
}

/// Without a placed package, the entries are not compared.
pub(super) fn pair<R: Read + Seek>(
    entry: &Entry,
    expectations: &dyn Expectations,
    product: &mut Product<R>,
    package: Option<&PackageInfo>,
    name: &OsStr,
    run: &Run,
) -> Result<Pairing> {
    let exe = run.dir.join(entry.exe);
    ensure!(
        exe.is_file(),
        "missing sample {}; build it with `{}`",
        exe.display(),
        entry.build_command(run.arch, run.dotnet())
    );
    let mut problems = Vec::new();
    if name != entry.exe {
        problems.push(format!(
            "named {}, not {} like the deployment's EXE",
            name.display(),
            entry.exe
        ));
    }
    if let Err(error) = expectations.check_files(run) {
        problems.push(format!("deployment: {error:#}"));
    }
    let deployment = deployment_items(&run.dir, entry.exe, |path| run.is_module(path))?;
    let modules: Vec<&str> = deployment
        .iter()
        .filter(|(_, item)| matches!(item, Item::File { module: true, .. }))
        .map(|(path, _)| path.as_str())
        .collect();
    if let Err(error) = check_entry(product, &exe, &modules) {
        problems.push(format!("entry: {error:#}"));
    }
    for module in entry.module_paths(run) {
        if !deployment.contains_key(&module) {
            problems.push(format!("deployment: no {module}"));
        }
    }
    let mut directories = BTreeSet::new();
    if let Some(package) = package {
        match package_items(product, package) {
            Ok(package) => {
                compare_items(&deployment, &package, &mut problems);
                directories.extend(
                    package
                        .into_iter()
                        .filter(|(_, item)| *item == Item::Directory)
                        .map(|(path, _)| path),
                );
            }
            Err(error) => problems.push(format!("package: {error:#}")),
        }
    }
    Ok(Pairing {
        problems,
        directories,
    })
}

/// From the end of the EXE's PE headers, which the packer changes, up to its end or its
/// certificate table, which the packer drops, the entry holds the EXE's bytes at the same
/// offsets, except what the packer rewrites in place: `GuardCFFunctionTable` and
/// `GuardCFFunctionCount` of an EXE that sets `GUARD_CF`, the first slot of its TLS callback
/// array, which the runtime's preloader takes after the descriptor saved what it held, and for
/// an EXE that imports any of the package modules in `modules`, its import descriptors and the
/// IAT slots of those imports.
fn check_entry<R: Read + Seek>(
    product: &mut Product<R>,
    exe: &Path,
    modules: &[&str],
) -> Result<()> {
    let mut file = File::open(exe).with_context(|| format!("opening {}", exe.display()))?;
    let len = file.metadata()?.len();
    let mut nt = Vec::new();
    let pe = PeHeaders::read_from(len, &mut nt, |offset, buf| {
        read_at(&mut file, len, offset, buf)
    })?
    .context("the deployment's EXE")?;
    let start = u64::from(pe.optional_header().size_of_headers);
    let end = pe
        .directory(DirectoryIndex::Security)
        .map_or(len, |certificates| u64::from(certificates.virtual_address));
    ensure!(
        start < end && end <= len,
        "the deployment's EXE has no data after its headers"
    );
    // Both lie in the mapped image; an appended bundle or certificate table is not needed.
    let mut image = vec![0; pe.end_of_image_data()];
    read_at(&mut file, len, 0, &mut image)?;
    let image = PeFile::parse(&image).context("the deployment's EXE")?;
    let mut fields = cfg_fields(&image)?;
    let first = first_tls_slot(&image)?;
    fields.extend(first.as_ref().map(|(slot, _)| slot.clone()));
    fields.extend(redirected_imports(&image, modules)?);
    fields.sort_by_key(|field| field.start);
    ensure!(
        matches_except(product, &mut file, start..end, &fields)?,
        "not the deployment's EXE: the bytes after its PE headers differ"
    );
    if let Some((slot, callback)) = first
        && !product.matches(&mut file, slot)?
    {
        let saved = product.descriptor()?.tls_callback;
        ensure!(
            saved == callback,
            "not the deployment's EXE: its first TLS callback slot holds RVA {callback:#x}, \
             the product's descriptor saved {saved:#x}"
        );
    }
    Ok(())
}

/// Empty for an entry without `GUARD_CF`, which the packer leaves unchanged.
fn cfg_fields(image: &PeFile<'_>) -> Result<Vec<Range<u64>>> {
    if !image
        .optional_header()
        .dll_characteristics
        .contains(DllCharacteristics::GUARD_CF)
    {
        return Ok(Vec::new());
    }
    let config = image
        .load_config()
        .context("the deployment's EXE")?
        .context("the deployment's EXE sets GUARD_CF but has no load configuration")?;
    let directory = image
        .directory(DirectoryIndex::LoadConfig)
        .context("the deployment's EXE has no load configuration directory")?;
    let base = image
        .rva_to_offset(directory.virtual_address)
        .context("the deployment's load configuration has no file data")?;
    let mut fields = Vec::with_capacity(2);
    for field in [
        config.guard_cf_function_table_field(),
        config.guard_cf_function_count_field(),
    ] {
        let field =
            field.context("the deployment's load configuration does not cover the CFG fields")?;
        let start = base
            .checked_add(field.start)
            .context("the deployment's CFG field offset overflows")?;
        let end = base
            .checked_add(field.end)
            .context("the deployment's CFG field offset overflows")?;
        fields.push(u64::try_from(start)?..u64::try_from(end)?);
    }
    Ok(fields)
}

/// The file range the loader maps the first slot of the entry's TLS callback array from and the
/// RVA of the callback it holds, zero for an empty array; `None` without an array or where the
/// loader maps no file data for the slot, which the packer then leaves alone.
fn first_tls_slot(image: &PeFile<'_>) -> Result<Option<(Range<u64>, u32)>> {
    let Some(tls) = image.tls().context("the deployment's TLS directory")? else {
        return Ok(None);
    };
    let Some(start) = image.va_to_rva(tls.address_of_callbacks).and_then(|rva| {
        image
            .loaded_from(rva, 8, Structure::TlsDirectory)
            .ok()
            .flatten()
    }) else {
        return Ok(None);
    };
    let callback = match tls
        .callbacks()
        .context("the deployment's TLS callbacks")?
        .next()
    {
        Some(va) => {
            let va = va.context("the deployment's TLS callbacks")?;
            image
                .va_to_rva(va)
                .with_context(|| format!("the deployment's first TLS callback {va:#x}"))?
        }
        None => 0,
    };
    Ok(Some((start..start + 8, callback)))
}

/// What the packer's import redirection rewrites in place; empty for an entry that imports
/// none of `modules`.
fn redirected_imports(image: &PeFile<'_>, modules: &[&str]) -> Result<Vec<Range<u64>>> {
    let file_range = |rva: u32, len: u32| -> Result<Range<u64>> {
        let start = image
            .rva_to_offset(rva)
            .with_context(|| format!("the deployment's RVA {rva:#x} has no file data"))?;
        let start = u64::try_from(start)?;
        Ok(start..start + u64::from(len))
    };
    let mut fields = Vec::new();
    for descriptor in image.imports().context("the deployment's imports")? {
        let descriptor = descriptor.context("the deployment's imports")?;
        let name = descriptor.name.to_bytes();
        if !modules
            .iter()
            .any(|module| module.as_bytes().eq_ignore_ascii_case(name))
        {
            continue;
        }
        for import in descriptor.entries().context("the deployment's imports")? {
            let import = import.context("the deployment's imports")?;
            fields.push(file_range(import.iat_rva, 8)?);
        }
    }
    if !fields.is_empty() {
        let directory = image
            .directory(DirectoryIndex::Import)
            .context("the deployment's EXE has no import directory")?;
        fields.push(file_range(directory.virtual_address, directory.size)?);
    }
    Ok(fields)
}

/// `fields` may differ; they are in ascending order and may lie outside `range`.
fn matches_except(
    product: &mut Product<impl Read + Seek>,
    other: &mut (impl Read + Seek),
    range: Range<u64>,
    fields: &[Range<u64>],
) -> Result<bool> {
    let mut compared = range.start;
    for field in fields {
        let start = field.start.max(range.start);
        let end = field.end.min(range.end);
        if end <= start {
            continue;
        }
        if !product.matches(other, compared..start)? {
            return Ok(false);
        }
        compared = compared.max(end);
    }
    Ok(compared >= range.end || product.matches(other, compared..range.end)?)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Item {
    Directory,
    File {
        len: u64,
        /// A package module; for a deployment, a DLL its process can load
        /// ([`Run::is_module`]).
        module: bool,
        /// A managed assembly the packer stores with `IMAGE_FILE_DLL` set; `digest` is of
        /// the stored bytes.
        dll_flag_added: bool,
        digest: [u8; DIGEST_LEN],
    },
}

impl fmt::Display for Item {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Directory => f.write_str("a directory"),
            Self::File {
                len,
                module,
                dll_flag_added,
                digest,
            } => {
                let kind = if *module {
                    "a package module"
                } else {
                    "a file"
                };
                let flag = if *dll_flag_added {
                    " with IMAGE_FILE_DLL added"
                } else {
                    ""
                };
                write!(f, "{kind} of {len} bytes{flag}, digest {}", hex(digest))
            }
        }
    }
}

/// Keyed by Windows path relative to `root`. Files are opened by the path's components, so
/// this works on any host.
fn deployment_items(
    root: &Path,
    exe: &str,
    is_module: impl Fn(&str) -> bool,
) -> Result<BTreeMap<String, Item>> {
    let mut entries = Vec::new();
    walk(root, root, &mut entries)?;
    entries
        .into_iter()
        .filter(|(path, _)| path != exe)
        .map(|(path, len)| {
            let item = match len {
                None => Item::Directory,
                Some(len) => {
                    let file = root.join(path.split('\\').collect::<PathBuf>());
                    let module = is_module(&path);
                    let flagged = if module { dll_flag_added(&file)? } else { None };
                    Item::File {
                        len,
                        module,
                        dll_flag_added: flagged.is_some(),
                        digest: match flagged {
                            Some(digest) => digest,
                            None => file_digest(&file)?,
                        },
                    }
                }
            };
            Ok((path, item))
        })
        .collect()
}

/// For a managed assembly without `IMAGE_FILE_DLL`, the digest of its bytes with the flag
/// set, as the packer stores it.
fn dll_flag_added(path: &Path) -> Result<Option<[u8; DIGEST_LEN]>> {
    let mut bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let Ok(pe) = PeFile::parse(&bytes) else {
        return Ok(None);
    };
    let characteristics = pe.file_header().characteristics;
    if pe.cli_header().ok().flatten().is_none()
        || characteristics.contains(FileCharacteristics::DLL)
    {
        return Ok(None);
    }
    // `Characteristics` ends the file header.
    let offset = pe.header_offsets().file_header + FileHeader::SIZE - 2;
    let value = (characteristics.0 | FileCharacteristics::DLL.0).to_le_bytes();
    bytes
        .get_mut(offset..offset + 2)
        .context("the file header lies outside the file")?
        .copy_from_slice(&value);
    Ok(Some(Hasher::new().update(&bytes).finalize()))
}

fn file_digest(path: &Path) -> Result<[u8; DIGEST_LEN]> {
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    Ok(Hasher::new()
        .update_reader(file)
        .with_context(|| format!("reading {}", path.display()))?
        .finalize())
}

fn package_items<R: Read + Seek>(
    product: &mut Product<R>,
    package: &PackageInfo,
) -> Result<BTreeMap<String, Item>> {
    let index = product.package_index(package)?;
    Index::parse(&index)?
        .entries()
        .map(|entry| {
            let path = String::from_utf16(&entry.path()).context("a path is not Unicode")?;
            let item = match entry.digest() {
                Some(digest) => Item::File {
                    len: entry.size(),
                    module: entry.is_module(),
                    dll_flag_added: entry.dll_flag_added(),
                    digest,
                },
                None => Item::Directory,
            };
            Ok((path, item))
        })
        .collect()
}

/// Paths compare as spelled.
fn compare_items(
    deployment: &BTreeMap<String, Item>,
    package: &BTreeMap<String, Item>,
    problems: &mut Vec<String>,
) {
    for (path, item) in deployment {
        match package.get(path) {
            None => problems.push(format!("{path}: in the deployment, not in the package")),
            Some(entry) if entry != item => problems.push(format!(
                "{path}: the deployment has {item}, the package {entry}"
            )),
            Some(_) => {}
        }
    }
    for path in package
        .keys()
        .filter(|path| !deployment.contains_key(*path))
    {
        problems.push(format!("{path}: in the package, not in the deployment"));
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::io::Cursor;

    use velamen_format::MAX_FILE_LEN;
    use velamen_pe::{DirectoryIndex, PeFile};
    use velamen_testkit::Scratch;

    use super::{Item, check_entry, compare_items, deployment_items, package_items};
    use crate::samples::candidate::fixture::{Virtual, guarded, packed, with_tls};
    use crate::samples::candidate::product::Product;

    #[test]
    fn package_entries_pair_with_the_deployment_as_spelled() {
        let file = |len, module, byte| Item::File {
            len,
            module,
            dll_flag_added: false,
            digest: [byte; 32],
        };
        let deployment = BTreeMap::from([
            ("plugin.dll".to_owned(), file(10, true, 1)),
            ("data".to_owned(), Item::Directory),
            (r"data\空目录".to_owned(), Item::Directory),
            (r"data\数据.txt".to_owned(), file(5, false, 2)),
        ]);
        let problems = |package: &BTreeMap<String, Item>| {
            let mut problems = Vec::new();
            compare_items(&deployment, package, &mut problems);
            problems
        };
        assert_eq!(problems(&deployment), Vec::<String>::new());

        let changes = [
            ("plugin.dll", Some(file(10, false, 1))),
            ("plugin.dll", Some(file(10, true, 3))),
            ("plugin.dll", Some(file(11, true, 1))),
            (r"data\空目录", Some(file(0, false, 0))),
            (r"data\数据.txt", None),
        ];
        for (path, item) in changes {
            let mut package = deployment.clone();
            match item {
                Some(item) => package.insert(path.to_owned(), item),
                None => package.remove(path),
            };
            let problems = problems(&package);
            assert_eq!(problems.len(), 1, "{problems:?}");
            assert!(
                problems[0].starts_with(&format!("{path}: ")),
                "{problems:?}"
            );
        }

        let mut package = deployment.clone();
        let module = package.remove("plugin.dll").unwrap();
        package.insert("Plugin.dll".to_owned(), module);
        assert_eq!(
            problems(&package),
            [
                "plugin.dll: in the deployment, not in the package",
                "Plugin.dll: in the package, not in the deployment",
            ]
        );
    }

    #[test]
    fn a_product_pairs_by_range() {
        let scratch = Scratch::new("candidate");
        let (app, bytes) = packed(&scratch);
        let package = velamen_pack::inspect(&bytes, "Driver.exe").unwrap().package;
        let len = MAX_FILE_LEN - 1;
        let mut file = Virtual::new(bytes.clone(), len);
        let mut product = Product::new(&mut file, len).unwrap();
        let exe = app.join("Driver.exe");
        check_entry(&mut product, &exe, &[]).unwrap();
        let deployment = deployment_items(&app, "Driver.exe", |path| path == "plugin.dll").unwrap();
        let mut problems = Vec::new();
        let package = package_items(&mut product, &package).unwrap();
        compare_items(&deployment, &package, &mut problems);
        assert_eq!(problems, Vec::<String>::new());
        assert_eq!(package.len(), 3);
        assert!(
            file.read < 2 * bytes.len() as u64,
            "{} bytes read of a {}-byte product",
            file.read,
            bytes.len()
        );
    }

    #[test]
    fn a_copied_cfg_table_may_change_only_the_cfg_fields() {
        let scratch = Scratch::new("candidate");
        let (app, bytes) = guarded(&scratch);
        let exe = app.join("Driver.exe");
        let entry = |bytes: Vec<u8>| {
            let len = bytes.len() as u64;
            check_entry(
                &mut Product::new(Cursor::new(bytes), len).unwrap(),
                &exe,
                &[],
            )
        };
        entry(bytes.clone()).unwrap();

        let original = fs::read(&exe).unwrap();
        let pe = PeFile::parse(&original).unwrap();
        let config = pe.load_config().unwrap().unwrap();
        let directory = pe.directory(DirectoryIndex::LoadConfig).unwrap();
        let base = pe.rva_to_offset(directory.virtual_address).unwrap();
        let fields = [
            config.guard_cf_function_table_field().unwrap(),
            config.guard_cf_function_count_field().unwrap(),
        ];
        // The fixture's product must point the entry at its own copy of the CFG function table,
        // which the comparison has to allow.
        assert!(
            fields.iter().any(|field| {
                let range = base + field.start..base + field.end;
                bytes[range.clone()] != original[range]
            }),
            "the product does not rewrite a CFG field"
        );

        for field in fields {
            let mut product = bytes.clone();
            product[base + field.start] ^= 1;
            entry(product).unwrap();
        }

        // A byte in the same load configuration, outside the two fields, may not differ.
        let mut product = bytes.clone();
        product[base] ^= 1;
        let error = entry(product).unwrap_err().to_string();
        assert!(error.contains("not the deployment's EXE"), "{error}");

        // Nor may a byte of the original section elsewhere.
        let start = usize::try_from(pe.optional_header().size_of_headers).unwrap();
        let mut product = bytes;
        product[start] ^= 1;
        let error = entry(product).unwrap_err().to_string();
        assert!(error.contains("not the deployment's EXE"), "{error}");
    }

    #[test]
    fn the_first_tls_slot_pairs_by_the_callback_the_descriptor_saved() {
        let scratch = Scratch::new("candidate");
        // The loader also maps the section's file data past its virtual size, up to a page.
        for virtual_size in [0x50, 0x40] {
            let dir = scratch.join(format!("{virtual_size:x}"));
            let (app, bytes, slot) = with_tls(&dir, 0x1000, virtual_size);
            let exe = app.join("Driver.exe");
            let entry = || {
                let len = bytes.len() as u64;
                check_entry(
                    &mut Product::new(Cursor::new(bytes.clone()), len).unwrap(),
                    &exe,
                    &[],
                )
            };
            let original = fs::read(&exe).unwrap();
            // The fixture must exercise the slot the preloader takes.
            assert_ne!(bytes[slot..slot + 8], original[slot..slot + 8]);
            entry().unwrap();

            // An EXE that differs only in its first TLS callback is another EXE.
            let mut other = original;
            other[slot] ^= 0x10;
            fs::write(&exe, other).unwrap();
            let error = entry().unwrap_err().to_string();
            assert!(error.contains("not the deployment's EXE"), "{error}");
        }
    }

    #[test]
    fn the_entry_is_the_deployments_exe_after_its_headers() {
        let scratch = Scratch::new("candidate");
        let (app, bytes) = packed(&scratch);
        let exe = app.join("Driver.exe");
        let len = fs::read(&exe).unwrap().len();
        let entry = |bytes: Vec<u8>| {
            let len = bytes.len() as u64;
            check_entry(
                &mut Product::new(Cursor::new(bytes), len).unwrap(),
                &exe,
                &[],
            )
        };

        let mut product = bytes.clone();
        product[0x100] ^= 1;
        entry(product).unwrap();

        // The original section is not part of the headers: one byte there may not differ.
        let start = usize::try_from(
            PeFile::parse(&bytes)
                .unwrap()
                .optional_header()
                .size_of_headers,
        )
        .unwrap();
        let mut product = bytes.clone();
        product[start] ^= 1;
        let error = entry(product).unwrap_err().to_string();
        assert!(error.contains("not the deployment's EXE"), "{error}");

        let mut product = bytes.clone();
        product[len - 1] ^= 1;
        let error = entry(product).unwrap_err().to_string();
        assert!(error.contains("not the deployment's EXE"), "{error}");
        let error = entry(bytes[..len - 1].to_vec()).unwrap_err().to_string();
        assert!(error.contains("not the deployment's EXE"), "{error}");
    }
}
