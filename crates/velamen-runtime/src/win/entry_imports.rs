//! The packer points the IAT slot of every package import of the entry EXE at a trampoline
//! in `.vlmn` that jumps through a `.vlmnd` slot, which starts as a fail thunk. This module
//! decodes `.vlmnt` and, before the original entry point runs, writes what Windows bound for
//! the import in the [`BindingImage`](velamen_product::BindingImage) into the IAT slot, which
//! the entry's code reads as it reads one Windows bound, a data import's included, and into the
//! `.vlmnd` slot, for a trampoline address taken before.

use std::error::Error;
use std::ffi::c_void;
use std::fmt;
use std::io;
use std::slice;

use velamen_product::{ExtensionError, ExtensionSections, ImportExtension, RedirectedImport};
use windows_sys::Wdk::System::SystemServices::PAGE_SIZE;
use windows_sys::Win32::System::Memory::{PAGE_READWRITE, VirtualProtect};

use super::entry_image::{HeadersError, mapped_headers};
use super::hook::memory::PAGE_LEN;

#[derive(Debug)]
pub(crate) struct ParsedImports {
    image_base: *const u8,
    imports: Vec<RedirectedImport>,
}

// SAFETY: `image_base` is the base of an image mapped for the rest of the process, which any
// thread may write the slots of as `fill` does.
unsafe impl Send for ParsedImports {}

impl ParsedImports {
    /// `Ok(None)`: the entry imports no package module.
    ///
    /// # Safety
    ///
    /// `base` must be the base of an image the loader mapped in this process.
    pub(crate) unsafe fn parse(base: *const u8) -> Result<Option<Self>, ImportSectionError> {
        // SAFETY: the caller guarantees a loaded image base.
        let headers = unsafe { mapped_headers(base) }?;
        let Some(sections) = ExtensionSections::find(&headers) else {
            return Ok(None);
        };
        let start = sections.metadata.virtual_address;
        let len = sections.metadata.file_backed_size();
        if start
            .checked_add(len)
            .is_none_or(|end| end > sections.size_of_image)
        {
            return Err(ImportSectionError::OutOfImage);
        }
        // SAFETY: the loader mapped the section's extent, and the file-backed part of it
        // lies inside `SizeOfImage`.
        let section =
            unsafe { slice::from_raw_parts(base.wrapping_add(start as usize), len as usize) };
        let extension = ImportExtension::parse(sections, section)?;
        let imports = extension.imports().collect::<Result<_, _>>()?;
        Ok(Some(Self {
            image_base: base,
            imports,
        }))
    }

    #[must_use]
    pub(crate) fn imports(&self) -> &[RedirectedImport] {
        &self.imports
    }

    /// Copies the address Windows bound for each import in the binding image at `binding`,
    /// read from the IAT slot at the RVA `slots` gives for it, into the import's IAT slot and
    /// resolved slot.
    ///
    /// # Safety
    ///
    /// `binding` must be the base of a loaded image with an IAT slot at each RVA of `slots`.
    pub(crate) unsafe fn fill(&self, binding: *const u8, slots: &[u32]) -> Result<(), FillError> {
        let mut writes = Vec::with_capacity(2 * self.imports.len());
        for (import, &slot) in self.imports.iter().zip(slots) {
            // SAFETY: the caller guarantees an IAT slot there.
            let address = unsafe {
                binding
                    .wrapping_add(slot as usize)
                    .cast::<*const c_void>()
                    .read_unaligned()
            };
            writes.push((import.iat_rva, address));
            writes.push((import.resolved_slot_rva, address));
        }
        writes.sort_unstable_by_key(|&(rva, _)| rva);
        // One protection change per page. The decoder accepts only 8-byte aligned slots, so
        // none spans two pages.
        for page in writes.chunk_by(|a, b| a.0 / PAGE_SIZE == b.0 / PAGE_SIZE) {
            self.write_page(page)?;
        }
        Ok(())
    }

    /// Writes each `(rva, value)` slot of `writes`, which lie on one page.
    fn write_page(&self, writes: &[(u32, *const c_void)]) -> Result<(), FillError> {
        let Some(&(first, _)) = writes.first() else {
            return Ok(());
        };
        let rva = first - first % PAGE_SIZE;
        let page = self
            .image_base
            .wrapping_add(rva as usize)
            .cast_mut()
            .cast::<c_void>();
        let failed = |error| FillError { rva, error };
        let mut previous = 0;
        // SAFETY: the decoder accepted every slot only inside `SizeOfImage`, so the page is part
        // of the loaded entry image; `previous` is writable.
        if unsafe { VirtualProtect(page, PAGE_LEN, PAGE_READWRITE, &raw mut previous) } == 0 {
            return Err(failed(io::Error::last_os_error()));
        }
        for &(slot, value) in writes {
            let slot = self
                .image_base
                .wrapping_add(slot as usize)
                .cast_mut()
                .cast::<c_void>();
            // SAFETY: the page is writable now and the slot is 8-byte aligned.
            unsafe { slot.cast::<*const c_void>().write(value) };
        }
        let mut restored = 0;
        // SAFETY: the same committed page is still addressable, and `restored` is writable.
        if unsafe { VirtualProtect(page, PAGE_LEN, previous, &raw mut restored) } == 0 {
            return Err(failed(io::Error::last_os_error()));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ImportSectionError {
    Headers(HeadersError),
    /// `.vlmnt` leaves the image.
    OutOfImage,
    Extension(ExtensionError),
}

impl From<HeadersError> for ImportSectionError {
    fn from(error: HeadersError) -> Self {
        Self::Headers(error)
    }
}

impl From<ExtensionError> for ImportSectionError {
    fn from(error: ExtensionError) -> Self {
        Self::Extension(error)
    }
}

impl fmt::Display for ImportSectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Headers(error) => error.fmt(f),
            Self::OutOfImage => f.write_str(".vlmnt leaves the entry image"),
            Self::Extension(error) => error.fmt(f),
        }
    }
}

impl Error for ImportSectionError {}

/// Writing the slots on the entry's page at `rva` failed.
#[derive(Debug)]
pub(crate) struct FillError {
    rva: u32,
    error: io::Error,
}

impl fmt::Display for FillError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "writing the entry's import slots on its page at RVA {:#x} failed: {}",
            self.rva, self.error
        )
    }
}

impl Error for FillError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.error)
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::CStr;
    use std::fs;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::ptr;

    use velamen_pe::{ExportTarget, PeFile};
    use velamen_product::{
        EXTENSION_HEADER_LEN, EntryProblem, ExtensionHeader, IMPORT_ENTRY_LEN,
        IMPORT_METADATA_SECTION, ImportEntry, NameProblem, RESOLVED_SLOTS_SECTION,
    };
    use velamen_testkit::package::{dir, module, write_package};
    use velamen_testkit::pe::{AMD64, ExportDef, Image, Pe, Section};
    use velamen_testkit::{Scratch, virtual_root};
    use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE};
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LoadLibraryW, SetDllDirectoryW,
    };
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, MEMORY_BASIC_INFORMATION, PAGE_READONLY,
        PAGE_READWRITE, VirtualAlloc, VirtualFree, VirtualProtect, VirtualQuery,
    };
    use windows_sys::Win32::System::ProcessStatus::{K32EnumProcessModules, K32GetModuleBaseNameW};
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    use super::*;
    use crate::file_service::FileService;
    use crate::win::hook::Module;
    use crate::win::module_service::{ModuleService, ProcSymbol};
    use crate::win::outcome::Outcome;
    use crate::{PackageFile, Region, open_backing};

    const VLMNT_RVA: u32 = 0x1000;
    const VLMND_RVA: u32 = 0x2000;
    const IMAGE_SIZE: u32 = 0x3000;
    const VLMNT_SIZE: u32 = 0x1000;
    const VLMND_SIZE: u32 = 0x1000;

    extern "system" fn fail_thunk() -> i32 {
        0
    }

    extern "system" fn first_target() -> i32 {
        11
    }

    extern "system" fn second_target() -> i32 {
        22
    }

    struct MappedImage {
        base: *mut u8,
        size: usize,
    }

    impl MappedImage {
        fn new() -> Self {
            // SAFETY: the test owns the returned range until `Drop` releases it.
            let base = unsafe {
                VirtualAlloc(
                    ptr::null(),
                    IMAGE_SIZE as usize,
                    MEM_RESERVE | MEM_COMMIT,
                    PAGE_READWRITE,
                )
            }
            .cast::<u8>();
            assert!(!base.is_null(), "VirtualAlloc failed");
            Self {
                base,
                size: IMAGE_SIZE as usize,
            }
        }

        fn base(&self) -> *const u8 {
            self.base
        }

        fn bytes(&self) -> &[u8] {
            // SAFETY: the range is committed for its whole length.
            unsafe { slice::from_raw_parts(self.base, self.size) }
        }

        fn bytes_mut(&mut self) -> &mut [u8] {
            // SAFETY: the range is committed and writable for its whole length.
            unsafe { slice::from_raw_parts_mut(self.base, self.size) }
        }

        fn vlmnt(&mut self) -> &mut [u8] {
            let start = VLMNT_RVA as usize;
            &mut self.bytes_mut()[start..start + VLMNT_SIZE as usize]
        }

        fn slot(&self, rva: u32) -> usize {
            let at = rva as usize;
            usize::from_le_bytes(
                *self.bytes()[at..]
                    .first_chunk()
                    .expect("an eight-byte slot"),
            )
        }

        fn set_slot(&mut self, rva: u32, value: usize) {
            let at = rva as usize;
            self.bytes_mut()[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }

        /// The IAT's page and `.vlmnd`.
        fn protect_slots_read_only(&self) {
            for (rva, len) in [(0, 0x1000), (VLMND_RVA, VLMND_SIZE as usize)] {
                let mut old = 0;
                // SAFETY: the range is part of this committed allocation.
                let ok = unsafe {
                    VirtualProtect(
                        self.base.wrapping_add(rva as usize).cast(),
                        len,
                        PAGE_READONLY,
                        &raw mut old,
                    )
                };
                assert_ne!(ok, 0, "VirtualProtect to read-only failed");
            }
        }

        fn protection(&self, rva: u32) -> u32 {
            let mut info = MEMORY_BASIC_INFORMATION::default();
            // SAFETY: `info` is writable and the address is in this allocation.
            let written = unsafe {
                VirtualQuery(
                    self.base.wrapping_add(rva as usize).cast(),
                    &raw mut info,
                    size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            assert_ne!(written, 0, "VirtualQuery failed");
            info.Protect
        }
    }

    impl Drop for MappedImage {
        fn drop(&mut self) {
            // SAFETY: the range came from the `VirtualAlloc` in `new` and is released once.
            unsafe { VirtualFree(self.base.cast(), 0, MEM_RELEASE) };
        }
    }

    #[derive(Clone, Copy)]
    enum SymbolSpec<'a> {
        Name(&'a str),
        Hinted(&'a str, u16),
        Ordinal(u16),
    }

    struct Spec<'a> {
        module: &'a str,
        symbol: SymbolSpec<'a>,
        resolved: u32,
        iat: u32,
    }

    fn spec<'a>(module: &'a str, symbol: SymbolSpec<'a>, index: u32) -> Spec<'a> {
        Spec {
            module,
            symbol,
            resolved: VLMND_RVA + 0x10 * index,
            iat: 0x800 + 8 * index,
        }
    }

    fn valid_image(specs: &[Spec<'_>]) -> MappedImage {
        let mut image = MappedImage::new();
        let section = build_vlmnt(specs);
        image.vlmnt().copy_from_slice(&section);
        // In a product the IAT slot holds the address of a trampoline to the resolved slot.
        for spec in specs {
            image.set_slot(spec.iat, fail_thunk as *const () as usize);
            image.set_slot(spec.resolved, fail_thunk as *const () as usize);
        }
        write_headers(&mut image);
        image
    }

    fn build_vlmnt(specs: &[Spec<'_>]) -> Vec<u8> {
        let mut section = vec![0u8; VLMNT_SIZE as usize];
        let entries_at = 0x40;
        let names_at = entries_at + IMPORT_ENTRY_LEN as usize * specs.len();
        let names_at = names_at.next_multiple_of(2);
        let mut names = Vec::new();
        for (index, spec) in specs.iter().enumerate() {
            let module_offset = names.len();
            push_utf16(&mut names, spec.module);
            let (name, ordinal, hint) = match spec.symbol {
                SymbolSpec::Name(name) => (Some(name), 0, 0),
                SymbolSpec::Hinted(name, hint) => (Some(name), 0, hint),
                SymbolSpec::Ordinal(ordinal) => (None, ordinal, 0),
            };
            let symbol_rva = name.map_or(0, |name| {
                let offset = names.len();
                push_utf16(&mut names, name);
                VLMNT_RVA + u32::try_from(names_at + offset).unwrap()
            });
            let entry = ImportEntry {
                iat_rva: spec.iat,
                resolved_slot_rva: spec.resolved,
                module_name_rva: VLMNT_RVA + u32::try_from(names_at + module_offset).unwrap(),
                symbol_name_rva: symbol_rva,
                ordinal,
                hint,
            };
            let at = entries_at + IMPORT_ENTRY_LEN as usize * index;
            section[at..at + IMPORT_ENTRY_LEN as usize].copy_from_slice(&entry.encode());
        }
        section[names_at..names_at + names.len()].copy_from_slice(&names);
        let header = ExtensionHeader {
            imports: u32::try_from(specs.len()).unwrap(),
            entries: VLMNT_RVA + u32::try_from(entries_at).unwrap(),
            names: VLMNT_RVA + u32::try_from(names_at).unwrap(),
            tls: 0,
            reloc: 0,
            reloc_size: 0,
        };
        section[..EXTENSION_HEADER_LEN as usize].copy_from_slice(&header.encode());
        section
    }

    fn write_headers(image: &mut MappedImage) {
        let headers = headers();
        let len = headers.section_table_end();
        image.bytes_mut()[..len].copy_from_slice(&headers.build()[..len]);
    }

    /// The sections have no file data.
    fn headers() -> Image {
        Image::new(AMD64)
            .with_section(
                Section::new(IMPORT_METADATA_SECTION, VLMNT_RVA, Vec::new())
                    .virtual_size(VLMNT_SIZE)
                    .raw(0, VLMNT_SIZE)
                    .characteristics(0x4000_0000),
            )
            .with_section(
                Section::new(RESOLVED_SLOTS_SECTION, VLMND_RVA, Vec::new())
                    .virtual_size(VLMND_SIZE)
                    .raw(0, VLMND_SIZE)
                    .characteristics(0xC000_0000),
            )
    }

    fn push_utf16(out: &mut Vec<u8>, text: &str) {
        for unit in text.encode_utf16().chain([0]) {
            out.extend_from_slice(&unit.to_le_bytes());
        }
    }

    fn parse(image: &MappedImage) -> Result<Option<ParsedImports>, ImportSectionError> {
        // SAFETY: the test owns a committed image whose headers describe its sections.
        unsafe { ParsedImports::parse(image.base()) }
    }

    #[test]
    fn an_image_without_vlmnt_is_skipped() {
        let mut image = valid_image(&[spec("provider.dll", SymbolSpec::Name("answer"), 0)]);
        let table = headers().section_table_offset();
        image.bytes_mut()[table..table + 8].copy_from_slice(b".vlmx\0\0\0");
        assert!(parse(&image).expect("the image parses").is_none());
    }

    /// Where the first entry of [`build_vlmnt`] keeps its module name's RVA.
    const MODULE_NAME_RVA: usize = 0x48;

    #[test]
    fn a_malformed_entry_is_reported() {
        let mut image = valid_image(&[spec("provider.dll", SymbolSpec::Name("answer"), 0)]);
        image.vlmnt()[MODULE_NAME_RVA..MODULE_NAME_RVA + 4]
            .copy_from_slice(&(VLMNT_RVA + VLMNT_SIZE).to_le_bytes());
        assert_eq!(
            parse(&image).expect_err("the module name leaves the section"),
            ImportSectionError::Extension(ExtensionError::Entry {
                index: 0,
                problem: EntryProblem::ModuleName(NameProblem::OutOfBounds),
            })
        );
    }

    #[test]
    fn fill_copies_each_bound_address_and_restores_a_read_only_page() {
        let image = valid_image(&[
            spec("provider.dll", SymbolSpec::Name("answer"), 0),
            spec("provider.dll", SymbolSpec::Ordinal(7), 1),
        ]);
        image.protect_slots_read_only();
        let parsed = parse(&image)
            .expect("the table parses")
            .expect("the extension exists");
        let bound = [
            ptr::null(),
            second_target as *const (),
            first_target as *const (),
        ];
        // SAFETY: `bound` holds a slot at each of the offsets given.
        unsafe { parsed.fill(bound.as_ptr().cast(), &[16, 8]) }.expect("the slots fill");
        for (index, target) in [
            (0, first_target as *const ()),
            (1, second_target as *const ()),
        ] {
            assert_eq!(image.slot(0x800 + 8 * index), target as usize);
            assert_eq!(image.slot(VLMND_RVA + 0x10 * index), target as usize);
        }
        assert_eq!(image.protection(0x800), PAGE_READONLY);
        assert_eq!(image.protection(VLMND_RVA), PAGE_READONLY);
    }

    fn build_provider(scratch: &Scratch) -> PathBuf {
        const SOURCE: &str = r#"
#[unsafe(no_mangle)]
pub extern "system" fn answer() -> i32 { 42 }

#[unsafe(no_mangle)]
pub extern "system" fn ordinal_answer() -> i32 { 7 }

#[unsafe(no_mangle)]
pub static value: i32 = 42;
"#;
        let source = scratch.write("provider.rs", SOURCE.as_bytes());
        let def = scratch.write(
            "provider.def",
            b"LIBRARY provider\nEXPORTS\n  answer\n  ordinal_answer @7\n  value DATA\n",
        );
        let dll = scratch.path("provider.dll");
        let output = Command::new("rustc")
            .args([
                "--crate-type",
                "cdylib",
                "--edition",
                "2024",
                "-C",
                "target-feature=+crt-static",
                "-C",
                "opt-level=2",
            ])
            .arg("-C")
            .arg(format!("link-arg=/DEF:{}", def.display()))
            .arg("-o")
            .arg(&dll)
            .arg(&source)
            .output()
            .expect("running rustc");
        assert!(
            output.status.success(),
            "rustc could not build the provider fixture: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        dll
    }

    fn service(path: &Path, root: &Path) -> &'static FileService {
        let package = PackageFile::load(
            open_backing(path).expect("opening the package"),
            Region::At(0),
        )
        .expect("locating the package");
        let root = virtual_root(root.to_str().expect("a Unicode path"));
        FileService::mount(package, root, 0x1234_ABCD).expect("mounting the package")
    }

    const LINK_CASE: &str = "VELAMEN_ENTRY_LINK_CASE";
    const LINK_FIXTURES: &str = "VELAMEN_ENTRY_LINK_FIXTURES";
    /// Set by every fixture `DllMain` that runs.
    const ATTACHED: &str = "VELAMEN_ENTRY_LINK_ATTACHED";
    /// Set by `t.dll`'s.
    const T_ATTACHED: &str = "VELAMEN_ENTRY_LINK_T_ATTACHED";
    /// The address of the entry's first IAT slot, and what `p.dll`'s `DllMain` reads there.
    const SLOT: &str = "VELAMEN_ENTRY_LINK_SLOT";
    const SLOT_AT_ATTACH: &str = "VELAMEN_ENTRY_LINK_SLOT_AT_ATTACH";
    /// Set by `l.dll`'s `DllMain`.
    const L_ATTACHED: &str = "VELAMEN_ENTRY_LINK_L_ATTACHED";
    /// Whether `p.dll`'s `DllMain` finds an export of the process's image, and `l.dll` initialized
    /// once it has.
    const ENTRY_EXPORT: &str = "VELAMEN_ENTRY_LINK_ENTRY_EXPORT";
    /// The name of the image binding the entry's imports as `p.dll`'s `DllMain` finds it.
    const BINDING_NAME: &str = "VELAMEN_ENTRY_LINK_BINDING_NAME";
    const LINKED: [&str; 3] = ["observer.dll", "middle.dll", "target.dll"];
    /// Each with the code its start fails with, if it does, and how the report ends.
    const LINK_CASES: [(&str, Option<(u32, &str)>); 23] = [
        ("bind", None),
        ("own-name", None),
        (
            "absent-module",
            Some((126, "the entry imports absent.dll: absent.dll is not found")),
        ),
        (
            "absent-symbol",
            Some((
                127,
                "the entry imports no_such_export from provider.dll: provider.dll does not export \
                 no_such_export",
            )),
        ),
        (
            "hint-miss",
            Some((
                127,
                "the entry imports Bravo from hinted.dll: hinted.dll does not export Bravo",
            )),
        ),
        ("link", None),
        (
            "missing",
            Some((
                127,
                "the entry imports Missing from observer.dll: winmm.DLL does not export \
                 NoSuchFunction",
            )),
        ),
        (
            "zero",
            Some((
                87,
                "the entry imports Zero from observer.dll: winmm.DLL does not export #0",
            )),
        ),
        (
            "init-failure",
            Some((
                1114,
                "the entry's imports of p.dll failed: Windows error 1114",
            )),
        ),
        // Searching System32 alone, no package module is found any more.
        (
            "search-failure",
            Some((
                1114,
                "the entry's imports of p.dll failed: Windows error 1114",
            )),
        ),
        ("dependency-order", None),
        ("dependency-visible", None),
        ("search-policy", None),
        ("trailing-space", None),
        ("slot-at-attach", None),
        // With `%TMP%` a directory whose path holds a `;`.
        ("semicolon-temp", None),
        ("binding-name", None),
        ("entry-export", None),
        // As `entry-export` by name, then by ordinal, `l.dll`'s `DllMain` failing.
        (
            "export-init-failure",
            Some((
                1114,
                "the entry's imports of p.dll, l.dll failed: Windows error 1114",
            )),
        ),
        // The same by ordinal, then by name.
        (
            "ordinal-init-failure",
            Some((
                1114,
                "the entry's imports of p.dll, l.dll failed: Windows error 1114",
            )),
        ),
        (
            "unbound-target",
            Some((
                127,
                "t.dll imports NoSuchFunction from winmm.dll: winmm.dll does not export \
                 NoSuchFunction",
            )),
        ),
        // The image binding the entry's imports replaced once written, then its directory.
        (
            "foreign-binding",
            Some((
                193,
                "the entry's imports of p.dll failed: Windows error 193",
            )),
        ),
        (
            "foreign-binding-junction",
            Some((
                193,
                "the entry's imports of p.dll failed: Windows error 193",
            )),
        ),
    ];

    /// `name.dll` in `dir` from `source`, with `exports` as `/EXPORT` options, forwarders
    /// included. `rust-lld` links it: `link.exe` 14.52 fails a forwarder whose symbol the DLL
    /// does not define itself.
    fn build_fixture(dir: &Path, name: &str, source: &str, exports: &[&str]) {
        let path = dir.join(format!("{name}.rs"));
        fs::write(&path, source).expect("writing a fixture source");
        let output = Command::new("rustc")
            .args([
                "--crate-type",
                "cdylib",
                "--edition",
                "2024",
                "-C",
                "target-feature=+crt-static",
                "-C",
                "linker-flavor=lld-link",
                "-C",
                "linker=rust-lld",
            ])
            .args(
                exports
                    .iter()
                    .map(|export| format!("-Clink-arg=/EXPORT:{export}")),
            )
            .arg("-o")
            .arg(dir.join(format!("{name}.dll")))
            .arg(&path)
            .output()
            .expect("running rustc");
        assert!(
            output.status.success(),
            "rustc could not build {name}.dll: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// `name.dll`: its `DllMain` fails unless it finds each of `requires` and records which of
    /// `observes` it finds.
    fn linked_source(requires: &[&str], observes: &[&str]) -> String {
        format!(
            r#"
use std::sync::atomic::{{AtomicU32, Ordering}};

#[link(name = "kernel32")]
unsafe extern "system" {{
    fn GetModuleHandleW(name: *const u16) -> *mut u8;
}}

static FOUND: AtomicU32 = AtomicU32::new(0);

fn found(name: &str) -> bool {{
    let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
    !unsafe {{ GetModuleHandleW(name.as_ptr()) }}.is_null()
}}

#[unsafe(no_mangle)]
pub extern "system" fn DllMain(_: *mut u8, reason: u32, _: *mut u8) -> i32 {{
    if reason != 1 {{
        return 1;
    }}
    unsafe {{ std::env::set_var("{ATTACHED}", "1") }};
    let requires: &[&str] = &{requires:?};
    let observes: &[&str] = &{observes:?};
    let mut bits = 0;
    for (bit, name) in observes.iter().enumerate() {{
        if found(name) {{
            bits |= 1 << bit;
        }}
    }}
    FOUND.store(bits, Ordering::Relaxed);
    i32::from(requires.iter().all(|name| found(name)))
}}

#[unsafe(no_mangle)]
pub extern "system" fn found_at_attach() -> u32 {{
    FOUND.load(Ordering::Relaxed)
}}

#[unsafe(no_mangle)]
pub extern "system" fn answer() -> i32 {{
    42
}}
"#
        )
    }

    /// The Windows functions `p.dll` calls, and its helpers.
    const P_FUNCTIONS: &str = r#"
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> *mut u8;
    fn SetDefaultDllDirectories(flags: u32) -> i32;
    fn GetCurrentProcess() -> *mut u8;
    fn GetProcAddress(module: *mut u8, name: *const u8) -> usize;
    fn GetLastError() -> u32;
    fn SetLastError(error: u32);
    fn K32EnumProcessModules(process: *mut u8, modules: *mut *mut u8, size: u32, needed: *mut u32) -> i32;
    fn K32GetModuleBaseNameW(process: *mut u8, module: *mut u8, name: *mut u16, size: u32) -> u32;
}

/// The base name of a loaded module that starts with `prefix`.
fn loaded_named(prefix: &str) -> Option<String> {
    let process = unsafe { GetCurrentProcess() };
    let mut modules = [std::ptr::null_mut(); 1024];
    let mut needed = 0;
    unsafe { K32EnumProcessModules(process, modules.as_mut_ptr(), 8 * 1024, &mut needed) };
    modules[..(needed as usize / 8).min(1024)].iter().find_map(|&module| {
        let mut name = [0u16; 260];
        let len = unsafe { K32GetModuleBaseNameW(process, module, name.as_mut_ptr(), 260) };
        let name = String::from_utf16_lossy(&name[..len as usize]);
        name.starts_with(prefix).then_some(name)
    })
}

/// Whether `GetProcAddress` finds `symbol` in the process's image, and the error it leaves.
fn entry_export(symbol: *const u8) -> String {
    unsafe { SetLastError(0) };
    let found = unsafe { GetProcAddress(GetModuleHandleW(std::ptr::null()), symbol) } != 0;
    format!("{found} {}", unsafe { GetLastError() })
}

fn found(name: &str) -> bool {
    let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
    !unsafe { GetModuleHandleW(name.as_ptr()) }.is_null()
}
"#;

    /// `p.dll`, whose `DllMain` does what the case asks.
    fn p_source() -> String {
        format!(
            r#"
use std::sync::atomic::{{AtomicI32, Ordering}};
{P_FUNCTIONS}
static READY: AtomicI32 = AtomicI32::new(0);

#[unsafe(no_mangle)]
pub extern "system" fn DllMain(_: *mut u8, reason: u32, _: *mut u8) -> i32 {{
    if reason != 1 {{
        return 1;
    }}
    unsafe {{ std::env::set_var("{ATTACHED}", "1") }};
    let attached = match std::env::var("{LINK_CASE}").as_deref() {{
        Ok("init-failure") => {{
            found("t.dll");
            true
        }}
        Ok("dependency-order") => {{
            found("t.dll");
            READY.store(1, Ordering::Relaxed);
            true
        }}
        Ok("dependency-visible") => found("l.dll"),
        // LOAD_LIBRARY_SEARCH_SYSTEM32
        Ok("search-policy") => {{
            unsafe {{ SetDefaultDllDirectories(0x800) }};
            found("t.dll")
        }}
        Ok("trailing-space") => !found("t.dll "),
        Ok("binding-name") => {{
            if let Some(name) = loaded_named("velamen-imports-") {{
                unsafe {{ std::env::set_var("{BINDING_NAME}", name) }};
            }}
            true
        }}
        Ok("entry-export") => {{
            let export = c"velamen_entry_export".as_ptr().cast();
            let found = unsafe {{ GetProcAddress(GetModuleHandleW(std::ptr::null()), export) }} != 0;
            let initialized = std::env::var_os("{L_ATTACHED}").is_some();
            unsafe {{ std::env::set_var("{ENTRY_EXPORT}", format!("{{found}} {{initialized}}")) }};
            true
        }}
        Ok("export-init-failure") => {{
            let name = entry_export(c"velamen_entry_export".as_ptr().cast());
            let ordinal = entry_export(std::ptr::without_provenance({ENTRY_EXPORT_ORDINAL}));
            unsafe {{ std::env::set_var("{ENTRY_EXPORT}", format!("{{name}}, {{ordinal}}")) }};
            true
        }}
        Ok("ordinal-init-failure") => {{
            let ordinal = entry_export(std::ptr::without_provenance({ENTRY_EXPORT_ORDINAL}));
            let name = entry_export(c"velamen_entry_export".as_ptr().cast());
            unsafe {{ std::env::set_var("{ENTRY_EXPORT}", format!("{{ordinal}}, {{name}}")) }};
            true
        }}
        Ok("search-failure") => {{
            unsafe {{ SetDefaultDllDirectories(0x800) }};
            false
        }}
        Ok("slot-at-attach") => {{
            let slot = std::env::var("{SLOT}").ok().and_then(|slot| slot.parse::<usize>().ok());
            if let Some(slot) = slot {{
                let value = unsafe {{ (slot as *const usize).read() }};
                unsafe {{ std::env::set_var("{SLOT_AT_ATTACH}", value.to_string()) }};
            }}
            true
        }}
        _ => true,
    }};
    i32::from(attached)
}}

#[unsafe(no_mangle)]
pub extern "system" fn Ready() -> i32 {{
    READY.load(Ordering::Relaxed)
}}
"#
        )
    }

    /// `p.dll` forwards `Go` to `t.Answer`, which calls `l.Leaf`; `t.dll` imports `p.Ready`, and
    /// `t-unbound.dll` a function `winmm.dll` does not export. Their `DllMain`s do what the
    /// case asks.
    fn initialized_fixtures() -> [(&'static str, String, &'static [&'static str]); 4] {
        let p = p_source();
        let t = format!(
            r#"
#[link(name = "p", kind = "raw-dylib")]
unsafe extern "system" {{
    fn Ready() -> i32;
}}

#[link(name = "l", kind = "raw-dylib")]
unsafe extern "system" {{
    fn Leaf() -> i32;
}}

#[unsafe(no_mangle)]
pub extern "system" fn DllMain(_: *mut u8, reason: u32, _: *mut u8) -> i32 {{
    if reason != 1 {{
        return 1;
    }}
    unsafe {{ std::env::set_var("{ATTACHED}", "1") }};
    // Kept by the process when Windows unmaps this DLL after a failed attach.
    let first = std::env::var_os("{T_ATTACHED}").is_none();
    unsafe {{ std::env::set_var("{T_ATTACHED}", "1") }};
    let attached = match std::env::var("{LINK_CASE}").as_deref() {{
        Ok("init-failure") => !first,
        Ok("dependency-order") => first && unsafe {{ Ready() == 1 }},
        _ => true,
    }};
    i32::from(attached)
}}

#[unsafe(no_mangle)]
pub extern "system" fn Answer() -> i32 {{
    unsafe {{ Leaf() }}
}}
"#
        );
        let unbound = r#"
#[link(name = "winmm", kind = "raw-dylib")]
unsafe extern "system" {
    fn NoSuchFunction() -> i32;
}

#[unsafe(no_mangle)]
pub extern "system" fn Answer() -> i32 {
    unsafe { NoSuchFunction() }
}
"#;
        let leaf = format!(
            r#"
#[unsafe(no_mangle)]
pub extern "system" fn DllMain(_: *mut u8, reason: u32, _: *mut u8) -> i32 {{
    if reason != 1 {{
        return 1;
    }}
    unsafe {{ std::env::set_var("{L_ATTACHED}", "1") }};
    let failing = ["export-init-failure", "ordinal-init-failure"];
    i32::from(!failing.contains(&std::env::var("{LINK_CASE}").unwrap_or_default().as_str()))
}}

#[unsafe(no_mangle)]
pub extern "system" fn Leaf() -> i32 {{
    42
}}
"#
        );
        [
            ("p", p, &["Go=t.Answer"]),
            ("t", t, &[]),
            ("t-unbound", unbound.to_owned(), &[]),
            ("l", leaf, &[]),
        ]
    }

    /// The loader maps every module the entry's imports reach, forwarder targets and what they
    /// import included, before it initializes any, so each `DllMain` finds the others; binds
    /// every import first, so a failure runs no `DllMain`; then initializes them in dependency
    /// order and fails the start when one fails. The cases before `link` bind by name, hint and
    /// ordinal. In `link`, `observer.Answer` forwards to `middle.Answer` and that to
    /// `target.Answer`; `observer` looks for `middle`, `target` and `winmm`, `middle` needs
    /// `observer` and `target`, and `target` needs `observer` and `middle`. `missing` and `zero`
    /// import forwarders to what `winmm.dll` lacks, and the cases after them `p.Go`. Each case
    /// runs in a child process: what loads while the hooks are installed keeps addresses of
    /// them that restoring the hooks would leave dangling.
    #[test]
    fn entry_imports_link_as_the_loader_links_them() {
        let scratch = Scratch::new("entry-link");
        build_provider(&scratch);
        let linked = [
            (
                "observer",
                linked_source(&[], &["middle.dll", "target.dll", "winmm.dll"]),
                &[
                    "Answer=middle.Answer",
                    "Time=winmm.timeGetTime",
                    "Missing=winmm.NoSuchFunction",
                    "Zero=winmm.#0",
                ][..],
            ),
            (
                "middle",
                linked_source(&["observer.dll", "target.dll"], &[]),
                &["Answer=target.Answer"],
            ),
            (
                "target",
                linked_source(&["observer.dll", "middle.dll"], &[]),
                &["Answer=answer"],
            ),
        ];
        std::thread::scope(|scope| {
            for (name, source, exports) in linked.into_iter().chain(initialized_fixtures()) {
                let dir = &*scratch;
                scope.spawn(move || build_fixture(dir, name, &source, exports));
            }
        });
        let semicolon_temp = scratch.join("tmp;part");
        fs::create_dir(&semicolon_temp).expect("creating a temporary directory");
        // A child leaves the placeholder directories of the modules it loaded.
        let temp = scratch.dir("temp");
        let failed: Vec<_> = LINK_CASES
            .into_iter()
            .filter_map(|(case, _)| {
                let mut child = Command::new(std::env::current_exe().expect("the test binary"));
                child
                    .args([
                        "--ignored",
                        "--exact",
                        "win::entry_imports::tests::link_child",
                        "--nocapture",
                    ])
                    .env(LINK_CASE, case)
                    .env(LINK_FIXTURES, &*scratch)
                    .env("TEMP", &temp)
                    .env("TMP", &temp)
                    .env_remove(ATTACHED)
                    .env_remove(T_ATTACHED)
                    .env_remove(SLOT_AT_ATTACH)
                    .env_remove(BINDING_NAME)
                    .env_remove(ENTRY_EXPORT)
                    .env_remove(L_ATTACHED);
                if case == "semicolon-temp" {
                    child.env("TMP", &semicolon_temp);
                }
                let output = child.output().expect("running the child");
                (!output.status.success()).then(|| {
                    format!(
                        "{case}: {}{}",
                        String::from_utf8_lossy(&output.stdout),
                        String::from_utf8_lossy(&output.stderr)
                    )
                })
            })
            .collect();
        assert!(failed.is_empty(), "{}", failed.join("\n"));
    }

    /// The modules of `case`'s package, from the fixtures, and the entry's imports of them.
    fn case_package(
        case: &str,
        fixtures: &Path,
    ) -> (Modules, Vec<(&'static str, SymbolSpec<'static>)>) {
        let fixture = |name: &str| fs::read(fixtures.join(name)).expect("reading a fixture");
        let observer = |symbol| {
            let modules = LINKED.map(|name| (name, fixture(name))).to_vec();
            let imports = [("observer.dll", "Answer"), ("observer.dll", symbol)];
            (
                modules,
                imports
                    .map(|(module, symbol)| (module, SymbolSpec::Name(symbol)))
                    .to_vec(),
            )
        };
        let bound = |imports: &[(&'static str, SymbolSpec<'static>)]| {
            let mut modules = vec![("provider.dll", fixture("provider.dll"))];
            modules.extend(hinted_modules());
            let forwarder = Pe::dll().export(ExportDef::Forward("answer", "provider.answer"));
            modules.push(("forwarder.dll", forwarder.build()));
            let mut imports = imports.to_vec();
            imports.push(("forwarder.dll", SymbolSpec::Name("answer")));
            (modules, imports)
        };
        let initialized = |target| {
            let modules = [("p.dll", "p.dll"), ("t.dll", target), ("l.dll", "l.dll")];
            let modules = modules.map(|(name, file)| (name, fixture(file))).to_vec();
            (modules, vec![("p.dll", SymbolSpec::Name("Go"))])
        };
        match case {
            "bind" => bound(&BOUND.map(|(module, symbol, _)| (module, symbol))),
            "absent-module" => bound(&[("absent.dll", SymbolSpec::Name("answer"))]),
            "absent-symbol" => bound(&[("provider.dll", SymbolSpec::Name("no_such_export"))]),
            "hint-miss" => bound(&[("hinted.dll", SymbolSpec::Hinted("Bravo", 1))]),
            "own-name" => {
                let (mut modules, imports) = bound(&[("provider.dll", SymbolSpec::Name("answer"))]);
                modules.push((OWN_NAME, fixture("l.dll")));
                (modules, imports)
            }
            "link" => observer("Time"),
            "missing" => observer("Missing"),
            "zero" => observer("Zero"),
            "unbound-target" => initialized("t-unbound.dll"),
            // `l.dll` imports nothing of `p.dll`'s.
            "entry-export" | "export-init-failure" | "ordinal-init-failure" => {
                let (modules, mut imports) = initialized("t.dll");
                imports.push(("l.dll", SymbolSpec::Name("Leaf")));
                (modules, imports)
            }
            _ => initialized("t.dll"),
        }
    }

    type Modules = Vec<(&'static str, Vec<u8>)>;

    #[test]
    #[ignore = "the child processes of entry_imports_link_as_the_loader_links_them"]
    fn link_child() {
        let (Ok(case), Some(fixtures)) = (
            std::env::var(LINK_CASE),
            std::env::var_os(LINK_FIXTURES).map(PathBuf::from),
        ) else {
            return;
        };
        let (_, failure) = LINK_CASES
            .into_iter()
            .find(|(name, _)| *name == case)
            .expect("a known case");
        let (modules, imports) = case_package(&case, &fixtures);
        // In the parent's directory, which goes once the package this process keeps open does.
        let root = fixtures.join(&case);
        fs::create_dir(&root).expect("creating the case directory");
        let directories = modules
            .iter()
            .filter_map(|(name, _)| Some(dir(name.rsplit_once('\\')?.0)));
        let items: Vec<_> = directories
            .chain(modules.iter().map(|(name, bytes)| module(name, bytes)))
            .collect();
        let product = root.join("product.pkg");
        write_package(&product, &items);
        let specs: Vec<_> = imports
            .iter()
            .zip(0..)
            .map(|(&(module, symbol), index)| spec(module, symbol, index))
            .collect();
        let image = valid_image(&specs);
        assert!(
            Module::by_name("winmm.dll").is_err(),
            "nothing else loads winmm.dll"
        );
        // SAFETY: no other thread reads or writes the environment while this child runs.
        unsafe { std::env::set_var(SLOT, (image.base() as usize + 0x800).to_string()) };
        *crate::win::load::placeholder::WRITTEN.lock().unwrap() = Some(replace_the_binding_image);
        let linked = crate::startup::install(service(&product, &root), image.base() as usize);
        if let Some((error, report)) = failure {
            let failure = format!("{:?}", linked.expect_err(&case));
            for part in [format!("Windows error {error}"), format!("{report}\" }}")] {
                assert!(failure.contains(&part), "{failure}");
            }
            // As Windows answers from disk: the lookup that initializes `l.dll` fails, the next
            // one finds the export (measured).
            let lookups = match case.as_str() {
                "export-init-failure" => Some("false 127, true 0"),
                "ordinal-init-failure" => Some("false 182, true 0"),
                _ => None,
            };
            if let Some(lookups) = lookups {
                assert_eq!(std::env::var(ENTRY_EXPORT).as_deref(), Ok(lookups));
            }
            if error != 1114 {
                assert!(std::env::var_os(ATTACHED).is_none(), "a DllMain ran");
            }
            return;
        }
        linked.expect(&case);
        assert!(
            !binding_image_loaded(),
            "the image binding the entry's imports is loaded"
        );
        if case == "bind" {
            the_imports_bind_as_the_loader_binds_them(&image, &imports, &modules);
            // Pinned, as the entry's own imports keep a DLL.
            let provider = Module::by_name("provider.dll").expect("the provider is loaded");
            for _ in 0..3 {
                // SAFETY: freeing a module this process loaded only ends a reference.
                assert_ne!(unsafe { FreeLibrary(provider.base().cast()) }, 0);
            }
            // SAFETY: the slot holds the address of a function with this signature.
            let answer: extern "system" fn() -> i32 =
                unsafe { std::mem::transmute(image.slot(0x800)) };
            assert_eq!(answer(), 42, "the provider was unloaded");
            return;
        }
        if case == "slot-at-attach" {
            assert_eq!(
                std::env::var(SLOT_AT_ATTACH).ok(),
                Some(image.slot(0x800).to_string()),
                "a DllMain read the entry's IAT slot before Windows would have bound it"
            );
        }
        if case == "own-name" {
            an_own_module_of_the_name_is_found(&root);
        }
        if case == "binding-name" {
            a_module_of_the_binding_name_is_found(&root, &fixtures);
        }
        if case == "entry-export" {
            assert_eq!(
                std::env::var(ENTRY_EXPORT).as_deref(),
                Ok("true true"),
                "l.dll initialized only after p.dll's DllMain returned"
            );
        }
        // SAFETY: the slot holds the address of a function with this signature.
        let answer: extern "system" fn() -> i32 =
            unsafe { std::mem::transmute(image.slot(VLMND_RVA)) };
        assert_eq!(answer(), 42);
        if case == "link" {
            let found = Module::by_name("observer.dll")
                .expect("the observer is loaded")
                .export(c"found_at_attach")
                .expect("the observer exports found_at_attach");
            // SAFETY: the export is a function with this signature.
            let found: extern "system" fn() -> u32 = unsafe { std::mem::transmute(found) };
            assert_eq!(found(), 0b111, "middle.dll, target.dll and winmm.dll");
        }
    }

    /// In the `foreign-binding` cases, puts `observer.dll` in place of the image binding the
    /// entry's imports once that is written: in place of the file, or of its directory, through
    /// a junction.
    fn replace_the_binding_image(placeholder: &Path) {
        let case = std::env::var(LINK_CASE).unwrap_or_default();
        let Some(name) = placeholder.file_name().filter(|name| {
            case.starts_with("foreign-binding")
                && name.to_string_lossy().starts_with("velamen-imports-")
        }) else {
            return;
        };
        let fixtures = PathBuf::from(std::env::var_os(LINK_FIXTURES).expect("the fixtures"));
        let foreign = fixtures.join("observer.dll");
        if case == "foreign-binding" {
            let foreign = fs::read(foreign).expect("reading a fixture");
            fs::write(placeholder, foreign).expect("replacing the binding image");
            return;
        }
        let directory = placeholder.parent().expect("a placeholder directory");
        let target = fixtures.join("foreign-binding-target");
        fs::create_dir(&target).expect("creating the junction target");
        fs::copy(&foreign, target.join(name)).expect("putting the foreign image");
        fs::rename(directory, directory.with_extension("moved")).expect("moving the directory");
        velamen_testkit::link_dir(&target, directory);
    }

    /// Has the linker export `velamen_entry_export` from the test binary, the process's image, as
    /// an EXE exports a function.
    #[unsafe(link_section = ".drectve")]
    #[used]
    static EXPORT_DIRECTIVE: [u8; 33] = *b" /EXPORT:velamen_entry_export,@1 ";

    /// The ordinal [`EXPORT_DIRECTIVE`] gives `velamen_entry_export`.
    const ENTRY_EXPORT_ORDINAL: usize = 1;

    #[unsafe(no_mangle)]
    extern "system" fn velamen_entry_export() {}

    /// A module of the application's whose name has the prefix of the image binding the entry's
    /// imports, in a directory the application adds to the search.
    const OWN_NAME: &str = "plugins\\velamen-imports-plugin.dll";

    /// Whether a module whose name the runtime gives the image binding the entry's imports is
    /// loaded.
    fn binding_image_loaded() -> bool {
        // SAFETY: the pseudo handle needs no release.
        let process = unsafe { GetCurrentProcess() };
        let mut modules = [ptr::null_mut(); 1024];
        let mut needed = 0;
        // SAFETY: the array is writable for its size, and `needed` is a valid output.
        let listed = unsafe {
            K32EnumProcessModules(
                process,
                modules.as_mut_ptr(),
                u32::try_from(size_of_val(&modules)).unwrap(),
                &raw mut needed,
            )
        };
        assert_ne!(listed, 0, "EnumProcessModules failed");
        let count = (needed as usize / size_of::<HMODULE>()).min(modules.len());
        modules[..count].iter().any(|&module| {
            let mut name = [0u16; 260];
            // SAFETY: the buffer is writable for its length.
            let len = unsafe { K32GetModuleBaseNameW(process, module, name.as_mut_ptr(), 260) };
            String::from_utf16_lossy(&name[..len as usize])
                .to_ascii_lowercase()
                .starts_with("velamen-imports-")
        })
    }

    /// The application finds its own module, by name too, as from disk.
    fn an_own_module_of_the_name_is_found(root: &Path) {
        let name = OWN_NAME
            .rsplit_once('\\')
            .map_or(OWN_NAME, |(_, name)| name);
        assert!(Module::by_name(name).is_err(), "{name} is loaded");
        let plugins: Vec<u16> = root
            .join("plugins")
            .as_os_str()
            .encode_wide()
            .chain([0])
            .collect();
        // SAFETY: the directory is NUL-terminated.
        assert_ne!(unsafe { SetDllDirectoryW(plugins.as_ptr()) }, 0);
        let module: Vec<u16> = name.encode_utf16().chain([0]).collect();
        // SAFETY: the name is NUL-terminated.
        let loaded = unsafe { LoadLibraryW(module.as_ptr()) };
        assert!(!loaded.is_null(), "{name} did not load");
        assert!(
            Module::by_name(name).is_ok_and(|module| module.export(c"Leaf").is_some()),
            "{name} is not the application's"
        );
    }

    /// A module the application creates later under the name a `DllMain` saw the image binding
    /// the entry's imports have is the application's, as from disk.
    fn a_module_of_the_binding_name_is_found(root: &Path, fixtures: &Path) {
        let name = std::env::var(BINDING_NAME).expect("p.dll saw the binding image");
        let path = root.join(&name);
        fs::copy(fixtures.join("l.dll"), &path).expect("creating the module");
        let path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: the path is NUL-terminated.
        let loaded = unsafe { LoadLibraryW(path.as_ptr()) };
        assert!(!loaded.is_null(), "{name} did not load");
        // SAFETY: the module is loaded and the name NUL-terminated.
        let leaf = unsafe { GetProcAddress(loaded, c"Leaf".as_ptr().cast()) };
        assert!(leaf.is_some(), "{name} is not the application's");
    }

    /// Modules where the loader binds a static import of `Bravo` by its hint to an export no
    /// lookup by that name or by a `WORD` ordinal finds. Each name is at the index of its
    /// export.
    fn hinted_modules() -> [(&'static str, Vec<u8>); 8] {
        let unsorted = ["Alpha", "Charlie", "Bravo", "Delta"];
        [
            // A search misses `Bravo`, stored third.
            (
                "hinted.dll",
                Pe::dll().exports(&unsorted).unsorted_names().build(),
            ),
            // `Bravo` is ordinal 0.
            (
                "first.dll",
                Pe::dll().exports(&["Bravo"]).ordinal_base(0).build(),
            ),
            // A search finds the first `Bravo`, ordinal 65536; the second is 65537.
            (
                "wide.dll",
                Pe::dll()
                    .exports(&["Alpha", "Bravo", "Bravo", "Delta"])
                    .ordinal_base(65535)
                    .build(),
            ),
            // As in hinted.dll, in a mixed-mode assembly.
            (
                "mixed.dll",
                Pe::dll()
                    .exports(&unsorted)
                    .unsorted_names()
                    .managed(false)
                    .build(),
            ),
            // A mixed-mode assembly whose `Bravo` forwards to a package module.
            (
                "bridge.dll",
                Pe::dll()
                    .export(ExportDef::Forward("Bravo", "target.Answer"))
                    .managed(false)
                    .build(),
            ),
            ("target.dll", Pe::dll().exports(&["Answer"]).build()),
            // `Bravo` is ordinal 0, forwards to an API set and is missed by a search.
            (
                "apiset.dll",
                Pe::dll()
                    .export(ExportDef::Forward(
                        "Bravo",
                        "api-ms-win-core-sysinfo-l1-1-0.GetTickCount",
                    ))
                    .exports(&["Alpha", "Charlie"])
                    .unsorted_names()
                    .ordinal_base(0)
                    .build(),
            ),
            // As in hinted.dll, but `Bravo` is ordinal 65537 and forwards to Windows.
            (
                "forward.dll",
                Pe::dll()
                    .exports(&unsorted[..2])
                    .export(ExportDef::Forward("Bravo", "kernel32.GetTickCount"))
                    .exports(&unsorted[3..])
                    .unsorted_names()
                    .ordinal_base(65535)
                    .build(),
            ),
        ]
    }

    /// What an import binds to.
    #[derive(Clone, Copy)]
    enum Bound {
        /// A function that returns this.
        Returns(i32),
        /// Data that holds this.
        Holds(i32),
        /// The code at this index of a package module's export address table.
        Export(&'static str, u32),
        /// An export of a Windows module.
        Windows(&'static str, &'static CStr),
    }

    /// Imports of [`hinted_modules`] and `provider.dll` and what they bind to.
    const BOUND: [(&str, SymbolSpec<'static>, Bound); 14] = [
        (
            "provider.dll",
            SymbolSpec::Name("answer"),
            Bound::Returns(42),
        ),
        ("provider.dll", SymbolSpec::Ordinal(7), Bound::Returns(7)),
        ("provider.dll", SymbolSpec::Name("value"), Bound::Holds(42)),
        (
            "hinted.dll",
            SymbolSpec::Hinted("Bravo", 2),
            Bound::Export("hinted.dll", 2),
        ),
        // Past a hint whose name sorts before it, the loader searches only the names after
        // that one, and before it only those before.
        (
            "hinted.dll",
            SymbolSpec::Hinted("Bravo", 0),
            Bound::Export("hinted.dll", 2),
        ),
        (
            "mixed.dll",
            SymbolSpec::Hinted("Bravo", 2),
            Bound::Export("mixed.dll", 2),
        ),
        (
            "first.dll",
            SymbolSpec::Hinted("Bravo", 0),
            Bound::Export("first.dll", 0),
        ),
        (
            "first.dll",
            SymbolSpec::Ordinal(0),
            Bound::Export("first.dll", 0),
        ),
        (
            "wide.dll",
            SymbolSpec::Hinted("Bravo", 2),
            Bound::Export("wide.dll", 2),
        ),
        (
            "wide.dll",
            SymbolSpec::Hinted("Bravo", 0),
            Bound::Export("wide.dll", 2),
        ),
        // A hint past the table, which has every name searched.
        (
            "wide.dll",
            SymbolSpec::Hinted("Bravo", 4),
            Bound::Export("wide.dll", 1),
        ),
        (
            "bridge.dll",
            SymbolSpec::Hinted("Bravo", 0),
            Bound::Export("target.dll", 0),
        ),
        (
            "forward.dll",
            SymbolSpec::Hinted("Bravo", 2),
            Bound::Windows("kernel32.dll", c"GetTickCount"),
        ),
        (
            "apiset.dll",
            SymbolSpec::Hinted("Bravo", 0),
            Bound::Windows("api-ms-win-core-sysinfo-l1-1-0.dll", c"GetTickCount"),
        ),
    ];

    fn the_imports_bind_as_the_loader_binds_them(
        image: &MappedImage,
        imports: &[(&str, SymbolSpec<'_>)],
        modules: &[(&str, Vec<u8>)],
    ) {
        let export = |module, index| {
            let (_, bytes) = modules.iter().find(|(name, _)| *name == module).unwrap();
            let pe = PeFile::parse(bytes).unwrap();
            let Some(ExportTarget::Rva(rva)) =
                pe.exports().unwrap().unwrap().by_index(index).unwrap()
            else {
                panic!("{module} has no code at index {index}");
            };
            let base = Module::by_name(module).unwrap().base();
            base.cast_const().wrapping_byte_add(rva as usize) as usize
        };
        let bound = BOUND
            .iter()
            .map(|&(_, _, bound)| bound)
            // The import of `forwarder.dll`.
            .chain([Bound::Returns(42)]);
        for ((&(module, _), bound), index) in imports.iter().zip(bound).zip(0..) {
            // What the entry's code reads, and what its trampoline jumps through.
            let slot = image.slot(0x800 + 8 * index);
            assert_eq!(
                image.slot(VLMND_RVA + 0x10 * index),
                slot,
                "import {index} of {module}"
            );
            match bound {
                Bound::Returns(value) => {
                    // SAFETY: the slot holds the address of a function with this signature.
                    let function: extern "system" fn() -> i32 =
                        unsafe { std::mem::transmute(slot) };
                    assert_eq!(function(), value, "import {index} of {module}");
                }
                Bound::Holds(value) => {
                    // SAFETY: the slot holds the address of an `i32` the provider exports.
                    let data = unsafe { *(slot as *const i32) };
                    assert_eq!(data, value, "import {index} of {module}");
                }
                Bound::Export(module, export_index) => {
                    assert_eq!(
                        slot,
                        export(module, export_index),
                        "import {index} of {module}"
                    );
                }
                Bound::Windows(module, name) => {
                    let function = Module::by_name(module).unwrap().export(name).unwrap();
                    assert_eq!(slot, function as usize, "import {index} of {module}");
                }
            }
        }
        let service = ModuleService::current().unwrap();
        let bridge = Module::by_name("bridge.dll").unwrap().base().cast();
        let answer = export("target.dll", 0) as *const c_void;
        assert!(
            matches!(
                service.get_proc_address(bridge, ProcSymbol::Name(b"Bravo")),
                Outcome::Done(function) if function == answer
            ),
            "GetProcAddress follows the forwarder of a mixed-mode assembly"
        );
    }
}
