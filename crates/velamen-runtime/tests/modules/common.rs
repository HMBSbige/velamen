use std::env;
use std::ffi::{OsString, c_void};
use std::fs;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::{ptr, thread};

use velamen_pack::{PackMode, pack};
use velamen_pe::{CliFlags, CliHeader, DataDirectory, DirectoryIndex, PeFile};
use velamen_testkit::child::Child;
use velamen_testkit::package::{Item, module};
use velamen_testkit::{Scratch, last_error, samples, wide_z};
use windows_sys::Win32::Foundation::{HMODULE, SetLastError};
use windows_sys::Win32::System::LibraryLoader::{
    AddDllDirectory, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
    RemoveDllDirectory, SetDllDirectoryW,
};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

use crate::loader::{load_ex, module_handle};
use crate::rustc::rustc;

pub(crate) struct Samples {
    pub(crate) plugin: Vec<u8>,
    pub(crate) core: Vec<u8>,
}

pub(crate) fn samples() -> Samples {
    Samples {
        plugin: samples::read("x64/driver/net10.0/plugin.dll"),
        core: samples::read("x64/driver/net10.0/plugin_core.dll"),
    }
}

/// Links the static CRT so the DLL needs no redistributable.
pub(crate) fn build_dll(name: &str, source: &str) -> Vec<u8> {
    build_dll_with(name, source, &[])
}

pub(crate) fn build_guarded_dll(name: &str, source: &str) -> Vec<u8> {
    build_dll_with(name, source, &["control-flow-guard=yes".into()])
}

/// [`build_dll`] with the manifest `link.exe` embeds in an executable by default, as a DLL a
/// C++ project builds has.
pub(crate) fn build_manifested_dll(name: &str, source: &str) -> Vec<u8> {
    build_dll_with(
        name,
        source,
        &[
            "link-arg=/MANIFEST:EMBED".into(),
            "link-arg=/MANIFESTUAC:level='asInvoker'".into(),
        ],
    )
}

/// [`build_dll`] that also exports each `(name, "module.symbol")` forwarder. `rust-lld` links
/// it: `link.exe` 14.52 fails a forwarder whose symbol the DLL does not define itself (LNK2001).
pub(crate) fn build_forwarding_dll(
    name: &str,
    source: &str,
    forwarders: &[(&str, &str)],
) -> Vec<u8> {
    let exports = forwarders
        .iter()
        .map(|(export, target)| format!("link-arg=/EXPORT:{export}={target}"));
    let codegen: Vec<String> = ["linker-flavor=lld-link".into(), "linker=rust-lld".into()]
        .into_iter()
        .chain(exports)
        .collect();
    build_dll_with(name, source, &codegen)
}

const CLI_HEADER_MAGIC: &[u8; 24] = b"VELAMEN-CLI-HEADER-SLOT!";

pub(crate) const CLI_HEADER_SLOT: &str = r#"
#[repr(C, align(8))]
pub struct CliHeaderSlot([u8; 72]);

#[unsafe(no_mangle)]
#[used]
pub static VELAMEN_CLI_HEADER_SLOT: CliHeaderSlot = {
    let mut slot = [0; 72];
    let magic = *b"VELAMEN-CLI-HEADER-SLOT!";
    let mut index = 0;
    while index < magic.len() {
        slot[index] = magic[index];
        index += 1;
    }
    CliHeaderSlot(slot)
};
"#;

/// Makes `image`, built with [`CLI_HEADER_SLOT`], a mixed-mode image: its slot becomes a CLI
/// header without `COMIMAGE_FLAGS_ILONLY`. Windows loads it as the native image it is,
/// imports and `DllMain` included, without the CLR (measured on build 26300).
pub(crate) fn into_mixed_mode(mut image: Vec<u8>) -> Vec<u8> {
    let offset = image
        .windows(CLI_HEADER_MAGIC.len())
        .position(|window| window == CLI_HEADER_MAGIC)
        .expect("the image holds CLI_HEADER_SLOT");
    let file = PeFile::parse(&image).expect("a PE image");
    let rva = file
        .sections()
        .find_map(|section| {
            let delta = offset.checked_sub(section.pointer_to_raw_data as usize)?;
            (delta < section.size_of_raw_data as usize)
                .then(|| section.virtual_address + u32::try_from(delta).expect("an RVA"))
        })
        .expect("the slot is in a section");
    let directory = file
        .header_offsets()
        .data_directory(DirectoryIndex::ClrRuntime);
    let empty = DataDirectory {
        virtual_address: 0,
        size: 0,
    };
    let header = CliHeader {
        cb: u32::try_from(CliHeader::SIZE).expect("72"),
        runtime_version: (2, 5),
        metadata: empty,
        flags: CliFlags(0),
        entry_point: 0,
        resources: empty,
        strong_name_signature: empty,
        code_manager_table: empty,
        vtable_fixups: empty,
        export_address_table_jumps: empty,
        managed_native_header: empty,
    };
    image[offset..offset + CliHeader::SIZE].copy_from_slice(&header.encode());
    let entry = DataDirectory {
        virtual_address: rva,
        size: header.cb,
    };
    image[directory..directory + DataDirectory::SIZE].copy_from_slice(&entry.encode());
    image
}

/// A DLL in a directory of its own, with the static CRT and `codegen` options.
pub(crate) fn build_dll_with(name: &str, source: &str, codegen: &[String]) -> Vec<u8> {
    let scratch = Scratch::new(&format!("{name}-build"));
    let args = ["--crate-type", "cdylib", "-C", "target-feature=+crt-static"]
        .into_iter()
        .chain(codegen.iter().flat_map(|option| ["-C", option.as_str()]));
    let dll = rustc(&scratch, &format!("{name}.dll"), source, args);
    fs::read(&dll).expect("reading the fixture")
}

/// Builds `out` in `scratch` without unwinding; `link` holds linker arguments.
pub(crate) fn build(
    scratch: &Scratch,
    out: &str,
    source: &str,
    args: &[&str],
    link: &[&str],
) -> PathBuf {
    let link: Vec<String> = link.iter().map(|arg| format!("-Clink-arg={arg}")).collect();
    let args = ["-C", "panic=abort", "-C", "opt-level=1"]
        .iter()
        .chain(args)
        .copied()
        .chain(link.iter().map(String::as_str));
    rustc(scratch, out, source, args)
}

/// The runtime image `cargo xtask build` makes.
fn runtime_image() -> PathBuf {
    let path = env::var_os("CARGO_TARGET_DIR")
        .map_or_else(
            || Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target"),
            PathBuf::from,
        )
        .join("runtime")
        .join("x64")
        .join("velamen-runtime.bin");
    assert!(
        path.is_file(),
        "{} is missing; build it with `cargo xtask build`",
        path.display()
    );
    path
}

/// `directory\product\app.exe`: `entry` and the `files` beside it, packed with the built
/// runtime image; `directory` receives the manifest too.
pub(crate) fn pack_with_runtime(directory: &Path, entry: &Path, files: &[&str]) -> PathBuf {
    let manifest = directory.join("velamen.toml");
    let text = format!("entry = {:?}\nfiles = {files:?}\n", entry.to_str().unwrap());
    fs::write(&manifest, text).unwrap();
    let product = directory.join("product").join("app.exe");
    fs::create_dir_all(product.parent().unwrap()).unwrap();
    let runtime = runtime_image();
    pack(&manifest, &product, &PackMode::RuntimeFile(&runtime), None).unwrap();
    product
}

/// A command that runs `exe` with a temporary directory in `scratch`: a product's runtime leaves
/// the placeholder directories of the modules it loaded there.
pub(crate) fn command_in(scratch: &Scratch, exe: &Path) -> Command {
    let temp = scratch.dir("temp");
    let mut command = Command::new(exe);
    command.env("TEMP", &temp).env("TMP", &temp);
    command
}

pub(crate) fn marked_lines(child: Child, mark: &str) -> Vec<String> {
    let output = child.run();
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| line.starts_with(mark))
        .map(str::to_owned)
        .collect()
}

/// Asserts that the package deployment reports, line by line, what the one on disk does.
#[track_caller]
pub(crate) fn assert_same_lines(packaged: &[String], on_disk: &[String], title: &str) {
    let differences: Vec<_> = packaged
        .iter()
        .zip(on_disk)
        .filter(|(packaged, on_disk)| packaged != on_disk)
        .collect();
    assert!(
        differences.is_empty(),
        "{title}: packaged, on disk: {differences:#?}"
    );
    assert_eq!(packaged.len(), on_disk.len(), "{title}");
}

pub(crate) fn load_searching_user_directories(path: &str) -> HMODULE {
    load_ex(
        &wide_z(path),
        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
    )
}

/// Adds `directory`, which must exist on disk, to the user directories; the cookie removes it.
#[track_caller]
pub(crate) fn add_dll_directory(directory: &str) -> *const c_void {
    // SAFETY: the path is NUL-terminated.
    let cookie = unsafe { AddDllDirectory(wide_z(directory).as_ptr()) };
    assert!(
        !cookie.is_null(),
        "AddDllDirectory failed: {}",
        last_error()
    );
    cookie
}

/// A last error no call reports, so a call that leaves it shows.
pub(crate) const UNTOUCHED: u32 = 0x2A2A;

pub(crate) fn reset_last_error() {
    // SAFETY: only sets the thread's last error.
    unsafe { SetLastError(UNTOUCHED) };
}

/// Sets the DLL directory, or resets it with `None`.
#[track_caller]
pub(crate) fn set_dll_directory(directory: Option<&str>) {
    let directory = directory.map(wide_z);
    let pointer = directory.as_ref().map_or(ptr::null(), Vec::as_ptr);
    // SAFETY: the path is null or NUL-terminated.
    let set = unsafe { SetDllDirectoryW(pointer) };
    assert_ne!(set, 0, "SetDllDirectoryW failed: {}", last_error());
}

#[track_caller]
pub(crate) fn remove_dll_directory(cookie: *const c_void) {
    // SAFETY: the cookie is one `AddDllDirectory` returned and was not removed.
    let removed = unsafe { RemoveDllDirectory(cookie) };
    assert_ne!(removed, 0, "RemoveDllDirectory failed: {}", last_error());
}

pub(crate) fn system_directory() -> PathBuf {
    let mut buffer = [0u16; 260];
    // SAFETY: `buffer` is writable for its length.
    let len = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), 260) } as usize;
    assert!(
        len > 0 && len < 260,
        "GetSystemDirectoryW failed: {}",
        last_error()
    );
    PathBuf::from(OsString::from_wide(&buffer[..len]))
}

pub(crate) fn assert_unloaded(names: &[&str]) {
    for name in names {
        assert!(module_handle(name).is_null(), "{name} is still loaded");
    }
}

pub(crate) fn assert_loaded(names: &[&str]) {
    for name in names {
        assert!(!module_handle(name).is_null(), "{name} was unloaded");
    }
}

pub(crate) fn export(name: &str, body: &str) -> String {
    format!("#[unsafe(no_mangle)]\npub extern \"system\" fn {name}() -> i32 {{\n    {body}\n}}\n")
}

pub(crate) fn import(module: &str, symbol: &str) -> String {
    format!(
        "#[link(name = \"{module}\", kind = \"raw-dylib\")]\n\
         unsafe extern \"system\" {{\n    fn {symbol}() -> i32;\n}}\n"
    )
}

/// A DLL's file name, source and forwarders.
pub(crate) type Fixture = (
    &'static str,
    String,
    &'static [(&'static str, &'static str)],
);

pub(crate) fn fixture_items(
    fixtures: &[Fixture],
    images: &[Vec<u8>],
) -> impl Iterator<Item = Item> {
    fixtures
        .iter()
        .zip(images)
        .map(|(&(file, _, _), image)| module(file, image))
}

pub(crate) fn build_fixtures(fixtures: &[Fixture]) -> Vec<Vec<u8>> {
    build_each(fixtures, |(file, source, forwarders)| {
        let name = Path::new(file)
            .file_stem()
            .and_then(|stem| stem.to_str())
            .expect("a DLL file name");
        build_forwarding_dll(name, source, forwarders)
    })
}

/// `build` of each of `inputs`, on threads of their own.
pub(crate) fn build_each<T: Sync>(
    inputs: &[T],
    build: impl Fn(&T) -> Vec<u8> + Sync,
) -> Vec<Vec<u8>> {
    thread::scope(|scope| {
        let builds: Vec<_> = inputs
            .iter()
            .map(|input| scope.spawn(|| build(input)))
            .collect();
        builds
            .into_iter()
            .map(|build| build.join().expect("building a fixture"))
            .collect()
    })
}
