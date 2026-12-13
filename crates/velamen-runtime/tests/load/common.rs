use std::ffi::{CStr, c_void};
use std::fs;
use std::mem::transmute;
use std::path::{Path, PathBuf};
use std::ptr;

use velamen_bootstrap::protocol::{SECTION_CHARACTERISTICS, SECTION_NAME, SECTION_RAW_SIZE};
use velamen_pe::{Machine, OptionalHeaderKind, PeFile};
use velamen_testkit::{Scratch, samples};
use windows_sys::Win32::Foundation::HMODULE;
use windows_sys::Win32::System::LibraryLoader::GetProcAddress;
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
};

use crate::loader;
use crate::rustc::rustc;

pub(super) struct Driver {
    pub(super) plugin: PathBuf,
    pub(super) core: PathBuf,
}

pub(super) fn driver() -> Driver {
    Driver {
        plugin: samples::require("x64/driver/net10.0/plugin.dll"),
        core: samples::require("x64/driver/net10.0/plugin_core.dll"),
    }
}

const MINIMAL_SOURCE: &str = r#"
#[unsafe(no_mangle)]
pub extern "system" fn answer() -> i32 {
    42
}
"#;

pub(super) fn minimal_dll() -> (Scratch, PathBuf) {
    build_dll("minimal", MINIMAL_SOURCE, &[])
}

/// [`minimal_dll`] with its sections aligned to `alignment`, which is below a page, so that its
/// file layout is its memory layout. It holds the static CRT, TLS and relocations.
pub(super) fn aligned_dll(alignment: u32) -> (Scratch, PathBuf) {
    let align = format!("link-arg=/ALIGN:{alignment}");
    build_dll(
        &format!("aligned{alignment}"),
        MINIMAL_SOURCE,
        &["-C", &align],
    )
}

/// A DLL named `name` without a CRT or imports, smaller than a page, whose `answer` reads a
/// relocated pointer, linked with `link_args`.
pub(super) fn tiny_dll(name: &str, link_args: &[&str]) -> (Scratch, PathBuf) {
    const SOURCE: &str = r#"
#![no_std]

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}

static TWO: i32 = 2;
static RELOCATED: &i32 = &TWO;

#[unsafe(no_mangle)]
pub extern "system" fn _DllMainCRTStartup(_: *mut u8, _: u32, _: *mut u8) -> i32 {
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn answer() -> i32 {
    // SAFETY: `RELOCATED` is a static that holds a reference to `TWO`.
    40 + unsafe { *core::ptr::read_volatile(&raw const RELOCATED) }
}
"#;
    let link_args: Vec<String> = ["/NODEFAULTLIB", "/ENTRY:_DllMainCRTStartup"]
        .iter()
        .chain(link_args)
        .map(|arg| format!("link-arg={arg}"))
        .collect();
    let mut flags = vec!["-C", "panic=abort"];
    for arg in &link_args {
        flags.extend(["-C", arg]);
    }
    build_dll(name, SOURCE, &flags)
}

/// Builds a CFG-instrumented DLL with a section alignment of two pages, so that Windows leaves
/// pages between its sections uncommitted, and with code, read-only data holding the IAT,
/// writable data ending in zero-filled pages, a writable executable section and a delay-load
/// IAT the loader protects.
pub(super) fn sections_dll() -> (Scratch, PathBuf) {
    const SOURCE: &str = r#"
use std::hint::black_box;

#[link(name = "version")]
unsafe extern "system" {
    fn GetFileVersionInfoSizeW(name: *const u16, handle: *mut u32) -> u32;
}

#[used]
#[unsafe(link_section = ".rwx")]
static mut CODE: [u8; 0x1800] = [0xC3; 0x1800];

#[unsafe(no_mangle)]
pub static mut ZEROED: [u8; 0x5000] = [0; 0x5000];

#[unsafe(no_mangle)]
pub extern "system" fn delayed() -> u32 {
    let mut handle = 0;
    unsafe { GetFileVersionInfoSizeW([0u16].as_ptr(), &mut handle) }
}

#[unsafe(no_mangle)]
pub extern "system" fn answer() -> i32 {
    unsafe { 42 + i32::from(black_box(CODE[0]) & black_box(ZEROED[0x4000])) }
}
"#;
    build_dll(
        "sections",
        SOURCE,
        &[
            "-C",
            "control-flow-guard=yes",
            "-C",
            "link-arg=/SECTION:.rwx,ERW",
            "-C",
            "link-arg=/ALIGN:0x2000",
            "-C",
            "link-arg=/DELAYLOAD:version.dll",
            "-C",
            "link-arg=delayimp.lib",
        ],
    )
}

pub(super) fn proc_address_ordinal(module: HMODULE, ordinal: u16) -> *const () {
    // SAFETY: `module` is loaded; a small ordinal is passed as `MAKEINTRESOURCE`.
    let address = unsafe { GetProcAddress(module, ptr::without_provenance(ordinal.into())) };
    address.map_or(ptr::null(), |address| address as *const ())
}

pub(super) fn call0(module: HMODULE, name: &CStr) -> i32 {
    let address = loader::proc(module, name);
    assert!(!address.is_null(), "the export {name:?} is missing");
    // SAFETY: the fixture exports this signature with the Windows x64 ABI.
    let function: extern "system" fn() -> i32 = unsafe { transmute(address) };
    function()
}

const CFG_SOURCE: &str = r#"
#[unsafe(no_mangle)]
pub extern "system" fn cfg_target() -> i32 {
    42
}

#[unsafe(no_mangle)]
pub extern "system" fn cfg_call(target: *const ()) -> i32 {
    let function: extern "system" fn() -> i32 = unsafe { std::mem::transmute(target) };
    function()
}

#[unsafe(no_mangle)]
pub extern "system" fn cfg_data_address() -> *const u8 {
    static DATA: [u8; 16] = [0x90; 16];
    DATA.as_ptr()
}
"#;

pub(super) fn cfg_dll() -> (Scratch, PathBuf) {
    build_dll("cfg", CFG_SOURCE, &["-C", "control-flow-guard=yes"])
}

/// [`cfg_dll`] with a section alignment of two pages, so that Windows leaves the page after
/// the headers uncommitted.
pub(super) fn aligned_cfg_dll() -> (Scratch, PathBuf) {
    build_dll(
        "aligned",
        CFG_SOURCE,
        &[
            "-C",
            "control-flow-guard=yes",
            "-C",
            "link-arg=/ALIGN:0x2000",
        ],
    )
}

/// [`cfg_dll`] with its sections aligned to 512 bytes, so that its file layout is its memory
/// layout.
pub(super) fn cfg_dll_aligned_below_a_page() -> (Scratch, PathBuf) {
    build_dll(
        "cfg512",
        CFG_SOURCE,
        &["-C", "control-flow-guard=yes", "-C", "link-arg=/ALIGN:512"],
    )
}

/// The variable in which [`held_cfg_dll`] stores its handle and the addresses of `cfg_call`,
/// `cfg_target` and its data.
pub(super) const HELD_VARIABLE: &str = "VELAMEN_TEST_LOAD_HELD";

/// [`cfg_dll`] whose `DllMain` takes a loader reference to its own image, which keeps it
/// mapped, stores [`HELD_VARIABLE`], then fails.
pub(super) fn held_cfg_dll() -> (Scratch, PathBuf) {
    const SOURCE: &str = r#"
#[link(name = "ntdll")]
unsafe extern "system" {
    fn LdrAddRefDll(flags: u32, module: *mut u8) -> i32;
}

#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub extern "system" fn DllMain(module: *mut u8, reason: u32, _: *mut u8) -> i32 {
    if reason != 1 {
        return 1;
    }
    if unsafe { LdrAddRefDll(0, module) } == 0 {
        let held = format!(
            "{} {} {} {}",
            module as usize,
            cfg_call as usize,
            cfg_target as usize,
            cfg_data_address() as usize
        );
        unsafe { std::env::set_var("VELAMEN_TEST_LOAD_HELD", held) };
    }
    0
}
"#;
    build_dll(
        "held",
        &(SOURCE.to_owned() + CFG_SOURCE),
        &["-C", "control-flow-guard=yes"],
    )
}

/// A DLL named `name` of nothing but an entry, linked by `rust-lld` with its sections and file
/// aligned to `alignment`, below a page: as small as a linker makes a DLL. It is built as a
/// binary crate, which exports nothing, where a `cdylib` would export its entry; its empty
/// `.data` is merged so that no header is set aside for it.
pub(super) fn entry_only_dll(name: &str, alignment: u32) -> (Scratch, PathBuf) {
    const SOURCE: &str = r#"
#![no_std]
#![no_main]

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}

#[unsafe(no_mangle)]
extern "system" fn _DllMainCRTStartup(_: *mut u8, _: u32, _: *mut u8) -> i32 {
    1
}
"#;
    let scratch = Scratch::new(&format!("load-{name}"));
    let alignments = [
        format!("link-arg=/ALIGN:{alignment}"),
        format!("link-arg=/FILEALIGN:{alignment}"),
    ];
    let mut args = vec![
        "--crate-type",
        "bin",
        "-C",
        "panic=abort",
        "-C",
        "opt-level=2",
    ];
    for arg in [
        "linker=rust-lld",
        "link-arg=/DLL",
        "link-arg=/NODEFAULTLIB",
        "link-arg=/ENTRY:_DllMainCRTStartup",
        "link-arg=/MERGE:.data=.text",
        "link-arg=/DEBUG:NONE",
    ]
    .into_iter()
    .chain(alignments.iter().map(String::as_str))
    {
        args.extend(["-C", arg]);
    }
    let dll = rustc(&scratch, &format!("{name}.dll"), SOURCE, args);
    (scratch, dll)
}

/// The static CRT keeps the fixture independent of the VC++ redistributable.
pub(super) fn build_dll(name: &str, source: &str, flags: &[&str]) -> (Scratch, PathBuf) {
    let scratch = Scratch::new(&format!("load-{name}"));
    let args = [
        &["--crate-type", "cdylib"],
        flags,
        &["-C", "target-feature=+crt-static", "-C", "opt-level=2"],
    ]
    .concat();
    let dll = rustc(&scratch, &format!("{name}.dll"), source, args);
    (scratch, dll)
}

/// The base address `base` taken for the rest of the process, so that a module preferring it
/// must be relocated; released when dropped.
pub(super) struct Reservation(*mut c_void);

impl Drop for Reservation {
    fn drop(&mut self) {
        // SAFETY: the range came from VirtualAlloc and no module uses it.
        unsafe { VirtualFree(self.0, 0, MEM_RELEASE) };
    }
}

/// `None` when something else already holds `base`.
pub(super) fn reserve(base: usize) -> Option<Reservation> {
    // SAFETY: the address is a reservation hint inside this process's address space.
    let address = unsafe {
        VirtualAlloc(
            base as *const c_void,
            0x1000,
            MEM_RESERVE | MEM_COMMIT,
            PAGE_READWRITE,
        )
    };
    if address.is_null() {
        return None;
    }
    let reservation = Reservation(address);
    (address as usize == base).then_some(reservation)
}

/// The placeholder carries the marker section and the geometry of `real`, from which its
/// headers are computed.
pub(super) fn check_placeholder_shape(
    placeholder: &Path,
    real: &PeFile<'_>,
    machine: Machine,
    kind: OptionalHeaderKind,
) {
    let bytes = fs::read(placeholder).expect("reading the placeholder failed");
    let size_headers = real
        .optional_header()
        .size_of_headers
        .max(0x400)
        .next_multiple_of(real.optional_header().file_alignment);
    assert_eq!(
        bytes.len(),
        usize::try_from(size_headers + 0x200).expect("the placeholder length")
    );
    let file = PeFile::parse(&bytes).expect("the placeholder is not a PE image");
    assert_eq!(file.file_header().machine, machine);
    assert_eq!(file.optional_header().kind, kind);
    assert_eq!(file.file_header().number_of_sections, 1);
    assert_eq!(file.optional_header().size_of_headers, size_headers);
    assert_eq!(
        file.optional_header().size_of_image,
        real.optional_header().size_of_image
    );
    assert_eq!(
        file.optional_header().image_base,
        real.optional_header().image_base
    );
    assert_eq!(
        file.optional_header().address_of_entry_point,
        real.optional_header().address_of_entry_point
    );
    assert_eq!(
        file.optional_header().section_alignment,
        real.optional_header().section_alignment
    );
    assert_eq!(
        file.optional_header().file_alignment,
        real.optional_header().file_alignment
    );
    assert_eq!(
        file.optional_header().dll_characteristics.0,
        real.optional_header().dll_characteristics.0 & !0x4000,
        "the placeholder keeps the loader characteristics but not CFG"
    );
    let section = file
        .sections()
        .next()
        .expect("the placeholder has no section");
    assert_eq!(section.name_bytes(), SECTION_NAME);
    assert_eq!(
        section.virtual_address,
        size_headers.next_multiple_of(real.optional_header().section_alignment)
    );
    assert_eq!(section.size_of_raw_data, SECTION_RAW_SIZE);
    assert_eq!(section.characteristics.0, SECTION_CHARACTERISTICS);
}
