//! The entry's TLS callbacks run as in the directory deployment: a package module's `DllMain`
//! edits the entry's TLS callback array, through an export of the entry, before the loader reads
//! the array, and callbacks in an execute-only section run once the runtime has started.

use std::fs;
use std::path::Path;
use std::process::Command;

use velamen_pe::{DirectoryIndex, PeFile, SectionCharacteristics, SectionHeader};
use velamen_testkit::Scratch;

use crate::common::{build, command_in, pack_with_runtime};

/// An entry without a CRT whose TLS directory points at slot `FIRST` of `CALLBACKS`, in the file
/// data of a section of its own: `first` and `third` with `--cfg array="two"`, `third` after an
/// empty slot with `array="gap"`, or nothing with `array="empty"`, each followed by empty slots;
/// or, ending the section, one empty slot with `array="end-empty"` or `"end-page"`, the last of
/// a page, or `third` after one with `array="end-gap"`; or, from the second slot, `third` after
/// an empty slot with `array="past-size"`, whose section the test cuts to a virtual size that
/// ends inside the first slot the directory names; or, ending the section, `first` with
/// `array="first-end"`, followed by `third` in `.tlsnxt`. A section `.tlsnxt` of its own may
/// follow the array's; `--cfg unlock="next"` or `"array"` makes it or the array's readable when
/// `edit.dll` initializes.
const APP: &str = r#"
#![no_std]
#![no_main]

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering};

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    unsafe { ExitProcess(101) }
}

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn ExitProcess(code: u32) -> !;
    fn GetStdHandle(id: u32) -> *mut c_void;
    fn WriteFile(file: *mut c_void, data: *const u8, len: u32, written: *mut u32, overlapped: *mut c_void) -> i32;
    fn CreateThread(attributes: *const c_void, stack: usize, start: extern "system" fn(*mut c_void) -> u32, parameter: *mut c_void, flags: u32, id: *mut u32) -> *mut c_void;
    fn ResumeThread(thread: *mut c_void) -> u32;
    fn WaitForSingleObject(handle: *mut c_void, milliseconds: u32) -> u32;
    fn GetCurrentThreadId() -> u32;
    fn VirtualProtect(address: *mut c_void, len: usize, protection: u32, old: *mut u32) -> i32;
}

#[link(name = "edit.dll", kind = "raw-dylib", modifiers = "+verbatim")]
unsafe extern "system" {
    fn edit_ready() -> u32;
}

type Callback = extern "system" fn(*mut c_void, u32, *mut c_void);

static CALLS: [AtomicU32; 9] = [const { AtomicU32::new(0) }; 9];
static WORKER: AtomicU32 = AtomicU32::new(0);

fn count(which: usize, reason: u32) {
    if reason == 0 {
        write(b"process detach\n");
    }
    if reason != 1 && unsafe { GetCurrentThreadId() } != WORKER.load(Ordering::Relaxed) {
        return;
    }
    if let Some(calls) = CALLS.get((which * 3 + reason as usize).wrapping_sub(1)) {
        calls.fetch_add(1, Ordering::Relaxed);
    }
}

#[allow(dead_code)]
extern "system" fn first(_: *mut c_void, reason: u32, _: *mut c_void) { count(0, reason) }
extern "system" fn second(_: *mut c_void, reason: u32, _: *mut c_void) { count(1, reason) }
#[allow(dead_code)]
extern "system" fn third(_: *mut c_void, reason: u32, _: *mut c_void) { count(2, reason) }

#[cfg(array = "two")]
const SLOTS: [Option<Callback>; 4] = [Some(first), Some(third), None, None];
#[cfg(array = "gap")]
const SLOTS: [Option<Callback>; 4] = [None, Some(third), None, None];
#[cfg(array = "empty")]
const SLOTS: [Option<Callback>; 4] = [None; 4];
#[cfg(array = "end-empty")]
const SLOTS: [Option<Callback>; 1] = [None];
#[cfg(array = "end-gap")]
const SLOTS: [Option<Callback>; 2] = [None, Some(third)];
#[cfg(array = "end-page")]
const SLOTS: [Option<Callback>; 512] = [None; 512];
#[cfg(array = "past-size")]
const SLOTS: [Option<Callback>; 4] = [None, None, Some(third), None];
#[cfg(array = "first-end")]
const SLOTS: [Option<Callback>; 512] = {
    let mut slots: [Option<Callback>; 512] = [None; 512];
    slots[511] = Some(first);
    slots
};

#[cfg(not(any(array = "end-page", array = "past-size", array = "first-end")))]
const FIRST: usize = 0;
#[cfg(any(array = "end-page", array = "first-end"))]
const FIRST: usize = 511;
#[cfg(array = "past-size")]
const FIRST: usize = 1;

/// Where the loader would read on from the array's last slot. Without a pointer in it, the
/// compiler emits its section before the array's.
#[cfg(not(array = "first-end"))]
const AFTER: [Option<Callback>; 2] = [None, Some(first)];
#[cfg(array = "first-end")]
const AFTER: [Option<Callback>; 2] = [Some(third), None];

#[unsafe(no_mangle)]
#[unsafe(link_section = ".tlsnxt")]
pub static mut NEXT: [Option<Callback>; 2] = AFTER;

#[unsafe(no_mangle)]
#[unsafe(link_section = ".tlsarr")]
pub static mut CALLBACKS: [Option<Callback>; SLOTS.len()] = SLOTS;

#[unsafe(no_mangle)]
pub static mut _tls_index: u32 = 0;

#[repr(C)]
pub struct Directory {
    start: usize,
    end: usize,
    index: *const u32,
    callbacks: *const Option<Callback>,
    zero_fill: u32,
    characteristics: u32,
}

unsafe impl Sync for Directory {}

/// Arrays a package module names in the directory, which the loader does not read.
static mut SWAPPED: [Option<Callback>; 4] = [Some(second), Some(first), None, None];
static mut GAPPED: [Option<Callback>; 4] = [None, Some(first), None, None];

#[unsafe(no_mangle)]
#[used]
pub static mut _tls_used: Directory = Directory {
    start: 0,
    end: 0,
    index: &raw const _tls_index,
    callbacks: (&raw const CALLBACKS).cast::<Option<Callback>>().wrapping_add(FIRST),
    zero_fill: 0,
    characteristics: 0,
};

/// 1 puts `second` in the first slot the directory names, 2 empties it, 3 puts `second` in the
/// second; 4 and 5 name `SWAPPED` and `GAPPED` in the directory instead; 6 and 7 make the
/// first slot's page no-access or a guard page.
#[unsafe(no_mangle)]
pub extern "system" fn edit_tls(edit: u32) {
    #[cfg(unlock = "next")]
    unsafe { VirtualProtect((&raw mut NEXT).cast(), 16, 2, &mut 0) };
    #[cfg(unlock = "array")]
    unsafe { VirtualProtect((&raw mut CALLBACKS).cast(), 8 * SLOTS.len(), 2, &mut 0) };
    let (at, value): (usize, Option<Callback>) = match edit {
        1 => (0, Some(second)),
        2 => (0, None),
        3 if SLOTS.len() > FIRST + 1 => (1, Some(second)),
        4 | 5 => {
            let array = if edit == 4 { &raw const SWAPPED } else { &raw const GAPPED };
            unsafe { (*&raw mut _tls_used).callbacks = array.cast() };
            return;
        }
        6 | 7 => {
            let slot = (&raw mut CALLBACKS).cast::<Option<Callback>>().wrapping_add(FIRST);
            unsafe { VirtualProtect(slot.cast(), 8, if edit == 6 { 1 } else { 0x102 }, &mut 0) };
            return;
        }
        _ => return,
    };
    let slots = (&raw mut CALLBACKS).cast::<Option<Callback>>().wrapping_add(FIRST);
    let len = 8 * (SLOTS.len() - FIRST);
    let mut old = 0;
    // The array may lie in a read-only section.
    unsafe {
        VirtualProtect(slots.cast(), len, 4, &mut old);
        slots.add(at).write(value);
        VirtualProtect(slots.cast(), len, old, &mut old);
    }
}

extern "system" fn worker(_: *mut c_void) -> u32 {
    0
}

fn write(text: &[u8]) {
    let mut written = 0;
    unsafe {
        WriteFile(GetStdHandle(-11_i32 as u32), text.as_ptr(), text.len() as u32, &mut written, ptr::null_mut())
    };
}

#[unsafe(no_mangle)]
pub extern "C" fn start() -> ! {
    let ready = unsafe { edit_ready() };
    let mut id = 0;
    // Suspended until its identifier is known.
    let thread = unsafe { CreateThread(ptr::null(), 0, worker, ptr::null_mut(), 4, &mut id) };
    WORKER.store(id, Ordering::Relaxed);
    unsafe { ResumeThread(thread) };
    unsafe { WaitForSingleObject(thread, u32::MAX) };
    write(b"calls");
    for calls in &CALLS {
        write(&[b' ', b'0' + calls.load(Ordering::Relaxed).min(9) as u8]);
    }
    let addresses = |array: [Option<Callback>; 4]| array.map(|slot| slot.map_or(0, |f| f as usize));
    let intact = unsafe {
        addresses((&raw const SWAPPED).read_volatile()) == addresses([Some(second), Some(first), None, None])
            && addresses((&raw const GAPPED).read_volatile()) == addresses([None, Some(first), None, None])
    };
    write(&[b' ', b'0' + ready.min(9) as u8, b' ', b'0' + u8::from(intact), b'\n']);
    unsafe { ExitProcess(0) }
}
"#;

const EDIT: &str = r#"
#![no_std]

use core::ffi::c_void;

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> Option<extern "system" fn(u32)>;
    fn GetEnvironmentVariableW(name: *const u16, buffer: *mut u16, size: u32) -> u32;
}

static mut READY: u32 = 0;

#[unsafe(no_mangle)]
pub extern "system" fn edit_ready() -> u32 {
    unsafe { READY }
}

#[unsafe(no_mangle)]
pub extern "system" fn _DllMainCRTStartup(_: *mut c_void, reason: u32, _: *mut c_void) -> i32 {
    if reason == 1 {
        let mut name = [0_u16; 22];
        for (unit, byte) in name.iter_mut().zip(b"VELAMEN_TEST_TLS_EDIT") {
            *unit = u16::from(*byte);
        }
        let mut value = [0_u16; 4];
        let len = unsafe { GetEnvironmentVariableW(name.as_ptr(), value.as_mut_ptr(), 4) };
        let edit = if len == 1 { u32::from(value[0]).wrapping_sub(u32::from(b'0')) } else { 0 };
        let entry = unsafe { GetModuleHandleW(core::ptr::null()) };
        if let Some(edit_tls) = unsafe { GetProcAddress(entry, b"edit_tls\0".as_ptr()) } {
            edit_tls(edit);
        }
        unsafe { READY = 1 };
    }
    1
}
"#;

/// The calls edits 0 to 3, 6 and 7 lead to on disk: `first`, `second` and `third`, each for the
/// process and for the thread's attach and detach, whether `edit.dll` initialized, and whether
/// the arrays the loader does not read stayed as they were. The loader ends its walk where it
/// faults reading a slot; after a guard page's fault it reads the slot for the thread.
const ON_DISK: [(&str, [&str; 6]); 15] = [
    (
        "two",
        [
            "calls 1 1 1 0 0 0 1 1 1 1 1",
            "calls 0 0 0 1 1 1 1 1 1 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 1 1 1 1 1 1 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 1 1 0 0 0 0 1 1 1 1",
        ],
    ),
    (
        "gap",
        [
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 1 1 1 1 1 1 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
        ],
    ),
    (
        "empty",
        [
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 1 1 1 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
        ],
    ),
    (
        "end-empty",
        [
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 1 1 1 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
        ],
    ),
    (
        "end-gap",
        [
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 1 1 1 1 1 1 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
        ],
    ),
    (
        "past-size",
        [
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 1 1 1 1 1 1 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
        ],
    ),
    // The page after the section is reserved; the loader faults reading it after `second`,
    // which ends its walk.
    (
        "end-page",
        [
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 1 1 1 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
        ],
    ),
    // `end-page` within a page-sized alignment, followed by `.tlsnxt` mapped no-access,
    // execute-only or write-only.
    (
        "before-none",
        [
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 1 1 1 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
        ],
    ),
    (
        "before-execute",
        [
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 1 1 1 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
        ],
    ),
    (
        "before-write",
        [
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 1 1 1 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
        ],
    ),
    // `end-page` mapped no-access, where the loader faults reading the first slot.
    (
        "locked-empty",
        [
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
        ],
    ),
    // `first-end`, whose `.tlsnxt` is mapped no-access until `edit.dll` makes it readable, which
    // the loader reads only after `first`.
    (
        "unlock",
        [
            "calls 1 1 1 0 0 0 1 1 1 1 1",
            "calls 0 0 0 1 1 1 1 1 1 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 1 1 1 0 0 0 1 1 1 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 1 1 0 0 0 0 1 1 1 1",
        ],
    ),
    // `first-end`, whose array is mapped no-access until `edit.dll` makes it readable.
    (
        "locked-first",
        [
            "calls 1 1 1 0 0 0 1 1 1 1 1",
            "calls 0 0 0 1 1 1 1 1 1 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 1 1 1 0 0 0 1 1 1 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 1 1 0 0 0 0 1 1 1 1",
        ],
    ),
    // `first-end` with `.tlsnxt` mapped no-access, where the loader faults after the first slot,
    // or execute-only.
    (
        "after-none",
        [
            "calls 1 1 1 0 0 0 0 0 0 1 1",
            "calls 0 0 0 1 1 1 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 1 1 1 0 0 0 0 0 0 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 1 1 0 0 0 0 0 0 1 1",
        ],
    ),
    (
        "after-execute",
        [
            "calls 1 1 1 0 0 0 1 1 1 1 1",
            "calls 0 0 0 1 1 1 1 1 1 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 1 1 1 0 0 0 1 1 1 1 1",
            "calls 0 0 0 0 0 0 0 0 0 1 1",
            "calls 0 1 1 0 0 0 0 1 1 1 1",
        ],
    ),
];

#[test]
#[ignore = "needs the x64 runtime image: cargo xtask build"]
fn package_modules_edit_the_tls_callback_array_before_the_loader_reads_it() {
    let scratch = Scratch::new("tls-slots");
    let edit = build(
        &scratch,
        "edit.dll",
        EDIT,
        &["--crate-type", "cdylib"],
        &["-NODEFAULTLIB", "-ENTRY:_DllMainCRTStartup"],
    );
    let not_a_directory = scratch.write("not-a-directory", b"");
    for ((array, on_disk), read_only) in ON_DISK
        .into_iter()
        .flat_map(|array| [(array, false), (array, true)])
    {
        let label = format!("{array}{}", if read_only { "-read-only" } else { "" });
        let dir = scratch.path(&label);
        let disk = dir.join("disk");
        fs::create_dir_all(&disk).unwrap();
        let case = Case::of(array);
        let cfg = format!("array=\"{}\"", case.layout);
        let unlock = case.unlock.map(|section| format!("unlock=\"{section}\""));
        let mut args = vec!["--crate-type", "bin", "--cfg", &cfg];
        if let Some(unlock) = &unlock {
            args.extend(["--cfg", unlock]);
        }
        let mut link = vec![
            "-NODEFAULTLIB",
            "-ENTRY:start",
            "-SUBSYSTEM:CONSOLE",
            "-INCLUDE:_tls_used",
            "-INCLUDE:NEXT",
            "-EXPORT:edit_tls",
        ];
        if read_only {
            link.push("-SECTION:.tlsarr,R");
        }
        if case.two_pages {
            link.push("-ALIGN:8192");
        }
        let app = build(&scratch, &format!("{label}.exe"), APP, &args, &link);
        case.apply(&app);
        fs::copy(app, disk.join("app.exe")).unwrap();
        fs::copy(&edit, disk.join("edit.dll")).unwrap();
        let entry = disk.join("app.exe");
        let product = pack_with_runtime(&dir, &entry, &["edit.dll"]);
        assert_eq!(
            Layout::of(&entry, &product),
            Layout::expected(array, read_only),
            "{label}"
        );
        // Where the runtime cannot start, nothing of the entry runs after the report, not even
        // a TLS callback for the detach.
        let output = Command::new(&product)
            .env("TMP", &not_a_directory)
            .env("TEMP", &not_a_directory)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(220), "{label}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("could not start its runtime"),
            "{label}: {output:?}"
        );
        assert_eq!(String::from_utf8_lossy(&output.stdout), "", "{label}");
        // A package module that names another array in the directory changes nothing the
        // loader calls.
        let [none, put, emptied, second, locked, guarded] = on_disk;
        let moved = [none; 2];
        let rows = [none, put, emptied, second]
            .into_iter()
            .chain(moved)
            .chain([locked, guarded]);
        for (edit, row) in rows.enumerate() {
            let on_disk = Printed::by(&scratch, &entry, edit);
            assert_eq!(
                on_disk.stdout.split(|&byte| byte == b'\n').next(),
                Some(row.as_bytes()),
                "{array}, edit {edit} on disk: {on_disk:?}"
            );
            let expected = packaged(array, edit).map_or(on_disk, |row| Printed {
                stdout: format!("{row}\n").into_bytes(),
                stderr: Vec::new(),
            });
            assert_eq!(
                Printed::by(&scratch, &product, edit),
                expected,
                "{array}, edit {edit} packaged"
            );
        }
    }
}

const CRT_APP: &str = r#"
use std::ffi::c_void;
use std::sync::atomic::{AtomicU32, Ordering};

#[cfg(package)]
#[link(name = "edit.dll", kind = "raw-dylib", modifiers = "+verbatim")]
unsafe extern "system" {
    fn edit_ready() -> u32;
}

static READ: AtomicU32 = AtomicU32::new(0);

unsafe extern "system" fn read_marker(_: *mut c_void, reason: u32, _: *mut c_void) {
    if reason == 1 {
        let marker = std::env::current_exe().map(|exe| exe.with_file_name("marker.txt"));
        let read = marker.and_then(std::fs::read).is_ok_and(|bytes| bytes == b"marker");
        READ.store(if read { 1 } else { 2 }, Ordering::Relaxed);
    }
}

#[used]
#[unsafe(link_section = ".CRT$XLM")]
static READ_MARKER: unsafe extern "system" fn(*mut c_void, u32, *mut c_void) = read_marker;

fn main() {
    #[cfg(package)]
    assert_eq!(unsafe { edit_ready() }, 1);
    std::process::exit(match READ.load(Ordering::Relaxed) {
        1 => 0,
        2 => 1,
        _ => 2,
    });
}
"#;

#[test]
#[ignore = "needs the x64 runtime image: cargo xtask build"]
fn tls_callbacks_in_an_execute_only_section_run_once_the_runtime_has_started() {
    let scratch = Scratch::new("tls-execute-only");
    let edit = build(
        &scratch,
        "edit.dll",
        EDIT,
        &["--crate-type", "cdylib"],
        &["-NODEFAULTLIB", "-ENTRY:_DllMainCRTStartup"],
    );
    for (package, guard) in [(false, false), (false, true), (true, false), (true, true)] {
        let label = format!(
            "{}{}",
            if package { "package" } else { "alone" },
            if guard { "-cfg" } else { "" }
        );
        let dir = scratch.path(&label);
        let disk = dir.join("disk");
        fs::create_dir_all(&disk).unwrap();
        // The static CRT, as the package has no `vcruntime140.dll`.
        let mut args = vec!["--crate-type", "bin", "-C", "target-feature=+crt-static"];
        if package {
            args.extend(["--cfg", "package"]);
        }
        if guard {
            args.extend(["-C", "control-flow-guard"]);
        }
        // The CRT's TLS callback array, with the rest of its `.CRT` tables, in a section that
        // may only be executed.
        let app = build(
            &scratch,
            &format!("{label}.exe"),
            CRT_APP,
            &args,
            &["-MERGE:.CRT=.tlsx", "-SECTION:.tlsx,E"],
        );
        let entry = disk.join("app.exe");
        fs::copy(app, &entry).unwrap();
        fs::write(disk.join("marker.txt"), "marker").unwrap();
        let mut files = vec!["marker.txt"];
        if package {
            fs::copy(&edit, disk.join("edit.dll")).unwrap();
            files.push("edit.dll");
        }
        let bytes = fs::read(&entry).unwrap();
        let pe = PeFile::parse(&bytes).unwrap();
        let callbacks = pe.tls().unwrap().unwrap().address_of_callbacks;
        let (_, section) = pe
            .section_for_rva(pe.va_to_rva(callbacks).unwrap())
            .unwrap();
        assert_eq!(
            (section.name_bytes(), section.characteristics.0),
            (&b".tlsx"[..], 0x2000_0040),
            "{label}"
        );
        let product = pack_with_runtime(&dir, &entry, &files);
        for exe in [&entry, &product] {
            let output = command_in(&scratch, exe).output().unwrap();
            assert_eq!(output.status.code(), Some(0), "{label}: {output:?}");
        }
    }
}

/// Where the entry's TLS callback array lies, in a section `.tlsarr` of its own, and whether
/// the product keeps the entry's TLS directory and so the array.
#[derive(Debug, PartialEq, Eq)]
struct Layout {
    /// The array's offset in the section.
    offset: u32,
    virtual_size: u32,
    writable: bool,
    section_alignment: u32,
    kept: bool,
}

impl Layout {
    fn of(entry: &Path, product: &Path) -> Self {
        let entry = fs::read(entry).unwrap();
        let entry = PeFile::parse(&entry).unwrap();
        let product = fs::read(product).unwrap();
        let product = PeFile::parse(&product).unwrap();
        let callbacks = entry.tls().unwrap().unwrap().address_of_callbacks;
        let rva = entry.va_to_rva(callbacks).unwrap();
        let (_, section) = entry.section_for_rva(rva).unwrap();
        assert_eq!(section.name_bytes(), b".tlsarr");
        Self {
            offset: rva - section.virtual_address,
            virtual_size: section.virtual_size,
            writable: section
                .characteristics
                .contains(SectionCharacteristics::WRITE),
            section_alignment: entry.optional_header().section_alignment,
            kept: product.directory(DirectoryIndex::Tls) == entry.directory(DirectoryIndex::Tls),
        }
    }

    /// The array alone takes the section. The product names an array of its own where Windows
    /// maps the first slot no-access, or past an empty one the next.
    fn expected(array: &'static str, read_only: bool) -> Self {
        let case = Case::of(array);
        let (offset, virtual_size) = match case.layout {
            "end-empty" => (0, 8),
            "end-gap" => (0, 16),
            "past-size" => (8, 12),
            "end-page" | "first-end" => (0xFF8, 0x1000),
            _ => (0, 32),
        };
        Self {
            offset,
            virtual_size,
            writable: !read_only && case.array_access.is_none(),
            section_alignment: if case.two_pages { 0x2000 } else { 0x1000 },
            kept: !matches!(
                array,
                "end-page" | "before-none" | "locked-empty" | "locked-first"
            ),
        }
    }
}

/// What the product prints for `array` after `edit` where it differs from the directory
/// deployment: an array of its own leaves out what the entry's holds.
fn packaged(array: &str, edit: usize) -> Option<&'static str> {
    match (array, edit) {
        ("end-page" | "before-none", 1) | ("locked-first", _) => {
            Some("calls 0 0 0 0 0 0 0 0 0 1 1")
        }
        _ => None,
    }
}

#[derive(Debug, Default)]
struct Case {
    /// `--cfg array`.
    layout: &'static str,
    /// `--cfg unlock`.
    unlock: Option<&'static str>,
    two_pages: bool,
    /// The virtual size the test cuts `.tlsarr` to; the loader still maps its file data up to
    /// the next page.
    virtual_size: Option<u32>,
    /// The access the test gives `.tlsarr` and `.tlsnxt`, which starts right after the page of
    /// `.tlsarr`: none, execute-only, or write-only, which Windows maps copy-on-write.
    array_access: Option<u32>,
    next_access: Option<u32>,
}

impl Case {
    fn of(array: &'static str) -> Self {
        const NONE: u32 = 0x0000_0040;
        const EXECUTE: u32 = 0x2000_0020;
        const WRITE: u32 = 0x8000_0040;
        let end_page = || Self {
            layout: "end-page",
            ..Self::default()
        };
        let first_end = || Self {
            layout: "first-end",
            ..Self::default()
        };
        match array {
            "end-page" => Self {
                two_pages: true,
                ..end_page()
            },
            "before-none" => Self {
                next_access: Some(NONE),
                ..end_page()
            },
            "before-execute" => Self {
                next_access: Some(EXECUTE),
                ..end_page()
            },
            "before-write" => Self {
                next_access: Some(WRITE),
                ..end_page()
            },
            "locked-empty" => Self {
                array_access: Some(NONE),
                ..end_page()
            },
            "unlock" => Self {
                unlock: Some("next"),
                next_access: Some(NONE),
                ..first_end()
            },
            "locked-first" => Self {
                unlock: Some("array"),
                array_access: Some(NONE),
                ..first_end()
            },
            "after-none" => Self {
                next_access: Some(NONE),
                ..first_end()
            },
            "after-execute" => Self {
                next_access: Some(EXECUTE),
                ..first_end()
            },
            "past-size" => Self {
                layout: "past-size",
                virtual_size: Some(12),
                ..Self::default()
            },
            layout => Self {
                layout,
                ..Self::default()
            },
        }
    }

    fn apply(&self, exe: &Path) {
        if let Some(size) = self.virtual_size {
            set_section_field(exe, b".tlsarr", 8, size);
        }
        if matches!(self.layout, "end-page" | "first-end") && !self.two_pages {
            let bytes = fs::read(exe).unwrap();
            let pe = PeFile::parse(&bytes).unwrap();
            let start = |name: &[u8]| {
                pe.sections()
                    .find(|section| section.name_bytes() == name)
                    .unwrap()
                    .virtual_address
            };
            assert_eq!(
                start(b".tlsnxt"),
                start(b".tlsarr") + 0x1000,
                "{}",
                exe.display()
            );
        }
        if let Some(access) = self.array_access {
            set_section_field(exe, b".tlsarr", 36, access);
        }
        if let Some(access) = self.next_access {
            set_section_field(exe, b".tlsnxt", 36, access);
        }
    }
}

fn set_section_field(exe: &Path, name: &[u8], field: usize, value: u32) {
    let mut bytes = fs::read(exe).unwrap();
    let pe = PeFile::parse(&bytes).unwrap();
    let index = pe
        .sections()
        .position(|section| section.name_bytes() == name)
        .unwrap();
    let at = pe.header_offsets().section_table + index * SectionHeader::SIZE + field;
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    fs::write(exe, bytes).unwrap();
}

/// What an entry writes, byte for byte, the lines for the process detach included.
#[derive(PartialEq, Eq)]
struct Printed {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

impl Printed {
    fn by(scratch: &Scratch, exe: &Path, edit: usize) -> Self {
        let output = command_in(scratch, exe)
            .env("VELAMEN_TEST_TLS_EDIT", edit.to_string())
            .current_dir(exe.parent().unwrap())
            .output()
            .unwrap();
        assert!(output.status.success(), "{}: {output:?}", exe.display());
        Self {
            stdout: output.stdout,
            stderr: output.stderr,
        }
    }
}

impl std::fmt::Debug for Printed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Printed")
            .field("stdout", &self.stdout.escape_ascii().to_string())
            .field("stderr", &self.stderr.escape_ascii().to_string())
            .finish()
    }
}
