//! DLLs whose sections are aligned below a page, where the file layout is the memory layout,
//! load from the package and answer as from disk: TLS, its callbacks, `DllMain` and relocated
//! data included, at a random base or, without ASLR, at the preferred one.

use std::path::Path;

use velamen_pe::PeFile;
use velamen_runtime::hooks::RuntimeHooks;
use velamen_testkit::package::{Item, module, write_package};
use velamen_testkit::{Scratch, wide_z};
use windows_sys::Win32::Foundation::HMODULE;

use crate::common::{build_dll_with, build_each};
use crate::loader::{call, free, load, proc};
use crate::service::service;

const SOURCE: &str = r#"
use std::cell::Cell;
use std::ffi::c_void;
use std::sync::atomic::{AtomicI32, Ordering};

static ATTACHED: AtomicI32 = AtomicI32::new(0);
static CALLBACKS: AtomicI32 = AtomicI32::new(0);
static TWO: i32 = 2;
static RELOCATED: &i32 = &TWO;

thread_local! {
    static SLOT: Cell<i32> = const { Cell::new(40) };
}

#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub extern "system" fn DllMain(_: *mut c_void, reason: u32, _: *mut c_void) -> i32 {
    if reason == 1 {
        ATTACHED.fetch_add(1, Ordering::Relaxed);
    }
    1
}

unsafe extern "system" fn callback(_: *mut c_void, reason: u32, _: *mut c_void) {
    if reason == 1 {
        CALLBACKS.fetch_add(1, Ordering::Relaxed);
    }
}

#[used]
#[unsafe(link_section = ".CRT$XLM")]
static CALLBACK: unsafe extern "system" fn(*mut c_void, u32, *mut c_void) = callback;

/// A thread's own slot plus the relocated value.
#[unsafe(no_mangle)]
pub extern "system" fn answer() -> i32 {
    let thread = std::thread::spawn(|| {
        SLOT.set(SLOT.get() + *std::hint::black_box(RELOCATED));
        SLOT.get()
    });
    thread.join().unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "system" fn attached() -> i32 {
    ATTACHED.load(Ordering::Relaxed)
}

#[unsafe(no_mangle)]
pub extern "system" fn callbacks() -> i32 {
    CALLBACKS.load(Ordering::Relaxed)
}
"#;

/// File names and linker arguments.
const FIXTURES: [(&str, &[&str]); 4] = [
    ("aligned_512.dll", &["/ALIGN:512"]),
    ("aligned_128.dll", &["/ALIGN:128"]),
    ("aligned_2048.dll", &["/ALIGN:2048"]),
    ("fixed_512.dll", &["/ALIGN:512", "/DYNAMICBASE:NO"]),
];

/// What the module answers, and whether it lies at its preferred base.
fn observe(path: &Path, preferred: u64) -> ([i32; 3], bool) {
    let module: HMODULE = load(&wide_z(path.to_str().expect("a Unicode path")));
    let answers = [c"answer", c"attached", c"callbacks"].map(|name| call(proc(module, name)));
    free(module);
    (answers, module as u64 == preferred)
}

pub(crate) fn like_disk() {
    let images = build_each(&FIXTURES, |(file, link)| {
        let codegen: Vec<String> = link.iter().map(|arg| format!("link-arg={arg}")).collect();
        let stem = file.trim_end_matches(".dll");
        build_dll_with(stem, SOURCE, &codegen)
    });
    let preferred: Vec<u64> = images
        .iter()
        .map(|image| {
            let header = *PeFile::parse(image).expect("a PE image").optional_header();
            assert!(header.section_alignment < 0x1000);
            header.image_base
        })
        .collect();
    let disk = Scratch::new("section-alignment-disk");
    let on_disk: Vec<_> = FIXTURES
        .iter()
        .zip(&images)
        .zip(&preferred)
        .map(|(((file, link), image), &base)| {
            let observed = observe(&disk.write(file, image), base);
            assert_eq!(
                observed,
                ([42, 1, 1], link.contains(&"/DYNAMICBASE:NO")),
                "{file} on disk"
            );
            observed
        })
        .collect();

    let scratch = Scratch::new("section-alignment");
    let product = scratch.path("aligned.pkg");
    let items: Vec<Item> = FIXTURES
        .iter()
        .zip(&images)
        .map(|(&(file, _), image)| module(file, image))
        .collect();
    write_package(&product, &items);
    let mut hooks =
        RuntimeHooks::install(service(&product, &scratch)).expect("installing the hooks failed");
    for (((file, _), &base), on_disk) in FIXTURES.iter().zip(&preferred).zip(on_disk) {
        assert_eq!(observe(&scratch.path(file), base), on_disk, "{file}");
    }
    hooks.restore().expect("restoring the hooks failed");
}
