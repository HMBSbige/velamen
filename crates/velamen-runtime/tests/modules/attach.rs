use std::mem::transmute;

use velamen_runtime::hooks::RuntimeHooks;
use velamen_testkit::package::{file, module, write_package};
use velamen_testkit::{Scratch, wide_z};

use crate::common::build_dll;
use crate::loader::{free, load, proc};
use crate::service::service;

const FILE_VARIABLE: &str = "VELAMEN_TEST_ATTACH_FILE";
const DATA: &[u8] = b"read by DllMain from the package";

const SOURCE: &str = r#"
use std::sync::atomic::{AtomicI64, Ordering};

static READ: AtomicI64 = AtomicI64::new(i64::MIN);

#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub extern "system" fn DllMain(_: *mut u8, reason: u32, _: *mut u8) -> i32 {
    if reason == 1 {
        let read = std::env::var_os("VELAMEN_TEST_ATTACH_FILE")
            .and_then(|path| std::fs::read(path).ok())
            .map_or(-1, |data| data.len() as i64);
        READ.store(read, Ordering::Relaxed);
    }
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn attach_read() -> i64 {
    READ.load(Ordering::Relaxed)
}
"#;

pub(crate) fn run() {
    let fixture = build_dll("attach", SOURCE);
    let scratch = Scratch::new("attach");
    let product = scratch.path("attach.pkg");
    write_package(
        &product,
        &[module("attach.dll", &fixture), file("attach.txt", DATA)],
    );
    let service = service(&product, &scratch);
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");
    // SAFETY: no other test thread reads or writes the environment while this child runs.
    unsafe { std::env::set_var(FILE_VARIABLE, scratch.path("attach.txt")) };

    let module = load(&wide_z(scratch.path("attach.dll").to_str().unwrap()));
    let read = proc(module, c"attach_read");
    assert!(!read.is_null(), "the fixture exports attach_read");
    // SAFETY: the fixture exports this signature with the Windows x64 ABI.
    let read: extern "system" fn() -> i64 = unsafe { transmute(read) };
    assert_eq!(
        read(),
        i64::try_from(DATA.len()).unwrap(),
        "DllMain did not read the package file"
    );

    free(module);
    // SAFETY: no other test thread reads or writes the environment while this child runs.
    unsafe { std::env::remove_var(FILE_VARIABLE) };
    hooks.restore().expect("restoring the hooks failed");
}
