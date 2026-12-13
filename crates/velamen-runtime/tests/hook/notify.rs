use std::ffi::c_void;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

use velamen_runtime::hook::{DllEvent, DllNotifications, Module};
use velamen_testkit::Scratch;
use velamen_testkit::pe::Pe;
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_IMAGE, MEMORY_BASIC_INFORMATION, VirtualQuery,
};

use crate::loader::Library;

static LOADED: AtomicUsize = AtomicUsize::new(0);
static UNLOADED: AtomicU8 = AtomicU8::new(NOT_REPORTED);

const NOT_REPORTED: u8 = 0;
const MAPPED: u8 = 1;
const UNMAPPED: u8 = 2;

/// An IAT hook set restores its patches under the lock its unload notifications wait for,
/// which keeps every patched image mapped only if Windows unmaps an image after notifying.
pub(super) fn an_unloading_module_is_still_mapped() {
    let scratch = Scratch::new("notify-unload");
    let path = scratch.write("notified.dll", &Pe::dll().exports(&["Func"]).build());
    let mut notifications = DllNotifications::register(|event| match event {
        DllEvent::Loaded(loaded)
            if String::from_utf16_lossy(loaded.name).ends_with("\\notified.dll") =>
        {
            LOADED.store(loaded.base as usize, Ordering::SeqCst);
        }
        DllEvent::Unloaded(base) if base == LOADED.load(Ordering::SeqCst) => {
            let state = if mapped_image(base) { MAPPED } else { UNMAPPED };
            UNLOADED.store(state, Ordering::SeqCst);
        }
        _ => {}
    })
    .expect("registering the notifications failed");

    let library = Library::load_searching(&path);
    let base = Module::by_name("notified.dll")
        .expect("the module is loaded")
        .base_address();
    assert_eq!(
        LOADED.load(Ordering::SeqCst),
        base,
        "the load was not reported"
    );
    drop(library);
    assert_eq!(
        UNLOADED.load(Ordering::SeqCst),
        MAPPED,
        "the unload was not reported while the image was mapped"
    );
    assert!(!mapped_image(base), "the image stayed mapped");
    notifications
        .unregister()
        .expect("unregistering the notifications failed");
}

fn mapped_image(base: usize) -> bool {
    let mut info = MEMORY_BASIC_INFORMATION::default();
    // SAFETY: `info` is writable for its size, and the address is only queried.
    let written = unsafe {
        VirtualQuery(
            base as *const c_void,
            &raw mut info,
            size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    written != 0
        && info.State == MEM_COMMIT
        && info.Type == MEM_IMAGE
        && info.AllocationBase as usize == base
}
