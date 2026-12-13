//! Calls made inside a DLL load notification, which runs while the loader holds its notification
//! lock, as shim engines and other system code do. A package module that is loaded already and
//! package files behave as the same files on disk do, and map no image; loading a module that is
//! not loaded yet fails as it does from disk: the loader maps no new image while that lock is held.
//! The package bundles `coreclr.dll`, as a multi-file .NET application's does.

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::ptr;
use std::slice;

use velamen_pe::{ExportTarget, PeFile};
use velamen_runtime::hooks::RuntimeHooks;
use velamen_testkit::package::{file, module, write_package};
use velamen_testkit::pe::{AMD64, Pe};
use velamen_testkit::{Scratch, last_error, wide_z};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_NOT_FOUND, GENERIC_READ, HMODULE, INVALID_HANDLE_VALUE, UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, GetFileVersionInfoSizeW, GetFileVersionInfoW, OPEN_EXISTING,
    ReadFile,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleFileNameW, GetProcAddress};
use windows_sys::Win32::System::Memory::{MEM_IMAGE, MEMORY_BASIC_INFORMATION, VirtualQuery};

use crate::loader::{free, load, load_library, module_file_name, module_handle};
use crate::service::service;
use crate::version_info::{dll, version as version_resource};

const DATA: &[u8] = b"read in a notification";

/// `LDR_DLL_NOTIFICATION_REASON_LOADED`.
const LOADED: u32 = 1;

/// `LDR_DLL_LOADED_NOTIFICATION_DATA`.
#[repr(C)]
struct NotificationData {
    _flags: u32,
    _full_name: *const UNICODE_STRING,
    base_name: *const UNICODE_STRING,
    _base: *mut c_void,
    _size: u32,
}

type Notification = unsafe extern "system" fn(u32, *const NotificationData, *mut c_void);

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn LdrRegisterDllNotification(
        flags: u32,
        function: Notification,
        context: *mut c_void,
        cookie: *mut *mut c_void,
    ) -> i32;
    fn LdrUnregisterDllNotification(cookie: *mut c_void) -> i32;
}

/// What the calls made in the notification returned; paths are relative to the directory.
#[derive(Debug, PartialEq, Eq)]
struct Observed {
    /// Whether `LoadLibraryW` of the loaded module returned its handle, or the last error.
    load_again: Result<bool, u32>,
    handle_found: bool,
    /// The offset of the export `Func` from the module's base.
    export: Option<usize>,
    file_name: Result<String, u32>,
    data: Result<Vec<u8>, u32>,
    version: Result<Vec<u8>, u32>,
    /// The bases of images mapped or unmapped meanwhile.
    images_changed: Vec<usize>,
    fresh: Result<(), u32>,
    fresh_found: bool,
    fresh_images_changed: Vec<usize>,
}

struct Probe {
    directory: PathBuf,
    trigger: Vec<u16>,
    loaded: HMODULE,
    observed: Option<Observed>,
    /// References taken in the notification, released after it.
    taken: Vec<HMODULE>,
}

unsafe extern "system" fn notified(
    reason: u32,
    data: *const NotificationData,
    context: *mut c_void,
) {
    if reason != LOADED {
        return;
    }
    // SAFETY: the loader passes the loaded notification's data with this reason.
    let data = unsafe { &*data };
    // SAFETY: as above.
    let name = unsafe { &*data.base_name };
    // SAFETY: the name's buffer holds `Length` bytes.
    let name = unsafe { slice::from_raw_parts(name.Buffer, usize::from(name.Length / 2)) };
    // SAFETY: the context is the probe `load_trigger` registered and keeps alive meanwhile;
    // this thread is the only one that loads the trigger.
    let probe = unsafe { &mut *context.cast::<Probe>() };
    if name == probe.trigger.as_slice() && probe.observed.is_none() {
        probe.observed = Some(probe.call());
    }
}

impl Probe {
    fn path(&self, name: &str) -> Vec<u16> {
        wide_z(self.directory.join(name).to_str().unwrap())
    }

    /// Records instead of asserting: a panic cannot unwind out of the notification.
    fn call(&mut self) -> Observed {
        let before = images();
        let again = load_library(&self.path("loaded.dll"));
        let load_again = if again.is_null() {
            Err(last_error())
        } else {
            self.taken.push(again);
            Ok(again == self.loaded)
        };
        let export = export_offset(self.loaded);
        let file_name = self.file_name();
        let data = read(&self.path("data.txt"));
        let version = version(&self.path("versioned.bin"));
        let images_changed = changed(&before, &images());

        let before = images();
        let fresh = load_library(&self.path("fresh.dll"));
        let fresh = if fresh.is_null() {
            Err(last_error())
        } else {
            self.taken.push(fresh);
            Ok(())
        };
        Observed {
            load_again,
            handle_found: module_handle("loaded.dll") == self.loaded,
            export,
            file_name,
            data,
            version,
            images_changed,
            fresh,
            fresh_found: !module_handle("fresh.dll").is_null(),
            fresh_images_changed: changed(&before, &images()),
        }
    }

    fn file_name(&self) -> Result<String, u32> {
        let mut buffer = [0u16; 512];
        // SAFETY: `buffer` is writable for its length.
        let length = unsafe {
            GetModuleFileNameW(
                self.loaded,
                buffer.as_mut_ptr(),
                u32::try_from(buffer.len()).unwrap(),
            )
        };
        if length == 0 {
            return Err(last_error());
        }
        let name = String::from_utf16_lossy(&buffer[..usize::try_from(length).unwrap()]);
        let prefix = format!("{}\\", self.directory.display());
        Ok(name.strip_prefix(&prefix).unwrap_or(&name).to_owned())
    }
}

fn export_offset(module: HMODULE) -> Option<usize> {
    // SAFETY: `module` is loaded and the name is NUL-terminated.
    let function = unsafe { GetProcAddress(module, c"Func".as_ptr().cast()) }?;
    (function as usize).checked_sub(module as usize)
}

fn read(path: &[u16]) -> Result<Vec<u8>, u32> {
    // SAFETY: the path is NUL-terminated; no security attributes or template are passed.
    let file = unsafe {
        CreateFileW(
            path.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    if file == INVALID_HANDLE_VALUE {
        return Err(last_error());
    }
    let mut buffer = [0u8; 64];
    let mut read = 0;
    // SAFETY: `buffer` is writable for its length and `file` is open for reading.
    let ok = unsafe {
        ReadFile(
            file,
            buffer.as_mut_ptr(),
            u32::try_from(buffer.len()).unwrap(),
            &raw mut read,
            ptr::null_mut(),
        )
    };
    let result = if ok == 0 {
        Err(last_error())
    } else {
        Ok(buffer[..usize::try_from(read).unwrap()].to_vec())
    };
    // SAFETY: `file` was opened above and is closed once.
    unsafe { CloseHandle(file) };
    result
}

fn version(path: &[u16]) -> Result<Vec<u8>, u32> {
    // SAFETY: the path is NUL-terminated and no handle is asked for.
    let size = unsafe { GetFileVersionInfoSizeW(path.as_ptr(), ptr::null_mut()) };
    if size == 0 {
        return Err(last_error());
    }
    let mut block = vec![0u8; usize::try_from(size).unwrap()];
    // SAFETY: the path is NUL-terminated and `block` holds `size` bytes.
    let ok = unsafe { GetFileVersionInfoW(path.as_ptr(), 0, size, block.as_mut_ptr().cast()) };
    if ok == 0 {
        return Err(last_error());
    }
    Ok(block)
}

fn images() -> Vec<usize> {
    let mut bases = Vec::new();
    let mut address = 0usize;
    loop {
        let mut info = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: `info` is writable for its size, and the address is only queried.
        let written = unsafe {
            VirtualQuery(
                address as *const c_void,
                &raw mut info,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if written == 0 {
            return bases;
        }
        if info.Type == MEM_IMAGE && info.BaseAddress == info.AllocationBase {
            bases.push(info.BaseAddress as usize);
        }
        address = info.BaseAddress as usize + info.RegionSize;
    }
}

fn export_rva(image: &[u8]) -> usize {
    let file = PeFile::parse(image).expect("a PE image");
    let export = file
        .exports()
        .expect("an export directory")
        .and_then(|exports| exports.by_name(b"Func").expect("an export table"))
        .expect("the fixture exports Func");
    let ExportTarget::Rva(rva) = export.target else {
        panic!("Func is forwarded");
    };
    usize::try_from(rva).unwrap()
}

fn changed(before: &[usize], after: &[usize]) -> Vec<usize> {
    let mut changed: Vec<usize> = before
        .iter()
        .filter(|base| !after.contains(base))
        .chain(after.iter().filter(|base| !before.contains(base)))
        .copied()
        .collect();
    changed.sort_unstable();
    changed
}

/// Loads `trigger` with the probe registered for its load notification, and checks that what
/// could not load in the notification loads after it.
fn load_trigger(directory: &Path, trigger: &Path) -> Observed {
    let loaded = load(&wide_z(directory.join("loaded.dll").to_str().unwrap()));
    let mut probe = Probe {
        directory: directory.to_owned(),
        trigger: trigger
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .encode_utf16()
            .collect(),
        loaded,
        observed: None,
        taken: Vec::new(),
    };
    let mut cookie = ptr::null_mut();
    // SAFETY: `notified` has the notification ABI, and `probe` outlives the registration.
    let status = unsafe {
        LdrRegisterDllNotification(0, notified, (&raw mut probe).cast(), &raw mut cookie)
    };
    assert!(
        status >= 0,
        "LdrRegisterDllNotification failed: {status:#x}"
    );
    let trigger = load(&wide_z(trigger.to_str().unwrap()));
    // SAFETY: the cookie is the registration above.
    let status = unsafe { LdrUnregisterDllNotification(cookie) };
    assert!(
        status >= 0,
        "LdrUnregisterDllNotification failed: {status:#x}"
    );
    free(trigger);
    for module in probe.taken.drain(..) {
        free(module);
    }

    let fresh = directory.join("fresh.dll");
    let module = load(&wide_z(fresh.to_str().unwrap()));
    assert_eq!(module_file_name(module), fresh.to_str().unwrap());
    free(module);
    free(loaded);
    probe.observed.expect("the trigger's load was not notified")
}

/// A `VS_VERSIONINFO` of version 1.2.3.4 without children.
fn version_block() -> Vec<u8> {
    let mut block: Vec<u8> = [92u16, 52, 0]
        .into_iter()
        .chain("VS_VERSION_INFO\0".encode_utf16())
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect();
    let fixed = [
        0xFEEF_04BD,
        0x0001_0000,
        0x0001_0002,
        0x0003_0004,
        0x0001_0002,
        0x0003_0004,
        0x3F,
        0,
        0x0004_0004,
        2,
        0,
        0,
        0,
    ];
    block.extend(fixed.into_iter().flat_map(u32::to_le_bytes));
    assert_eq!(block.len(), 92);
    block
}

pub(crate) fn run() {
    let fixture = Pe::dll().exports(&["Func"]).build();
    let block = version_block();
    let versioned = dll(AMD64, vec![version_resource(0x409, block.clone())], &[]);
    let triggers = Scratch::new("notification-triggers");
    let trigger = Pe::dll().build();

    let disk = Scratch::new("notification-disk");
    for (name, bytes) in [
        ("loaded.dll", fixture.as_slice()),
        ("fresh.dll", &fixture),
        ("data.txt", DATA),
        ("versioned.bin", &versioned),
    ] {
        disk.write(name, bytes);
    }
    let on_disk = load_trigger(&disk, &triggers.write("disk_trigger.dll", &trigger));
    // Windows sizes the buffer for two copies and a signature, and writes one copy and `FE2X`.
    let mut version = [block.as_slice(), b"FE2X", &block].concat();
    version[block.len() + 4..].fill(0);
    let expected = Observed {
        load_again: Ok(true),
        handle_found: true,
        export: Some(export_rva(&fixture)),
        file_name: Ok("loaded.dll".to_owned()),
        data: Ok(DATA.to_vec()),
        version: Ok(version),
        images_changed: Vec::new(),
        // From the loader's `STATUS_NOT_FOUND`.
        fresh: Err(ERROR_NOT_FOUND),
        fresh_found: false,
        fresh_images_changed: Vec::new(),
    };
    assert_eq!(on_disk, expected);

    let scratch = Scratch::new("notification");
    let product = scratch.path("notification.pkg");
    write_package(
        &product,
        &[
            file("coreclr.dll", b"not loaded"),
            module("loaded.dll", &fixture),
            module("fresh.dll", &fixture),
            file("data.txt", DATA),
            file("versioned.bin", &versioned),
        ],
    );
    let mut hooks =
        RuntimeHooks::install(service(&product, &scratch)).expect("installing the hooks failed");
    let packaged = load_trigger(&scratch, &triggers.write("package_trigger.dll", &trigger));
    hooks.restore().expect("restoring the hooks failed");
    assert_eq!(packaged, on_disk);
}
