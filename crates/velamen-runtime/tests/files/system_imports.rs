//! System modules call file functions through imports they bound before the hooks exist: the
//! dynamic UCRT's stream, `_dup`, `stat` and find functions (`CreateFileW`, `DuplicateHandle` of
//! an inheritable copy, `GetFileAttributesExW`, `FindFirstFileExW`) and kernelbase's
//! `CreateFile2` (`NtCreateFile`). A packaged file reached
//! through them reads as the same file on disk does, also in a package that bundles
//! `coreclr.dll`, as a multi-file .NET application's does.

use std::ffi::c_void;
use std::path::Path;
use std::ptr;

use velamen_runtime::hooks::RuntimeHooks;
use velamen_testkit::package::file;
use velamen_testkit::{Scratch, wide_z};
use windows_sys::Win32::Foundation::{GENERIC_READ, HMODULE};
use windows_sys::Win32::Storage::FileSystem::{CreateFile2, FILE_SHARE_READ, OPEN_EXISTING};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;

use crate::common::{export, load_service, read_opened};

const NAME: &str = "Data File.txt";
const DATA: &[u8] = b"packaged data, read through a system module";

/// `struct _stat64` of the UCRT.
#[repr(C)]
#[derive(Default)]
struct Stat {
    dev: u32,
    ino: u16,
    mode: u16,
    nlink: i16,
    uid: i16,
    gid: i16,
    rdev: u32,
    size: i64,
    times: [i64; 3],
}

/// `struct _wfinddata64_t` of the UCRT.
#[repr(C)]
struct FindData {
    attributes: u32,
    times: [i64; 3],
    size: i64,
    name: [u16; 260],
}

/// `_S_IFMT`, the file type bits of a mode. The permission bits differ: packaged files are
/// read-only.
const FILE_TYPE: u16 = 0o170_000;

type WideOpen = unsafe extern "C" fn(*const u16, *const u16) -> *mut c_void;
type StreamRead = unsafe extern "C" fn(*mut c_void, usize, usize, *mut c_void) -> usize;
type StreamClose = unsafe extern "C" fn(*mut c_void) -> i32;
type WideStat = unsafe extern "C" fn(*const u16, *mut Stat) -> i32;
type WideFindFirst = unsafe extern "C" fn(*const u16, *mut FindData) -> isize;
type FindClose = unsafe extern "C" fn(isize) -> i32;
type Errno = unsafe extern "C" fn() -> *mut i32;
type FileNumber = unsafe extern "C" fn(*mut c_void) -> i32;
type Duplicate = unsafe extern "C" fn(i32) -> i32;
type DescriptorRead = unsafe extern "C" fn(i32, *mut c_void, u32) -> i32;
type DescriptorClose = unsafe extern "C" fn(i32) -> i32;

/// The system functions under test, resolved before the hooks exist.
struct System {
    wfopen: WideOpen,
    fread: StreamRead,
    fclose: StreamClose,
    wstat64: WideStat,
    wfindfirst64: WideFindFirst,
    findclose: FindClose,
    errno: Errno,
    fileno: FileNumber,
    dup: Duplicate,
    read: DescriptorRead,
    close: DescriptorClose,
    create_file2: CreateFile2,
}

/// A failure is the `errno` or the last error.
#[derive(Debug, PartialEq, Eq)]
struct Observed {
    wfopen: Result<Vec<u8>, i32>,
    dup: Result<Vec<u8>, i32>,
    wstat64: Result<(u16, i64), i32>,
    wfindfirst64: Result<(String, i64), i32>,
    create_file2: Result<Vec<u8>, u32>,
}

fn module(name: &str) -> HMODULE {
    // SAFETY: the name is NUL-terminated.
    let module = unsafe { GetModuleHandleW(wide_z(name).as_ptr()) };
    assert!(!module.is_null(), "{name} is not loaded");
    module
}

impl System {
    /// The UCRT must be loaded already, so that it bound its imports before the hooks exist.
    fn resolve() -> Self {
        let ucrt = module("ucrtbase.dll");
        let kernel32 = module("kernel32.dll");
        Self {
            // SAFETY: each type below is the signature of its export.
            wfopen: unsafe { export(ucrt, c"_wfopen") }.unwrap(),
            // SAFETY: as above.
            fread: unsafe { export(ucrt, c"fread") }.unwrap(),
            // SAFETY: as above.
            fclose: unsafe { export(ucrt, c"fclose") }.unwrap(),
            // SAFETY: as above.
            wstat64: unsafe { export(ucrt, c"_wstat64") }.unwrap(),
            // SAFETY: as above.
            wfindfirst64: unsafe { export(ucrt, c"_wfindfirst64") }.unwrap(),
            // SAFETY: as above.
            findclose: unsafe { export(ucrt, c"_findclose") }.unwrap(),
            // SAFETY: as above.
            errno: unsafe { export(ucrt, c"_errno") }.unwrap(),
            // SAFETY: as above.
            fileno: unsafe { export(ucrt, c"_fileno") }.unwrap(),
            // SAFETY: as above.
            dup: unsafe { export(ucrt, c"_dup") }.unwrap(),
            // SAFETY: as above.
            read: unsafe { export(ucrt, c"_read") }.unwrap(),
            // SAFETY: as above.
            close: unsafe { export(ucrt, c"_close") }.unwrap(),
            // SAFETY: as above.
            create_file2: unsafe { export(kernel32, c"CreateFile2") }.unwrap(),
        }
    }

    fn observe(&self, root: &Path) -> Observed {
        let path = wide_z(root.join(NAME).to_str().unwrap());
        Observed {
            wfopen: self.read_stream(&path),
            dup: self.read_duplicate(&path),
            wstat64: self.stat(&path),
            wfindfirst64: self.find(&wide_z(root.join("*.txt").to_str().unwrap())),
            create_file2: self.read_created(&path),
        }
    }

    fn errno(&self) -> i32 {
        // SAFETY: `_errno` takes nothing.
        let errno = unsafe { (self.errno)() };
        // SAFETY: `_errno` returns the address of this thread's `errno`.
        unsafe { *errno }
    }

    fn read_stream(&self, path: &[u16]) -> Result<Vec<u8>, i32> {
        // SAFETY: both strings are NUL-terminated.
        let stream = unsafe { (self.wfopen)(path.as_ptr(), wide_z("rb").as_ptr()) };
        if stream.is_null() {
            return Err(self.errno());
        }
        let mut bytes = Vec::new();
        let mut buffer = [0u8; 16];
        loop {
            // SAFETY: `buffer` is writable for its length and `stream` is open.
            let read = unsafe { (self.fread)(buffer.as_mut_ptr().cast(), 1, buffer.len(), stream) };
            if read == 0 {
                break;
            }
            bytes.extend_from_slice(&buffer[..read]);
        }
        // SAFETY: `stream` is open and is closed once.
        assert_eq!(unsafe { (self.fclose)(stream) }, 0);
        Ok(bytes)
    }

    fn read_duplicate(&self, path: &[u16]) -> Result<Vec<u8>, i32> {
        // SAFETY: both strings are NUL-terminated.
        let stream = unsafe { (self.wfopen)(path.as_ptr(), wide_z("rb").as_ptr()) };
        if stream.is_null() {
            return Err(self.errno());
        }
        // SAFETY: `stream` is open.
        let descriptor = unsafe { (self.fileno)(stream) };
        // SAFETY: `descriptor` is the stream's open descriptor.
        let copy = unsafe { (self.dup)(descriptor) };
        let result = if copy == -1 {
            Err(self.errno())
        } else {
            let mut buffer = [0u8; 256];
            // SAFETY: `buffer` is writable for its length and `copy` is open.
            let read = unsafe {
                (self.read)(
                    copy,
                    buffer.as_mut_ptr().cast(),
                    u32::try_from(buffer.len()).unwrap(),
                )
            };
            // SAFETY: `copy` is open and is closed once.
            assert_eq!(unsafe { (self.close)(copy) }, 0);
            usize::try_from(read)
                .map(|read| buffer[..read].to_vec())
                .map_err(|_| self.errno())
        };
        // SAFETY: `stream` is open and is closed once.
        assert_eq!(unsafe { (self.fclose)(stream) }, 0);
        result
    }

    fn stat(&self, path: &[u16]) -> Result<(u16, i64), i32> {
        let mut stat = Stat::default();
        // SAFETY: the path is NUL-terminated and `stat` is writable.
        if unsafe { (self.wstat64)(path.as_ptr(), &raw mut stat) } != 0 {
            return Err(self.errno());
        }
        Ok((stat.mode & FILE_TYPE, stat.size))
    }

    fn find(&self, pattern: &[u16]) -> Result<(String, i64), i32> {
        let mut data = FindData {
            attributes: 0,
            times: [0; 3],
            size: 0,
            name: [0; 260],
        };
        // SAFETY: the pattern is NUL-terminated and `data` is writable.
        let search = unsafe { (self.wfindfirst64)(pattern.as_ptr(), &raw mut data) };
        if search == -1 {
            return Err(self.errno());
        }
        // SAFETY: `search` is open and is closed once.
        assert_eq!(unsafe { (self.findclose)(search) }, 0);
        let length = data.name.iter().position(|&unit| unit == 0).unwrap();
        Ok((String::from_utf16(&data.name[..length]).unwrap(), data.size))
    }

    fn read_created(&self, path: &[u16]) -> Result<Vec<u8>, u32> {
        // SAFETY: the path is NUL-terminated and no extended parameters are passed.
        read_opened(unsafe {
            (self.create_file2)(
                path.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ,
                OPEN_EXISTING,
                ptr::null(),
            )
        })
    }
}

pub(crate) fn prebound() {
    let system = System::resolve();
    let disk = Scratch::new("system-imports-disk");
    disk.write(NAME, DATA);
    let on_disk = system.observe(&disk);
    assert_eq!(on_disk.wfopen.as_deref(), Ok(DATA), "{on_disk:#?}");
    assert_eq!(on_disk.dup.as_deref(), Ok(DATA), "{on_disk:#?}");

    let scratch = Scratch::new("system-imports");
    let items = [file("coreclr.dll", b"not loaded"), file(NAME, DATA)];
    let mut hooks =
        RuntimeHooks::install(load_service(&scratch, &items)).expect("installing the hooks failed");
    let packaged = system.observe(&scratch);
    hooks.restore().expect("restoring the hooks failed");
    assert_eq!(packaged, on_disk);
}
