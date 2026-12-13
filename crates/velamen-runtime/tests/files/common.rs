use std::ffi::CStr;
use std::fs::{self, File};
use std::mem::transmute_copy;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr;

use velamen_format::DATA_ALIGNMENT;
use velamen_runtime::abi::{files, find};
use velamen_runtime::file_service::FileService;
use velamen_runtime::hooks::RuntimeHooks;
use velamen_runtime::{PackageFile, Region, open_backing};
use velamen_status::NtStatus;
use velamen_testkit::package::{CREATION_TIME, Item, LAST_WRITE_TIME, dir, file, write_product};
use velamen_testkit::{Scratch, last_error, utf16, virtual_root, wide_z};
use velamen_vfs::{access, creation, flags};
use windows_sys::Win32::Foundation::{
    CloseHandle, DuplicateHandle, ERROR_NO_MORE_FILES, FALSE, FILETIME, HANDLE, HMODULE,
    INVALID_HANDLE_VALUE, TRUE, UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_WRITE_ATTRIBUTES, ReadFile, SetFileAttributesW, SetFileTime,
    WIN32_FIND_DATAW,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Threading::GetCurrentProcess;
use windows_sys::core::NTSTATUS;

use crate::twins::{ALL, with_name};
use crate::volume::VOLUME;

pub(crate) use windows_sys::Win32::System::Ioctl::{
    FSCTL_GET_COMPRESSION, FSCTL_GET_NTFS_VOLUME_DATA, FSCTL_GET_OBJECT_ID,
    FSCTL_GET_REPARSE_POINT, FSCTL_IS_VOLUME_MOUNTED, FSCTL_QUERY_ALLOCATED_RANGES,
    FSCTL_SET_SPARSE, IOCTL_DISK_GET_LENGTH_INFO, IOCTL_STORAGE_GET_DEVICE_NUMBER,
};

/// A file-system function no driver defines.
pub(crate) const FSCTL_UNKNOWN: u32 = 0x9_0FFC;

/// Where `FILE_RENAME_INFO` and the native rename and link structures keep the name.
pub(crate) const NAME_OFFSET: usize = 20;

pub(crate) struct Fixture {
    pub(crate) scratch: Scratch,
    pub(crate) root: String,
    pub(crate) product: PathBuf,
    pub(crate) service: &'static FileService,
}

impl Fixture {
    pub(crate) fn new() -> Self {
        let scratch = Scratch::new("files");
        scratch.write("outside.txt", b"outside-data");
        // Disk copies the package shadows. They must survive every refused modification
        // unchanged.
        scratch.write("read.txt", b"disk-copy");
        scratch.write("empty.txt", b"disk-empty");
        let root = scratch.str().to_owned();
        let service = load_service(&scratch, &sample());
        Self {
            product: scratch.path("product.exe"),
            scratch,
            root,
            service,
        }
    }

    pub(crate) fn install(&self) -> RuntimeHooks {
        RuntimeHooks::install(self.service).expect("installing the hooks failed")
    }

    pub(crate) fn hooked(&self, case: impl FnOnce(&str)) {
        let mut hooks = self.install();
        case(&self.root);
        hooks.restore().expect("restoring the hooks failed");
    }
}

pub(crate) fn hooked(case: impl FnOnce(&str)) {
    Fixture::new().hooked(case);
}

/// Runs `case` hooked in the [`merged_fixture`].
pub(crate) fn merged(case: impl FnOnce(&str)) {
    merged_fixture().hooked(case);
}

/// The [`Fixture`] whose `data` and `mixed` directories also exist on disk, with files of their
/// own and `data\child.bin`, which the package shadows.
pub(crate) fn merged_fixture() -> Fixture {
    let fixture = Fixture::new();
    // Before the hooks are installed: `CreateDirectoryW` reaches a patched
    // `NtCreateFile`, and the package view would answer the create instead of the file
    // system.
    let data = Path::new(&fixture.root).join("data");
    fs::create_dir(&data).unwrap();
    fs::write(data.join("disk.txt"), b"disk-data").unwrap();
    fs::write(data.join("child.bin"), b"shadowed").unwrap();
    fs::create_dir(data.join("disk_dir")).unwrap();
    let mixed = Path::new(&fixture.root).join("mixed");
    fs::create_dir(&mixed).unwrap();
    fs::write(mixed.join("on-disk.bin"), b"disk").unwrap();
    fixture
}

/// [`merged`] with a disk copy: `mixed` holds `on-disk.bin` on disk and `a.txt` in the package,
/// and `data\sub` only `leaf.bin` in the package; the copy holds the same files in real
/// directories, so Windows itself answers for it.
pub(crate) fn merged_and_disk_copy(case: impl FnOnce(&str, &Scratch)) {
    let copy = Scratch::new("twin");
    copy.write("mixed/on-disk.bin", b"disk");
    copy.write("mixed/a.txt", b"packed");
    copy.write("sub/leaf.bin", b"leaf");
    merged(|root| case(root, &copy));
}

/// [`merged`] with a directory outside the package.
pub(crate) fn merged_and_outside(case: impl FnOnce(&Scratch)) {
    let outside = Scratch::new("outside");
    outside.write("plain.bin", b"outside-bytes");
    outside.write("nested/beta.bin", b"bb");
    merged(|_| case(&outside));
}

pub(crate) fn sample() -> Vec<Item> {
    vec![
        file("read.txt", b"hello world"),
        file("ascii.txt", b"ansi-file"),
        file("empty.txt", b""),
        dir("data"),
        file(r"data\child.bin", b"child-data"),
        file(r"data\主题.txt", "深的颜色".as_bytes()),
        dir(r"data\sub"),
        file(r"data\sub\leaf.bin", b"leaf"),
        dir("mixed"),
        file(r"mixed\a.txt", b"packed"),
        dir("order"),
        file(r"order\alpha.txt", b"packed-alpha"),
        file(r"order\Beta.bin", b"beta"),
        file(r"order\zeta", b"z"),
        file(r"order\[x]", b"x"),
        file(r"order\a longer name.txt", b"packed-long"),
        dir(r"order\pkgdir"),
        file("large.bin", &pattern(200_000)),
    ]
}

pub(crate) fn pattern(len: usize) -> Vec<u8> {
    (0..len)
        .map(|at| u8::try_from((at / 8) % 256).unwrap() ^ u8::try_from(at % 256).unwrap())
        .collect()
}

/// The service of `items` packed into `root\product.exe`, mounted at `root`.
pub(crate) fn load_service(root: &Path, items: &[Item]) -> &'static FileService {
    let product = root.join("product.exe");
    let descriptor = write_product(&product, DATA_ALIGNMENT, items, 100).descriptor;
    let package = PackageFile::load(
        open_backing(&product).unwrap(),
        Region::Recorded(descriptor),
    )
    .unwrap();
    FileService::mount(package, virtual_root(text(root)), VOLUME).unwrap()
}

pub(crate) fn open_directory(root: &str, name: &str) -> HANDLE {
    open_path(&format!(r"{root}\{name}"))
}

/// Opens `name` in `root` through the runtime's `CreateFileW`; it must open.
pub(crate) fn open_at(root: &str, name: &str, desired_access: u32, flags: u32) -> HANDLE {
    open_with(&format!(r"{root}\{name}"), desired_access, flags)
}

pub(crate) fn open_path(path: &str) -> HANDLE {
    open_with(path, access::GENERIC_READ, flags::BACKUP_SEMANTICS)
}

pub(crate) fn open_with(path: &str, desired_access: u32, flags: u32) -> HANDLE {
    let path = wide_z(path);
    // SAFETY: the path is NUL-terminated and the other pointers are null.
    let handle = unsafe {
        files::create_file_w(
            path.as_ptr(),
            desired_access,
            ALL,
            ptr::null(),
            creation::OPEN_EXISTING,
            flags,
            ptr::null_mut(),
        )
    };
    assert_ne!(handle, INVALID_HANDLE_VALUE, "{}", last_error());
    handle
}

/// Closes `handle` through the runtime's `CloseHandle`, which must succeed.
pub(crate) fn close(handle: HANDLE) {
    // SAFETY: the handle is one this test owns.
    assert_eq!(unsafe { files::close_handle(handle) }, TRUE);
}

/// The entries of a search the runtime's `FindFirstFile*` started, from `first` on; closes
/// the search.
pub(crate) fn search_entries(search: HANDLE, first: &WIN32_FIND_DATAW) -> Vec<WIN32_FIND_DATAW> {
    assert_ne!(search, INVALID_HANDLE_VALUE, "{}", last_error());
    let mut found = vec![*first];
    let mut data = WIN32_FIND_DATAW::default();
    // SAFETY: the search is live and the out pointer is writable.
    while unsafe { find::find_next_file_w(search, &raw mut data) } == TRUE {
        found.push(data);
    }
    assert_eq!(last_error(), ERROR_NO_MORE_FILES);
    // SAFETY: the search is live.
    assert_eq!(unsafe { find::find_close(search) }, TRUE);
    found
}

pub(crate) const fn nt_status(status: NTSTATUS) -> NtStatus {
    NtStatus(status.cast_unsigned())
}

/// `text` as a `UNICODE_STRING` argument, such as a directory query's filter: null for `None`.
pub(crate) fn with_counted<T>(
    text: Option<&str>,
    call: impl FnOnce(*const UNICODE_STRING) -> T,
) -> T {
    let mut units = text.map_or_default(utf16);
    let bytes = u16::try_from(units.len() * 2).unwrap();
    let unicode = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: units.as_mut_ptr(),
    };
    call(if text.is_some() {
        &raw const unicode
    } else {
        ptr::null()
    })
}

/// The runtime's `NtCreateFile` itself, without the hooks, for `name` relative to `root`.
pub(crate) fn abi_nt_create(
    root: HANDLE,
    name: &str,
    desired_access: u32,
    disposition: u32,
    options: u32,
) -> Result<(HANDLE, IO_STATUS_BLOCK), NtStatus> {
    let mut status_block = IO_STATUS_BLOCK::default();
    let mut handle = ptr::null_mut();
    // SAFETY: the attributes and name outlive the call, and both out pointers are valid.
    let status = with_name(root, Some(name), 0, |attributes| unsafe {
        files::nt_create_file(
            &raw mut handle,
            desired_access,
            attributes,
            &raw mut status_block,
            ptr::null(),
            0,
            ALL,
            disposition,
            options,
            ptr::null(),
            0,
        )
    });
    if status != 0 {
        return Err(nt_status(status));
    }
    Ok((handle, status_block))
}

/// `DuplicateHandle` within this process; `None` when it fails.
pub(crate) fn duplicate(handle: HANDLE, desired_access: u32, options: u32) -> Option<HANDLE> {
    // SAFETY: the pseudo-handle names this process.
    let process = unsafe { GetCurrentProcess() };
    let mut duplicate = ptr::null_mut();
    // SAFETY: the out pointer is writable and both process handles name this process.
    let ok = unsafe {
        DuplicateHandle(
            process,
            handle,
            process,
            &raw mut duplicate,
            desired_access,
            FALSE,
            options,
        )
    };
    (ok != 0).then_some(duplicate)
}

/// What a read of the file an open returned gives, or the error of the open or the read; closes
/// the file.
pub(crate) fn read_opened(file: HANDLE) -> Result<Vec<u8>, u32> {
    if file == INVALID_HANDLE_VALUE {
        return Err(last_error());
    }
    let mut buffer = [0u8; 256];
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
    // SAFETY: `file` is open and is closed once.
    assert_ne!(unsafe { CloseHandle(file) }, 0);
    result
}

/// The module `name`, loaded if it is not yet.
pub(crate) fn module(name: &str) -> HMODULE {
    let name = wide_z(name);
    // SAFETY: the name is NUL-terminated.
    let mut module = unsafe { GetModuleHandleW(name.as_ptr()) };
    if module.is_null() {
        // SAFETY: as above.
        module = unsafe { LoadLibraryW(name.as_ptr()) };
    }
    assert!(!module.is_null(), "{}", last_error());
    module
}

/// # Safety
///
/// `F` must be a function pointer type of the export's signature.
pub(crate) unsafe fn export<F: Copy>(module: HMODULE, name: &CStr) -> Option<F> {
    // SAFETY: `module` is loaded and `name` is NUL-terminated.
    let function = unsafe { GetProcAddress(module, name.as_ptr().cast()) }?;
    assert_eq!(size_of::<F>(), size_of_val(&function));
    // SAFETY: the caller's `F` is a function pointer of the export's signature.
    Some(unsafe { transmute_copy(&function) })
}

pub(crate) fn size_u32<T>() -> u32 {
    u32::try_from(size_of::<T>()).unwrap()
}

pub(crate) fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn to_filetime(time: u64) -> FILETIME {
    FILETIME {
        dwLowDateTime: u32::try_from(time & u64::from(u32::MAX)).unwrap(),
        dwHighDateTime: u32::try_from(time >> 32).unwrap(),
    }
}

pub(crate) fn from_filetime(value: FILETIME) -> u64 {
    u64::from(value.dwLowDateTime) | (u64::from(value.dwHighDateTime) << 32)
}

pub(crate) fn stamp(path: &Path, creation: u64, attributes: u32) {
    let file = File::options()
        .access_mode(FILE_WRITE_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .unwrap();
    let (creation, write) = (to_filetime(creation), to_filetime(LAST_WRITE_TIME));
    // SAFETY: the handle is open for writing and the times are readable for the call.
    let ok = unsafe {
        SetFileTime(
            file.as_raw_handle(),
            &raw const creation,
            ptr::null(),
            &raw const write,
        )
    };
    assert_ne!(ok, 0, "{}", last_error());
    drop(file);
    // Verbatim, so that a path longer than `MAX_PATH` works as it does for `File`.
    let verbatim = wide_z(&format!(r"\\?\{}", text(path)));
    // SAFETY: the path is NUL-terminated.
    let ok = unsafe { SetFileAttributesW(verbatim.as_ptr(), attributes) };
    assert_ne!(ok, 0, "{}", last_error());
}

/// The deployment of `items` on disk at `root`, with their attributes and times, given once every
/// entry exists.
pub(crate) fn deploy(root: &Path, items: &[Item]) {
    for item in items {
        let path = root.join(item.path);
        match &item.data {
            Some(data) => fs::write(&path, data.slice(0..data.len())).unwrap(),
            None => fs::create_dir(&path).unwrap(),
        }
    }
    for item in items {
        stamp(&root.join(item.path), CREATION_TIME, item.attributes);
    }
}

/// The UTF-16 text of the `length` bytes at `at`, cut where `bytes` ends.
pub(crate) fn utf16_at(bytes: &[u8], at: usize, length: usize) -> String {
    let bytes = bytes.get(at..).unwrap_or_default();
    let bytes = bytes.get(..length.min(bytes.len())).unwrap_or_default();
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| u16::from_le_bytes(pair))
        .collect();
    String::from_utf16_lossy(&units)
}

/// The little-endian `u32` at `at`, zero where `bytes` ends first.
pub(crate) fn u32_at(bytes: &[u8], at: usize) -> u32 {
    bytes
        .get(at..at + 4)
        .map_or(0, |bytes| u32::from_le_bytes(bytes.try_into().unwrap()))
}

/// The little-endian `u64` at `at`, zero where `bytes` ends first.
pub(crate) fn u64_at(bytes: &[u8], at: usize) -> u64 {
    bytes
        .get(at..at + 8)
        .map_or(0, |bytes| u64::from_le_bytes(bytes.try_into().unwrap()))
}
