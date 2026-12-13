//! Path queries that reach ntdll's native path functions without passing the Win32 entries the
//! hooks replace: kernelbase's `PathFileExistsW`, `GetLongPathNameW` and
//! `GetFileInformationByName`, and lxutil's `LxUtilFsQueryStatInformationByName`, which queries
//! through its `ZwQueryInformationByName` import. A packaged file answers as the same file on disk
//! does, also through the path `GetShortPathNameW` gives for it, whose deployment directory
//! Windows spells with its 8.3 name.

use std::ffi::{CString, c_void};
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::ptr;

use velamen_format::DATA_ALIGNMENT;
use velamen_runtime::file_service::FileService;
use velamen_runtime::hooks::RuntimeHooks;
use velamen_testkit::package::{CREATION_TIME, LAST_WRITE_TIME, dir, file};
use velamen_testkit::{Scratch, last_error, wide_z};
use velamen_vfs::access;
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_BASIC_INFORMATION, FILE_NETWORK_OPEN_INFORMATION, FILE_STAT_INFORMATION,
    FILE_STAT_LX_INFORMATION, FileBasicInformation, FileCaseSensitiveInformation,
    FileStatInformation, FileStatLxInformation, NtQueryInformationByName,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE, OBJ_CASE_INSENSITIVE,
    STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_PARAMETER, STATUS_NOT_A_DIRECTORY,
    STATUS_OBJECT_NAME_NOT_FOUND, UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_READONLY,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_READ, GetFileAttributesW, GetLongPathNameW,
    GetShortPathNameW, OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::LibraryLoader::LoadLibraryW;
use windows_sys::core::{BOOL, NTSTATUS};

use crate::common::{export, load_service, module, read_opened, size_u32, text, with_counted};
use crate::twins::{self, ALL, with_name};

const DEPLOYMENT: &str = "Deploy Dir With Spaces";
const NAME: &str = "Data File.txt";
const LEAF: &str = r"nested\leaf.bin";
const DATA: &[u8] = b"packaged data, queried by path";

const CREATION: i64 = CREATION_TIME.cast_signed();
const WRITE: i64 = LAST_WRITE_TIME.cast_signed();
const ARCHIVE_READONLY: u32 = FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_READONLY;
const ARCHIVE_DIRECTORY: u32 = FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_DIRECTORY;

// The classes of `FILE_STAT_BASIC_INFORMATION`, which windows-sys lacks.
const FILE_STAT_BASIC_INFORMATION_CLASS: i32 = 77;
const FILE_STAT_BASIC_BY_NAME_INFO: i32 = 3;
/// What an open of a read-only object asking for `MAXIMUM_ALLOWED` is granted.
const READ_ONLY_ACCESS: u32 = access::FILE_GENERIC_READ | access::FILE_GENERIC_EXECUTE;

/// `FILE_STAT_BASIC_INFORMATION`.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct StatBasic {
    file_id: i64,
    creation_time: i64,
    last_access_time: i64,
    last_write_time: i64,
    change_time: i64,
    allocation_size: i64,
    end_of_file: i64,
    file_attributes: u32,
    reparse_tag: u32,
    number_of_links: u32,
    device_type: u32,
    device_characteristics: u32,
    reserved: u32,
    volume_serial_number: i64,
    file_id_128: [u64; 2],
}

/// The fields of a [`StatBasic`] a packaged file shares with its copy on disk: not its identity,
/// times or allocation.
#[derive(Debug, PartialEq, Eq)]
struct SameAsDisk {
    end_of_file: i64,
    file_attributes: u32,
    reparse_tag: u32,
    number_of_links: u32,
    device_type: u32,
    device_characteristics: u32,
    volume_serial_number: i64,
}

impl From<StatBasic> for SameAsDisk {
    fn from(stat: StatBasic) -> Self {
        Self {
            end_of_file: stat.end_of_file,
            file_attributes: stat.file_attributes,
            reparse_tag: stat.reparse_tag,
            number_of_links: stat.number_of_links,
            device_type: stat.device_type,
            device_characteristics: stat.device_characteristics,
            volume_serial_number: stat.volume_serial_number,
        }
    }
}

type PathFileExists = unsafe extern "system" fn(*const u16) -> BOOL;
type FileInformationByName = unsafe extern "system" fn(*const u16, i32, *mut c_void, u32) -> BOOL;
/// Returns zero or a negated `errno`.
type LxStatByName =
    unsafe extern "system" fn(HANDLE, *const UNICODE_STRING, *mut FILE_STAT_INFORMATION) -> i32;
type QueryAttributes<T> = unsafe extern "system" fn(*const OBJECT_ATTRIBUTES, *mut T) -> NTSTATUS;

/// The deployment on disk: the files a product packs, as real files with the attributes the
/// package reports for them.
fn on_disk() -> (Scratch, PathBuf) {
    let scratch = Scratch::new("path-queries-disk");
    let root = scratch.dir(DEPLOYMENT);
    let data = scratch.write(Path::new(DEPLOYMENT).join(NAME), DATA);
    set_read_only(&data);
    scratch.write(Path::new(DEPLOYMENT).join(LEAF), b"leaf");
    (scratch, root)
}

fn set_read_only(path: &Path) {
    let mut permissions = fs::metadata(path).unwrap().permissions();
    permissions.set_readonly(true);
    fs::set_permissions(path, permissions).unwrap();
}

fn packaged() -> (Scratch, PathBuf, &'static FileService) {
    let scratch = Scratch::new("path-queries");
    let root = scratch.dir(DEPLOYMENT);
    let items = [file(NAME, DATA), dir("nested"), file(LEAF, b"leaf")];
    let service = load_service(&root, &items);
    (scratch, root, service)
}

/// The system functions under test, resolved before the hooks exist.
struct System {
    path_file_exists: PathFileExists,
    /// Windows 11 24H2 and later.
    file_information_by_name: Option<FileInformationByName>,
    /// lxutil ships with the Windows Subsystem for Linux.
    lx_stat_by_name: Option<LxStatByName>,
}

/// A failure is the last error, or for `lx_stat` the negated `errno`.
#[derive(Debug, PartialEq, Eq)]
struct Observed {
    /// The file, the nested file, the nested directory and a missing name.
    exists: [bool; 4],
    long_path: Result<String, u32>,
    by_name: Option<Result<SameAsDisk, u32>>,
    lx_stat: Option<Result<(i64, u32, u32), i32>>,
}

impl System {
    fn resolve() -> Self {
        let shlwapi = module("shlwapi.dll");
        let kernel32 = module("kernel32.dll");
        // SAFETY: the name is NUL-terminated.
        let lxutil = unsafe { LoadLibraryW(wide_z("lxutil.dll").as_ptr()) };
        Self {
            // SAFETY: each type below is the signature of its export.
            path_file_exists: unsafe { export(shlwapi, c"PathFileExistsW") }.unwrap(),
            // SAFETY: as above.
            file_information_by_name: unsafe { export(kernel32, c"GetFileInformationByName") },
            lx_stat_by_name: (!lxutil.is_null())
                // SAFETY: as above.
                .then(|| unsafe { export(lxutil, c"LxUtilFsQueryStatInformationByName") })
                .flatten(),
        }
    }

    fn observe(&self, root: &Path) -> Observed {
        let long_root = long_path(root).unwrap();
        let exists = [NAME, LEAF, "nested", "missing.txt"].map(|name| {
            // SAFETY: the path is NUL-terminated.
            unsafe { (self.path_file_exists)(wide_z(text(&root.join(name))).as_ptr()) != 0 }
        });
        Observed {
            exists,
            long_path: long_path(&root.join(LEAF)).map(|path| below(&long_root, &path)),
            by_name: self
                .file_information_by_name
                .map(|query| stat_basic(query, &root.join(NAME)).map(SameAsDisk::from)),
            lx_stat: self
                .lx_stat_by_name
                .map(|query| lx_stat(query, &root.join(NAME))),
        }
    }
}

fn lx_stat(query: LxStatByName, path: &Path) -> Result<(i64, u32, u32), i32> {
    let name = format!(r"\??\{}", text(path));
    let mut stat = FILE_STAT_INFORMATION::default();
    // SAFETY: the name outlives the call and the structure is writable.
    let code = with_counted(Some(&name), |name| unsafe {
        query(ptr::null_mut(), name, &raw mut stat)
    });
    match code {
        0 => Ok((stat.EndOfFile, stat.FileAttributes, stat.NumberOfLinks)),
        error => Err(error),
    }
}

fn below(root: &str, path: &str) -> String {
    assert!(
        path.len() > root.len() && path[..root.len()].eq_ignore_ascii_case(root),
        "{path} is not below {root}"
    );
    path[root.len()..].to_owned()
}

fn system_path(
    path: &str,
    query: impl Fn(*const u16, *mut u16, u32) -> u32,
) -> Result<String, u32> {
    let path = wide_z(path);
    let needed = query(path.as_ptr(), ptr::null_mut(), 0);
    if needed == 0 {
        return Err(last_error());
    }
    let mut buffer = vec![0u16; usize::try_from(needed).unwrap()];
    let length = query(path.as_ptr(), buffer.as_mut_ptr(), needed);
    if length == 0 {
        return Err(last_error());
    }
    let length = usize::try_from(length).unwrap();
    assert_eq!(buffer.iter().position(|&unit| unit == 0), Some(length));
    Ok(String::from_utf16(&buffer[..length]).unwrap())
}

fn long_path(path: &Path) -> Result<String, u32> {
    // SAFETY: the path is NUL-terminated and the buffer is null or holds `capacity` units.
    system_path(text(path), |path, buffer, capacity| unsafe {
        GetLongPathNameW(path, buffer, capacity)
    })
}

fn short_path(path: &Path) -> Result<String, u32> {
    // SAFETY: as for `long_path`.
    let short = system_path(text(path), |path, buffer, capacity| unsafe {
        GetShortPathNameW(path, buffer, capacity)
    })?;
    // Windows lets the path's own buffer take the result.
    let mut buffer = wide_z(text(path));
    buffer.resize(buffer.len().max(short.len() + 1), 0);
    let (pointer, capacity) = (buffer.as_mut_ptr(), u32::try_from(buffer.len()).unwrap());
    // SAFETY: the buffer holds the NUL-terminated path and `capacity` units.
    let length = unsafe { GetShortPathNameW(pointer, pointer, capacity) };
    assert_eq!(String::from_utf16_lossy(&buffer[..length as usize]), short);
    assert_eq!(buffer[length as usize], 0);
    Ok(short)
}

fn stat_basic(query: FileInformationByName, path: &Path) -> Result<StatBasic, u32> {
    let mut stat = StatBasic::default();
    // SAFETY: the path is NUL-terminated and the structure is writable for its size.
    let ok = unsafe {
        query(
            wide_z(text(path)).as_ptr(),
            FILE_STAT_BASIC_BY_NAME_INFO,
            (&raw mut stat).cast(),
            size_u32::<StatBasic>(),
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    Ok(stat)
}

fn read(path: &str) -> Result<Vec<u8>, u32> {
    // SAFETY: the path is NUL-terminated and the other arguments are plain values.
    read_opened(unsafe {
        CreateFileW(
            wide_z(path).as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    })
}

pub(crate) fn system() {
    let system = System::resolve();
    let (_disk_scratch, disk) = on_disk();
    let on_disk = system.observe(&disk);
    assert_eq!(on_disk.exists, [true, true, true, false], "{on_disk:#?}");

    let (_scratch, root, service) = packaged();
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");
    let packaged = system.observe(&root);
    hooks.restore().expect("restoring the hooks failed");
    assert_eq!(packaged, on_disk);
}

#[derive(Debug, PartialEq, Eq)]
struct RoundTrip {
    attributes: u32,
    exists: bool,
    data: Result<Vec<u8>, u32>,
    long_path: Result<String, u32>,
}

fn round_trip(system: &System, root: &Path) -> RoundTrip {
    let long_root = long_path(root).unwrap();
    let short_root = short_path(root).unwrap();
    let short = short_path(&root.join(NAME)).unwrap();
    assert!(
        short.starts_with(&format!(r"{short_root}\")),
        "{short} does not start with {short_root}"
    );
    let wide = wide_z(&short);
    RoundTrip {
        // SAFETY: the path is NUL-terminated.
        attributes: unsafe { GetFileAttributesW(wide.as_ptr()) },
        // SAFETY: as above.
        exists: unsafe { (system.path_file_exists)(wide.as_ptr()) } != 0,
        data: read(&short),
        long_path: long_path(Path::new(&short)).map(|path| below(&long_root, &path)),
    }
}

pub(crate) fn short_names() {
    let system = System::resolve();
    let (_disk_scratch, disk) = on_disk();
    let short_disk = short_path(&disk).unwrap();
    if short_disk.ends_with(DEPLOYMENT) {
        eprintln!("skipped: the volume of {short_disk} creates no 8.3 names");
        return;
    }
    let on_disk = round_trip(&system, &disk);
    assert_eq!(
        on_disk,
        RoundTrip {
            attributes: ARCHIVE_READONLY,
            exists: true,
            data: Ok(DATA.to_vec()),
            long_path: Ok(format!(r"\{NAME}")),
        }
    );

    let (_scratch, root, service) = packaged();
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");
    let packaged = round_trip(&system, &root);
    let short_root = short_path(&root).unwrap();
    let short = short_path(&root.join(NAME)).unwrap();
    hooks.restore().expect("restoring the hooks failed");
    assert_eq!(packaged, on_disk);
    // Windows shortens the deployment, and the package keeps the long name of its entry.
    assert!(!short_root.ends_with(DEPLOYMENT), "{short_root}");
    assert_eq!(short, format!(r"{short_root}\{NAME}"));
}

struct Native {
    attributes: QueryAttributes<FILE_BASIC_INFORMATION>,
    full_attributes: QueryAttributes<FILE_NETWORK_OPEN_INFORMATION>,
    /// `NtQueryInformationByName` or `ZwQueryInformationByName`.
    by_name: NtQueryInformationByName,
}

impl Native {
    /// `prefix` is `Nt` or `Zw`; resolved under the hooks, so patched exports give their
    /// replacement.
    fn resolve(prefix: &str) -> Self {
        let ntdll = module("ntdll.dll");
        let name = |function: &str| CString::new(format!("{prefix}{function}")).unwrap();
        Self {
            // SAFETY: each type below is the signature of its export.
            attributes: unsafe { export(ntdll, &name("QueryAttributesFile")) }.unwrap(),
            // SAFETY: as above.
            full_attributes: unsafe { export(ntdll, &name("QueryFullAttributesFile")) }.unwrap(),
            // SAFETY: as above.
            by_name: unsafe { export(ntdll, &name("QueryInformationByName")) }.unwrap(),
        }
    }

    fn basic(&self, root: HANDLE, name: &str) -> Result<FILE_BASIC_INFORMATION, NTSTATUS> {
        query_attributes(self.attributes, root, name)
    }

    fn full(&self, root: HANDLE, name: &str) -> Result<FILE_NETWORK_OPEN_INFORMATION, NTSTATUS> {
        query_attributes(self.full_attributes, root, name)
    }

    fn by_name<T: Default>(&self, name: &str, class: i32, length: u32) -> (NTSTATUS, usize, T) {
        let mut information = T::default();
        assert!(length as usize <= size_of::<T>());
        let mut block = IO_STATUS_BLOCK {
            Information: usize::MAX,
            ..IO_STATUS_BLOCK::default()
        };
        // SAFETY: the attributes are valid for the call and the structure is writable for
        // `length` bytes.
        let status = with_name(
            ptr::null_mut(),
            Some(name),
            OBJ_CASE_INSENSITIVE,
            |attributes| unsafe {
                (self.by_name)(
                    attributes,
                    &raw mut block,
                    (&raw mut information).cast(),
                    length,
                    class,
                )
            },
        );
        (status, block.Information, information)
    }
}

fn query_attributes<T: Default>(
    query: QueryAttributes<T>,
    root: HANDLE,
    name: &str,
) -> Result<T, NTSTATUS> {
    let mut information = T::default();
    // SAFETY: the attributes are valid for the call and the structure is writable.
    let status = with_name(
        root,
        Some(name),
        OBJ_CASE_INSENSITIVE,
        |attributes| unsafe { query(attributes, &raw mut information) },
    );
    if status < 0 {
        return Err(status);
    }
    Ok(information)
}

/// Opens through the process's imports, as an application does.
fn open(root: &str, name: &str, share: u32, flags: u32) -> HANDLE {
    let path = wide_z(&format!(r"{root}\{name}"));
    // SAFETY: the path is NUL-terminated and the other arguments are plain values.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            GENERIC_READ,
            share,
            ptr::null(),
            OPEN_EXISTING,
            flags,
            ptr::null_mut(),
        )
    };
    assert_ne!(handle, INVALID_HANDLE_VALUE, "{}", last_error());
    handle
}

fn open_directory(root: &str, name: &str) -> HANDLE {
    open(root, name, ALL, FILE_FLAG_BACKUP_SEMANTICS)
}

fn close(handle: HANDLE) {
    // SAFETY: the handle is open and is closed once.
    assert_ne!(unsafe { CloseHandle(handle) }, 0);
}

fn file_index(root: &str, name: &str) -> i64 {
    let handle = open(root, name, FILE_SHARE_READ, 0);
    let index = twins::file_index(handle);
    close(handle);
    index.cast_signed()
}

/// Under the merged fixture: `read.txt` is in the package and on disk, `data` is a merged
/// directory whose `sub` is only in the package.
pub(crate) fn native(root: &str) {
    for prefix in ["Nt", "Zw"] {
        native_queries(&Native::resolve(prefix), root);
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one scenario keeps the related queries together"
)]
fn native_queries(native: &Native, root: &str) {
    let nt = |name: &str| format!(r"\??\{root}\{name}");
    let none = ptr::null_mut();

    // The package entry wins over the disk copy.
    let basic = native.basic(none, &nt("read.txt")).unwrap();
    assert_eq!(
        (
            basic.CreationTime,
            basic.LastAccessTime,
            basic.LastWriteTime,
            basic.ChangeTime,
            basic.FileAttributes
        ),
        (CREATION, WRITE, WRITE, WRITE, ARCHIVE_READONLY)
    );
    let full = native.full(none, &nt("read.txt")).unwrap();
    assert_eq!(
        (full.EndOfFile, full.AllocationSize, full.FileAttributes),
        (11, DATA_ALIGNMENT.cast_signed(), ARCHIVE_READONLY)
    );
    // Neither the package-only directory nor its file exist on disk.
    assert_eq!(
        native
            .full(none, &nt(r"data\sub\leaf.bin"))
            .unwrap()
            .EndOfFile,
        4
    );
    let directory = native.full(none, &nt(r"data\sub")).unwrap();
    assert_eq!(
        (directory.EndOfFile, directory.FileAttributes),
        (0, ARCHIVE_DIRECTORY)
    );
    // The disk answers for what the package lacks.
    assert_eq!(
        native.full(none, &nt(r"data\disk.txt")).unwrap().EndOfFile,
        9
    );
    assert_eq!(
        native.full(none, &nt("missing.txt")).map(|_| ()),
        Err(STATUS_OBJECT_NAME_NOT_FOUND)
    );
    let disk_root = fs::metadata(root).unwrap().file_attributes();
    assert_eq!(
        native
            .basic(none, &format!(r"\??\{root}"))
            .unwrap()
            .FileAttributes,
        disk_root
    );
    let parent = Path::new(root).parent().unwrap();
    assert_eq!(
        native
            .basic(none, &format!(r"\??\{}", text(parent)))
            .unwrap()
            .FileAttributes,
        fs::metadata(parent).unwrap().file_attributes()
    );
    // Errors of names the package owns are NTFS's.
    assert_eq!(
        native.basic(none, &nt(r"read.txt\")).map(|_| ()),
        Err(STATUS_NOT_A_DIRECTORY)
    );
    assert_eq!(
        native.basic(none, &nt("read.txt:stream")).map(|_| ()),
        Err(STATUS_OBJECT_NAME_NOT_FOUND)
    );

    let sub = open_directory(root, r"data\sub");
    assert_eq!(native.full(sub, "leaf.bin").unwrap().EndOfFile, 4);
    assert_eq!(
        native.full(sub, "").unwrap().FileAttributes,
        ARCHIVE_DIRECTORY
    );
    assert_eq!(
        native.full(sub, "missing.bin").map(|_| ()),
        Err(STATUS_OBJECT_NAME_NOT_FOUND)
    );
    close(sub);
    let data = open_directory(root, "data");
    assert_eq!(native.full(data, "child.bin").unwrap().EndOfFile, 10);
    assert_eq!(native.full(data, "disk.txt").unwrap().EndOfFile, 9);
    close(data);

    let index = file_index(root, "read.txt");
    let (status, written, stat) = native.by_name::<FILE_STAT_INFORMATION>(
        &nt("read.txt"),
        FileStatInformation,
        size_u32::<FILE_STAT_INFORMATION>(),
    );
    assert_eq!((status, written), (0, size_of::<FILE_STAT_INFORMATION>()));
    assert_eq!(
        (
            stat.FileId,
            stat.CreationTime,
            stat.ChangeTime,
            stat.EndOfFile,
            stat.FileAttributes,
            stat.ReparseTag,
            stat.NumberOfLinks,
            stat.EffectiveAccess
        ),
        (
            index,
            CREATION,
            WRITE,
            11,
            ARCHIVE_READONLY,
            0,
            1,
            READ_ONLY_ACCESS
        )
    );
    let (status, written, lx) = native.by_name::<FILE_STAT_LX_INFORMATION>(
        &nt(r"data\sub\leaf.bin"),
        FileStatLxInformation,
        size_u32::<FILE_STAT_LX_INFORMATION>(),
    );
    assert_eq!(
        (status, written),
        (0, size_of::<FILE_STAT_LX_INFORMATION>())
    );
    assert_eq!(
        (lx.EndOfFile, lx.EffectiveAccess, lx.LxFlags, lx.LxMode),
        (4, READ_ONLY_ACCESS, 0, 0)
    );
    let (status, written, flags) = native.by_name::<u32>(
        &nt(r"data\sub"),
        FileCaseSensitiveInformation,
        size_u32::<u32>(),
    );
    assert_eq!((status, written, flags), (0, 4, 0));
    // The volume's fields are the root directory's.
    let (status, _, volume) = native.by_name::<StatBasic>(
        &format!(r"\??\{root}"),
        FILE_STAT_BASIC_INFORMATION_CLASS,
        size_u32::<StatBasic>(),
    );
    assert_eq!(status, 0);
    let (status, written, basic) = native.by_name::<StatBasic>(
        &nt("read.txt"),
        FILE_STAT_BASIC_INFORMATION_CLASS,
        size_u32::<StatBasic>(),
    );
    assert_eq!((status, written), (0, size_of::<StatBasic>()));
    assert_eq!(
        (
            basic.file_id,
            basic.end_of_file,
            basic.file_attributes,
            basic.number_of_links,
            basic.device_type,
            basic.device_characteristics,
            basic.volume_serial_number,
            basic.file_id_128
        ),
        (
            index,
            11,
            ARCHIVE_READONLY,
            1,
            volume.device_type,
            volume.device_characteristics,
            volume.volume_serial_number,
            [index.cast_unsigned(), 0]
        )
    );
    // Like NTFS, a short buffer and a class not queried by name fail for any name, and leave
    // the status block alone.
    let (status, written, _) = native.by_name::<FILE_STAT_INFORMATION>(
        &nt("read.txt"),
        FileStatInformation,
        size_u32::<FILE_STAT_INFORMATION>() - 1,
    );
    assert_eq!((status, written), (STATUS_INFO_LENGTH_MISMATCH, usize::MAX));
    let (status, _, _) = native.by_name::<FILE_STAT_INFORMATION>(
        &nt("read.txt"),
        FileBasicInformation,
        size_u32::<FILE_STAT_INFORMATION>(),
    );
    assert_eq!(status, STATUS_INVALID_PARAMETER);
    let (status, written, _) = native.by_name::<FILE_STAT_INFORMATION>(
        &nt("missing.txt"),
        FileStatInformation,
        size_u32::<FILE_STAT_INFORMATION>(),
    );
    assert_eq!((status, written), (STATUS_OBJECT_NAME_NOT_FOUND, 0));
}
