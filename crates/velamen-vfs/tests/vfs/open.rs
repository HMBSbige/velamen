//! `CreateFile` and `NtCreateFile` on package targets. Error codes Windows also produces
//! are what `CreateFileW` returned for a read-only file and a directory on NTFS (Windows 11
//! build 26300).

use velamen_status::Win32Error;
use velamen_testkit::utf16;
use velamen_vfs::{
    Base, Error, OpenRequest, Opened, Resolution, Verdict, Vfs, access, create_file_error,
    create_file_success, creation, flags, options, share,
};

use crate::common::{decided, resolve, vfs};

const GR: u32 = access::GENERIC_READ;
const GW: u32 = access::GENERIC_WRITE;
const GE: u32 = access::GENERIC_EXECUTE;
const ALL: u32 = share::READ | share::WRITE | share::DELETE;
const BACKUP: u32 = flags::BACKUP_SEMANTICS;

fn create_file<'v>(
    vfs: &'v Vfs<'static>,
    path: &str,
    desired: u32,
    share: u32,
    disposition: u32,
    flag_bits: u32,
) -> Result<(Opened<'v>, Win32Error), Win32Error> {
    let request = OpenRequest::from_create_file(desired, share, disposition, flag_bits)
        .map_err(create_file_error)?;
    let Verdict::Package(target) = resolve(vfs, path) else {
        panic!("{path} is not a package target");
    };
    vfs.open(target, &request)
        .map(|opened| (opened, create_file_success(disposition)))
        .map_err(create_file_error)
}

fn code(result: Result<(Opened<'_>, Win32Error), Win32Error>) -> Win32Error {
    result.map_or_else(|error| error, |(_, last_error)| last_error)
}

const FILE_CASES: &[(u32, u32, u32, Win32Error)] = &[
    (GR, creation::OPEN_EXISTING, 0, Win32Error::SUCCESS),
    (GR, creation::OPEN_ALWAYS, 0, Win32Error::ALREADY_EXISTS),
    (GR, creation::CREATE_NEW, 0, Win32Error::FILE_EXISTS),
    (GW, creation::CREATE_NEW, 0, Win32Error::FILE_EXISTS),
    (
        GR,
        creation::CREATE_NEW,
        flags::OVERLAPPED,
        Win32Error::FILE_EXISTS,
    ),
    (GR, creation::CREATE_ALWAYS, 0, Win32Error::ACCESS_DENIED),
    (
        GW,
        creation::TRUNCATE_EXISTING,
        0,
        Win32Error::ACCESS_DENIED,
    ),
    (
        GR | GW,
        creation::TRUNCATE_EXISTING,
        0,
        Win32Error::ACCESS_DENIED,
    ),
    // CreateFileW rejects TRUNCATE_EXISTING without GENERIC_WRITE before any lookup.
    (
        GR,
        creation::TRUNCATE_EXISTING,
        0,
        Win32Error::INVALID_PARAMETER,
    ),
    (GW, creation::OPEN_EXISTING, 0, Win32Error::ACCESS_DENIED),
    (
        GW,
        creation::OPEN_EXISTING,
        flags::OVERLAPPED,
        Win32Error::ACCESS_DENIED,
    ),
    (
        access::DELETE,
        creation::OPEN_EXISTING,
        0,
        Win32Error::ACCESS_DENIED,
    ),
    (
        access::FILE_WRITE_ATTRIBUTES,
        creation::OPEN_EXISTING,
        0,
        Win32Error::ACCESS_DENIED,
    ),
    (
        access::FILE_APPEND_DATA,
        creation::OPEN_EXISTING,
        0,
        Win32Error::ACCESS_DENIED,
    ),
    (
        access::WRITE_DAC,
        creation::OPEN_EXISTING,
        0,
        Win32Error::ACCESS_DENIED,
    ),
    (
        access::GENERIC_ALL,
        creation::OPEN_EXISTING,
        0,
        Win32Error::ACCESS_DENIED,
    ),
    (
        GR,
        creation::OPEN_EXISTING,
        flags::DELETE_ON_CLOSE,
        Win32Error::ACCESS_DENIED,
    ),
    (
        GR,
        creation::OPEN_EXISTING,
        flags::OVERLAPPED,
        Win32Error::NOT_SUPPORTED,
    ),
    (GR | GE, creation::OPEN_EXISTING, 0, Win32Error::SUCCESS),
    (GR, creation::OPEN_EXISTING, BACKUP, Win32Error::SUCCESS),
    (0, creation::OPEN_EXISTING, 0, Win32Error::SUCCESS),
    (
        access::MAXIMUM_ALLOWED,
        creation::OPEN_EXISTING,
        0,
        Win32Error::SUCCESS,
    ),
    (
        access::ACCESS_SYSTEM_SECURITY,
        creation::OPEN_EXISTING,
        0,
        Win32Error::PRIVILEGE_NOT_HELD,
    ),
    (GR, 0, 0, Win32Error::INVALID_PARAMETER),
    (GR, 6, 0, Win32Error::INVALID_PARAMETER),
];

#[test]
fn files_follow_the_specified_dispositions() {
    let vfs = vfs();
    let path = r"D:\Tools\appsettings.json";
    for &(desired, disposition, flag_bits, expected) in FILE_CASES {
        let flag_bits = flag_bits
            | flags::SEQUENTIAL_SCAN
            | flags::RANDOM_ACCESS
            | flags::NO_BUFFERING
            | flags::WRITE_THROUGH
            | 0x0010_0000; // SECURITY_SQOS_PRESENT
        let result = create_file(&vfs, path, desired, ALL, disposition, flag_bits);
        assert_eq!(
            code(result),
            expected,
            "{desired:#x} {disposition} {flag_bits:#x}"
        );
    }
}

#[test]
fn opened_files_grant_read_access_only() {
    let vfs = vfs();
    let Ok((Opened::File(file), _)) = create_file(
        &vfs,
        r"D:\Tools\ten.bin",
        access::MAXIMUM_ALLOWED,
        ALL,
        creation::OPEN_EXISTING,
        0,
    ) else {
        panic!("not a file");
    };
    assert_eq!(file.granted_access() & access::MODIFYING, 0);
    assert_ne!(file.granted_access() & access::FILE_READ_DATA, 0);
    assert_eq!(file.entry().size(), 10);
}

#[test]
fn directories_need_backup_semantics_and_stay_read_only() {
    let vfs = vfs();
    let path = r"D:\Tools\data";
    let cases = [
        (GR, creation::OPEN_EXISTING, 0, Win32Error::ACCESS_DENIED),
        (0, creation::OPEN_EXISTING, 0, Win32Error::ACCESS_DENIED),
        (GR, creation::OPEN_EXISTING, BACKUP, Win32Error::SUCCESS),
        (
            GR,
            creation::OPEN_ALWAYS,
            BACKUP,
            Win32Error::ALREADY_EXISTS,
        ),
        (GR, creation::CREATE_NEW, BACKUP, Win32Error::FILE_EXISTS),
        (GR, creation::CREATE_ALWAYS, BACKUP, Win32Error::FILE_EXISTS),
        // A request for a non-directory fails first, whatever the disposition.
        (GR, creation::CREATE_NEW, 0, Win32Error::ACCESS_DENIED),
        (GW, creation::CREATE_ALWAYS, 0, Win32Error::ACCESS_DENIED),
        (GR, creation::OPEN_ALWAYS, 0, Win32Error::ACCESS_DENIED),
        (
            GW,
            creation::TRUNCATE_EXISTING,
            0,
            Win32Error::ACCESS_DENIED,
        ),
        (
            GR,
            creation::TRUNCATE_EXISTING,
            BACKUP,
            Win32Error::INVALID_PARAMETER,
        ),
        (
            GW,
            creation::TRUNCATE_EXISTING,
            BACKUP,
            Win32Error::INVALID_PARAMETER,
        ),
        (
            GW,
            creation::OPEN_EXISTING,
            BACKUP,
            Win32Error::ACCESS_DENIED,
        ),
        (
            GR,
            creation::OPEN_EXISTING,
            BACKUP | flags::DELETE_ON_CLOSE,
            Win32Error::ACCESS_DENIED,
        ),
        (
            GR,
            creation::OPEN_EXISTING,
            BACKUP | flags::OVERLAPPED,
            Win32Error::SUCCESS,
        ),
    ];
    for (desired, disposition, flag_bits, expected) in cases {
        let result = create_file(&vfs, path, desired, ALL, disposition, flag_bits);
        assert_eq!(
            code(result),
            expected,
            "{desired:#x} {disposition} {flag_bits:#x}"
        );
    }
}

#[test]
fn directory_handles_are_real_when_merged_and_enumeration_only_otherwise() {
    let vfs = vfs();
    let open = |path: &str, flag_bits: u32| match create_file(
        &vfs,
        path,
        GR,
        ALL,
        creation::OPEN_EXISTING,
        BACKUP | flag_bits,
    ) {
        Ok((Opened::Directory(candidate), _)) => candidate,
        other => panic!("{path}: {:?}", other.map(|(_, e)| e)),
    };
    let candidate = open(r"D:\Tools\data", 0);
    assert_eq!(candidate.merged().len(), 4);

    let only = open(r"D:\Tools\only", 0).package_only().unwrap();
    assert_eq!(only.info().size, 0);
    assert_eq!(
        open(r"D:\Tools\only", flags::OVERLAPPED)
            .package_only()
            .map(drop),
        Err(Error::NotSupported)
    );

    // Directories open through a package-only handle; the runtime tells which are on disk.
    let request = OpenRequest::new(
        access::FILE_READ_DATA | access::SYNCHRONIZE,
        ALL,
        1,
        options::DIRECTORY_FILE | options::SYNCHRONOUS_IO_NONALERT,
    )
    .unwrap();
    let Verdict::Package(Opened::Directory(inner)) =
        decided(vfs.open_relative(only.base(), &utf16("inner"), &request))
    else {
        panic!("inner");
    };
    let Verdict::Package(Opened::File(leaf)) = decided(
        vfs.open_relative(
            Base::PackageOnly(inner.directory()),
            &utf16("leaf.txt"),
            &OpenRequest::new(
                access::GENERIC_READ | access::SYNCHRONIZE,
                ALL,
                1,
                options::NON_DIRECTORY_FILE | options::SYNCHRONOUS_IO_NONALERT,
            )
            .unwrap(),
        ),
    ) else {
        panic!("leaf");
    };
    assert_eq!(leaf.size(), 0);
    let Resolution::Missed(miss) = vfs.open_relative(only.base(), &utf16("missing"), &request)
    else {
        panic!("missing");
    };
    assert_eq!(miss.error(), Error::ObjectNameNotFound);
}

#[test]
fn the_root_is_opened_by_windows() {
    let vfs = vfs();
    let result = create_file(&vfs, r"D:\Tools", GW, ALL, creation::OPEN_EXISTING, BACKUP);
    assert!(matches!(result, Ok((Opened::Root(_), _))));
}

#[test]
fn native_kind_options() {
    let vfs = vfs();
    let open = |path: &str, option: u32| {
        let request = OpenRequest::new(
            access::FILE_READ_DATA | access::SYNCHRONIZE,
            ALL,
            1,
            option | options::SYNCHRONOUS_IO_NONALERT,
        )
        .unwrap();
        let Verdict::Package(target) = resolve(&vfs, path) else {
            panic!("{path}");
        };
        vfs.open(target, &request).map(drop)
    };
    assert_eq!(
        open(r"D:\Tools\ten.bin", options::DIRECTORY_FILE),
        Err(Error::NotADirectory)
    );
    assert_eq!(
        open(r"D:\Tools\data", options::NON_DIRECTORY_FILE),
        Err(Error::FileIsADirectory)
    );
    assert_eq!(open(r"D:\Tools\ten.bin", 0), Ok(()));
    let asynchronous = OpenRequest::new(access::FILE_READ_DATA, ALL, 1, 0).unwrap();
    let Verdict::Package(target) = resolve(&vfs, r"D:\Tools\ten.bin") else {
        panic!()
    };
    assert_eq!(
        vfs.open(target, &asynchronous).map(drop),
        Err(Error::NotSupported)
    );
}

#[test]
fn named_streams_neither_open_nor_get_created() {
    let vfs = vfs();
    let path = r"D:\Tools\ten.bin:extra";
    assert_eq!(
        code(create_file(&vfs, path, GR, ALL, creation::OPEN_EXISTING, 0)),
        Win32Error::FILE_NOT_FOUND
    );
    for disposition in [
        creation::CREATE_NEW,
        creation::OPEN_ALWAYS,
        creation::CREATE_ALWAYS,
    ] {
        assert_eq!(
            code(create_file(&vfs, path, GW, ALL, disposition, 0)),
            Win32Error::ACCESS_DENIED,
            "{disposition}"
        );
    }
}

#[test]
fn sharing_is_enforced_within_the_process() {
    let vfs = vfs();
    let path = r"D:\Tools\ten.bin";
    let first = create_file(&vfs, path, GR, 0, creation::OPEN_EXISTING, 0).unwrap();
    assert_eq!(
        code(create_file(&vfs, path, GR, ALL, creation::OPEN_EXISTING, 0)),
        Win32Error::SHARING_VIOLATION
    );
    // Opens without data access are not subject to sharing.
    assert_eq!(
        code(create_file(
            &vfs,
            path,
            access::FILE_READ_ATTRIBUTES,
            0,
            creation::OPEN_EXISTING,
            0
        )),
        Win32Error::SUCCESS
    );
    assert_eq!(
        code(create_file(
            &vfs,
            r"D:\Tools\appsettings.json",
            GR,
            0,
            creation::OPEN_EXISTING,
            0
        )),
        Win32Error::SUCCESS
    );
    drop(first);
    let shared = create_file(&vfs, path, GR, share::READ, creation::OPEN_EXISTING, 0).unwrap();
    assert_eq!(
        code(create_file(
            &vfs,
            path,
            GR,
            share::READ,
            creation::OPEN_EXISTING,
            0
        )),
        Win32Error::SUCCESS
    );
    assert_eq!(
        code(create_file(
            &vfs,
            path,
            GR,
            share::WRITE | share::DELETE,
            creation::OPEN_EXISTING,
            0
        )),
        Win32Error::SHARING_VIOLATION
    );
    drop(shared);

    // Package-only directories take part too; merged ones are Windows' to check.
    let only = |share_mode| match create_file(
        &vfs,
        r"D:\Tools\only",
        GR,
        share_mode,
        creation::OPEN_EXISTING,
        BACKUP,
    ) {
        Ok((Opened::Directory(candidate), _)) => candidate.package_only(),
        other => panic!("{:?}", other.map(|(_, e)| e)),
    };
    let exclusive = only(0).unwrap();
    assert_eq!(only(ALL).map(drop), Err(Error::SharingViolation));
    drop(exclusive);
    assert!(only(ALL).is_ok());
}
