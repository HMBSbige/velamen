//! Read-only mappings. Error codes follow `CreateFileMappingW` and `MapViewOfFile` on a
//! 100,000-byte NTFS file opened for reading (Windows 11 build 26300); the package file
//! here has 200,000 bytes, so the limits scale accordingly.

use velamen_format::DATA_ALIGNMENT;
use velamen_status::Win32Error;
use velamen_vfs::protection::{
    PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE,
    PAGE_WRITECOPY, SEC_COMMIT, SEC_IMAGE, SEC_RESERVE,
};
use velamen_vfs::{Error, FileObject, access, map_access};

use crate::common::{bytes, file_data, open, vfs};

const GRANULARITY: u64 = 0x1_0000;

#[test]
fn sections() {
    let vfs = vfs();
    let read = open(&vfs, r"D:\Tools\data\big.bin", access::GENERIC_READ);
    let execute = open(
        &vfs,
        r"D:\Tools\data\big.bin",
        access::GENERIC_READ | access::GENERIC_EXECUTE,
    );
    let attributes = open(&vfs, r"D:\Tools\data\big.bin", access::FILE_READ_ATTRIBUTES);
    let empty = open(&vfs, r"D:\Tools\data\empty.txt", access::GENERIC_READ);
    let section = |file: &FileObject<'_>, protect, size| {
        file.create_section(protect, size)
            .map(|section| section.size())
            .map_err(Error::win32)
    };
    assert_eq!(section(&read, PAGE_READONLY, 0), Ok(200_000));
    assert_eq!(section(&read, PAGE_READONLY | SEC_COMMIT, 5000), Ok(5000));
    assert_eq!(section(&read, PAGE_READONLY | SEC_RESERVE, 0), Ok(200_000));
    assert_eq!(section(&execute, PAGE_EXECUTE_READ, 0), Ok(200_000));
    assert_eq!(
        section(&read, PAGE_EXECUTE_READ, 0),
        Err(Win32Error::ACCESS_DENIED)
    );
    assert_eq!(
        section(&attributes, PAGE_READONLY, 0),
        Err(Win32Error::ACCESS_DENIED)
    );
    assert_eq!(
        section(&read, PAGE_READWRITE, 0),
        Err(Win32Error::ACCESS_DENIED)
    );
    assert_eq!(
        section(&read, PAGE_EXECUTE_READWRITE, 0),
        Err(Win32Error::ACCESS_DENIED)
    );
    assert_eq!(
        section(&read, PAGE_READONLY, 200_001),
        Err(Win32Error::NOT_ENOUGH_MEMORY)
    );
    assert_eq!(
        section(&empty, PAGE_READONLY, 0),
        Err(Win32Error::FILE_INVALID)
    );
    assert_eq!(
        section(&empty, PAGE_READONLY, 10),
        Err(Win32Error::NOT_ENOUGH_MEMORY)
    );
    assert_eq!(section(&read, 0, 0), Err(Win32Error::INVALID_PARAMETER));
    assert_eq!(
        section(&read, PAGE_NOACCESS, 0),
        Err(Win32Error::INVALID_PARAMETER)
    );
    assert_eq!(
        section(&read, PAGE_WRITECOPY, 0),
        Err(Win32Error::NOT_SUPPORTED)
    );
    assert_eq!(
        section(&read, PAGE_READONLY | SEC_IMAGE, 0),
        Err(Win32Error::NOT_SUPPORTED)
    );
}

#[test]
fn views() {
    let vfs = vfs();
    let big = file_data(r"data\big.bin");
    let file = open(&vfs, r"D:\Tools\data\big.bin", access::GENERIC_READ);
    let section = file.create_section(PAGE_READONLY, 0).unwrap();
    let view = |access, offset, length| {
        section
            .map_view(access, offset, length, GRANULARITY)
            .map_err(Error::win32)
    };
    let whole = view(map_access::READ, 0, 0).unwrap();
    assert_eq!(bytes(whole.clone()), big);
    assert!(whole.start.is_multiple_of(DATA_ALIGNMENT));
    let tail = view(map_access::READ, 0x3_0000, 0).unwrap();
    assert_eq!(bytes(tail), &big[0x3_0000..]);
    let exact = view(map_access::READ, 0x1_0000, 200_000 - 0x1_0000).unwrap();
    assert_eq!(bytes(exact), &big[0x1_0000..]);
    assert_eq!(
        view(map_access::READ, 0x1_0000, 200_000 - 0x1_0000 + 1),
        Err(Win32Error::ACCESS_DENIED)
    );
    assert_eq!(
        view(map_access::READ, 0x4_0000, 0),
        Err(Win32Error::ACCESS_DENIED)
    );
    assert_eq!(
        view(map_access::READ, 0, 200_001),
        Err(Win32Error::ACCESS_DENIED)
    );
    assert_eq!(
        view(map_access::READ, 4096, 0),
        Err(Win32Error::MAPPED_ALIGNMENT)
    );
    assert_eq!(
        view(map_access::WRITE, 0, 0),
        Err(Win32Error::ACCESS_DENIED)
    );
    assert_eq!(
        view(map_access::ALL_ACCESS, 0, 0),
        Err(Win32Error::ACCESS_DENIED)
    );
    assert_eq!(
        view(map_access::READ | map_access::EXECUTE, 0, 0),
        Err(Win32Error::ACCESS_DENIED)
    );
    assert_eq!(view(map_access::COPY, 0, 0), Err(Win32Error::NOT_SUPPORTED));
    assert_eq!(view(0, 0, 0), Err(Win32Error::NOT_SUPPORTED));

    // The view outlives the handles: it describes package bytes, not handle state.
    drop(file);
    assert_eq!(bytes(whole)[..4], big[..4]);
}

#[test]
fn a_smaller_section_limits_views() {
    let vfs = vfs();
    let file = open(&vfs, r"D:\Tools\data\big.bin", access::GENERIC_READ);
    let section = file.create_section(PAGE_READONLY, 0x1_0000 + 10).unwrap();
    let whole = file.create_section(PAGE_READONLY, 0).unwrap();
    assert_eq!(section.range().start, whole.range().start);
    assert_eq!(section.range().end, whole.range().start + 0x1_0000 + 10);
    assert_eq!(
        section.map_view(map_access::READ, 0, 0, GRANULARITY),
        Ok(section.range())
    );
    assert_eq!(
        section
            .map_view(map_access::READ, 0x1_0000, 0, GRANULARITY)
            .map(|range| range.end - range.start),
        Ok(10)
    );
    assert_eq!(
        section.map_view(map_access::READ, 0, 0x1_0000 + 11, GRANULARITY),
        Err(Error::InvalidViewSize)
    );
    assert_eq!(
        section.map_view(map_access::READ, 0, 0, 0x2_0000),
        Err(Error::NotSupported)
    );
}
