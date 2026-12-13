use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::{ptr, slice, thread};

use velamen_format::DATA_ALIGNMENT;
use velamen_runtime::{DataView, MapError};
use velamen_testkit::Scratch;
use velamen_testkit::package::{Product, write_product};
use velamen_vfs::protection::{PAGE_EXECUTE_READ, PAGE_READONLY, PAGE_READWRITE};
use velamen_vfs::{Error, access, map_access};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SHARING_VIOLATION};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, FILE_MAP_WRITE, MEM_COMMIT, MEM_MAPPED, MEMORY_BASIC_INFORMATION,
    MapViewOfFile, UnmapViewOfFile, VirtualQuery,
};
use windows_sys::Win32::System::ProcessStatus::GetMappedFileNameW;
use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

use crate::common::{load, load_shared, open, sample, sharing_violation, to_usize, vfs};

/// Not zero, so that a view that ignores where the package starts maps the filler.
const PREFIX: u64 = 2 * DATA_ALIGNMENT;
const BIG: &str = r"data\big.bin";

fn product(scratch: &Scratch) -> Product {
    write_product(&scratch.path("product.exe"), PREFIX, &sample(), 5000)
}

fn page_size() -> usize {
    let mut info = SYSTEM_INFO::default();
    // SAFETY: GetSystemInfo only fills in the writable `info`.
    unsafe { GetSystemInfo(&raw mut info) };
    to_usize(info.dwPageSize.into())
}

fn query(address: *const u8) -> MEMORY_BASIC_INFORMATION {
    let mut info = MEMORY_BASIC_INFORMATION::default();
    // SAFETY: VirtualQuery only inspects the address space and fills in the writable
    // `info` of the stated size.
    let written = unsafe { VirtualQuery(address.cast(), &raw mut info, size_of_val(&info)) };
    assert_eq!(written, size_of_val(&info));
    info
}

/// Windows names the view by a device path, so only the parent directory and file name are
/// compared.
fn maps(address: *const u8, path: &Path) -> bool {
    let component = |path: &Path| path.file_name().unwrap().to_str().unwrap().to_owned();
    let suffix = format!(
        r"\{}\{}",
        component(path.parent().unwrap()),
        component(path)
    );
    // SAFETY: GetCurrentProcess has no preconditions.
    let process = unsafe { GetCurrentProcess() };
    let mut name = [0_u16; 1024];
    // SAFETY: `name` is writable for the stated length; the call only inspects the
    // address space.
    let len = unsafe {
        GetMappedFileNameW(
            process,
            address.cast(),
            name.as_mut_ptr(),
            name.len().try_into().unwrap(),
        )
    };
    let name = String::from_utf16_lossy(&name[..to_usize(len.into())]);
    len != 0 && name.to_lowercase().ends_with(&suffix.to_lowercase())
}

fn bytes(view: &DataView) -> &[u8] {
    // SAFETY: each test owns its local fixture, makes no changes while these bytes
    // are borrowed, and keeps the view mapped for the duration of the borrow.
    unsafe { &*view.as_raw_slice() }
}

fn assert_view(view: &DataView, product: &Product, expected: &[u8]) {
    assert_eq!(bytes(view), expected);
    let info = query(view.as_ptr());
    assert_eq!(info.BaseAddress.cast_const().cast(), view.as_ptr());
    assert_eq!(info.AllocationBase, info.BaseAddress);
    assert_eq!((info.Type, info.State), (MEM_MAPPED, MEM_COMMIT));
    assert_eq!(
        (info.Protect, info.AllocationProtect),
        (PAGE_READONLY, PAGE_READONLY)
    );
    assert!(maps(view.as_ptr(), &product.path));
}

/// The bytes from the end of `view` to the end of its last page, which Windows maps too.
fn page_tail(view: &DataView) -> Vec<u8> {
    let len = view.as_raw_slice().len();
    let mapped = query(view.as_ptr()).RegionSize;
    assert_eq!(mapped, len.next_multiple_of(page_size()));
    // SAFETY: VirtualQuery just reported `mapped` readable bytes at the start of the view,
    // which stays mapped while it is borrowed here.
    let pages = unsafe { slice::from_raw_parts(view.as_ptr(), mapped) };
    pages[len..].to_vec()
}

fn writer(path: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).open(path)
}

fn os_error<T>(result: &Result<T, MapError>) -> Option<i32> {
    match result {
        Err(MapError::Io(error)) => error.raw_os_error(),
        _ => None,
    }
}

#[test]
fn files_map_as_read_only_views_of_the_product() {
    let scratch = Scratch::new("map-views");
    let product = product(&scratch);
    let package = load(&product);
    let reader = package.mount().unwrap();
    let vfs = vfs(*reader.index());
    for item in &product.items {
        let Some(data) = item.data.as_ref().filter(|data| !data.is_empty()) else {
            continue;
        };
        let file = open(&vfs, item.path, access::GENERIC_READ);
        let section = reader.create_section(&file, PAGE_READONLY, 0).unwrap();
        let view = section.map_view(map_access::READ, 0, 0).unwrap();
        assert_view(&view, &product, &data.slice(0..data.len()));
        assert!(
            page_tail(&view).iter().all(|&byte| byte == 0),
            "{}",
            item.path
        );
    }
}

#[test]
fn executable_sections_still_map_views_that_cannot_execute() {
    let scratch = Scratch::new("map-execute");
    let product = product(&scratch);
    let package = load(&product);
    let reader = package.mount().unwrap();
    let vfs = vfs(*reader.index());
    let file = open(
        &vfs,
        "ten.bin",
        access::GENERIC_READ | access::GENERIC_EXECUTE,
    );
    let section = reader.create_section(&file, PAGE_EXECUTE_READ, 0).unwrap();
    assert!(matches!(
        section.map_view(map_access::READ | map_access::EXECUTE, 0, 0),
        Err(MapError::Vfs(Error::NotSupported))
    ));
    let view = section.map_view(map_access::READ, 0, 0).unwrap();
    assert_view(&view, &product, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
}

#[test]
fn views_cover_the_requested_part_of_one_file() {
    let scratch = Scratch::new("map-bounds");
    let product = product(&scratch);
    let package = load(&product);
    let reader = package.mount().unwrap();
    let vfs = vfs(*reader.index());
    let data = product.item(BIG).data();
    let size = data.len();
    let page = page_size() as u64;
    let file = open(&vfs, BIG, access::GENERIC_READ);
    let whole = reader.create_section(&file, PAGE_READONLY, 0).unwrap();
    for (offset, length, end) in [
        (0, size, size),
        (0x1_0000, 0, size),
        (0x3_0000, 0, size),
        (0x1_0000, 10, 0x1_0000 + 10),
    ] {
        let view = whole.map_view(map_access::READ, offset, length).unwrap();
        assert_view(&view, &product, &data.slice(offset..end));
        let mut tail = data.slice(end..end.next_multiple_of(page));
        let mapped_tail = page_tail(&view);
        tail.resize(mapped_tail.len(), 0);
        assert_eq!(mapped_tail, tail, "at {offset}, {length} bytes");
    }
    for (access, offset, length, expected) in [
        (map_access::READ, 4096, 0, Error::MappedAlignment),
        (map_access::READ, 0x4_0000, 0, Error::InvalidViewSize),
        (map_access::READ, 0, size + 1, Error::InvalidViewSize),
        (map_access::WRITE, 0, 0, Error::AccessDenied),
        (map_access::COPY, 0, 0, Error::NotSupported),
    ] {
        assert!(
            matches!(
                whole.map_view(access, offset, length),
                Err(MapError::Vfs(error)) if error == expected
            ),
            "{access:#x} at {offset}, {length} bytes"
        );
    }

    // A section shorter than the file ends its views early; Windows still shows the rest of
    // the page from the file.
    let short = reader
        .create_section(&file, PAGE_READONLY, 0x1_0000 + 10)
        .unwrap();
    let view = short.map_view(map_access::READ, 0x1_0000, 0).unwrap();
    assert_view(&view, &product, &data.slice(0x1_0000..0x1_0000 + 10));
    assert_eq!(page_tail(&view), data.slice(0x1_0000 + 10..0x1_0000 + page));
    assert!(matches!(
        short.map_view(map_access::READ, 0, 0x1_0000 + 11),
        Err(MapError::Vfs(Error::InvalidViewSize))
    ));
}

#[test]
fn a_view_of_a_full_slot_ends_with_it() {
    let scratch = Scratch::new("map-full-slot");
    let product = product(&scratch);
    let package = load(&product);
    let reader = package.mount().unwrap();
    let vfs = vfs(*reader.index());
    let data = product.item(r"data\exact.bin").data();
    assert_eq!(data.len(), DATA_ALIGNMENT);
    let file = open(&vfs, r"data\exact.bin", access::GENERIC_READ);
    let section = reader.create_section(&file, PAGE_READONLY, 0).unwrap();
    let view = section.map_view(map_access::READ, 0, 0).unwrap();
    assert_view(&view, &product, &data.slice(0..DATA_ALIGNMENT));
    assert_eq!(page_tail(&view), []);
    let after = view.as_ptr().wrapping_add(to_usize(DATA_ALIGNMENT));
    assert_ne!(
        query(after).AllocationBase,
        query(view.as_ptr()).AllocationBase
    );
}

#[test]
fn a_view_outlives_every_other_owner() {
    let scratch = Scratch::new("map-lifetime");
    let product = product(&scratch);
    let data = product.item(BIG).data();
    let expected = data.slice(0x1_0000..data.len());
    let view = {
        let package = load(&product);
        let reader = package.mount().unwrap();
        let vfs = vfs(*reader.index());
        let file = open(&vfs, BIG, access::GENERIC_READ);
        let section = reader.create_section(&file, PAGE_READONLY, 0).unwrap();
        section.map_view(map_access::READ, 0x1_0000, 0).unwrap()
    };
    assert_view(&view, &product, &expected);

    let address = view.as_ptr().addr();
    thread::spawn(move || {
        assert_eq!(bytes(&view), expected);
        drop(view);
    })
    .join()
    .unwrap();
    assert!(!maps(ptr::without_provenance(address), &product.path));
}

#[test]
fn views_keep_writers_out_of_the_product() {
    let scratch = Scratch::new("map-writers");
    let product = product(&scratch);
    let view = {
        let package = load_shared(&product);
        let reader = package.mount().unwrap();
        let vfs = vfs(*reader.index());
        let file = open(&vfs, "ten.bin", access::GENERIC_READ);

        let open_writer = writer(&product.path).unwrap();
        let refused = reader.create_section(&file, PAGE_READONLY, 0);
        assert_eq!(
            os_error(&refused),
            Some(ERROR_SHARING_VIOLATION.cast_signed())
        );
        drop(open_writer);

        let section = reader.create_section(&file, PAGE_READONLY, 0).unwrap();
        assert!(sharing_violation(writer(&product.path)));
        section.map_view(map_access::READ, 0, 0).unwrap()
    };
    assert!(sharing_violation(writer(&product.path)));
    assert_eq!(bytes(&view), [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    drop(view);
    writer(&product.path).unwrap();
}

/// A writable view counts as a writer even after its handles are closed.
#[test]
fn a_writable_view_of_the_product_keeps_sections_out() {
    let scratch = Scratch::new("map-writable-view");
    let product = product(&scratch);
    let writable = {
        let handle = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&product.path)
            .unwrap();
        // SAFETY: `handle` is open with read and write access; null attributes and name
        // ask for an unnamed section.
        let mapping = unsafe {
            CreateFileMappingW(
                handle.as_raw_handle(),
                ptr::null(),
                PAGE_READWRITE,
                0,
                0,
                ptr::null(),
            )
        };
        assert!(!mapping.is_null());
        // SAFETY: `mapping` is a read-write section of at least one page.
        let view = unsafe { MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 0, 4096) };
        // SAFETY: `mapping` is a handle this test owns; the view keeps the section.
        unsafe { CloseHandle(mapping) };
        assert!(!view.Value.is_null());
        view
    };
    let package = load_shared(&product);
    let reader = package.mount().unwrap();
    let vfs = vfs(*reader.index());
    let file = open(&vfs, "ten.bin", access::GENERIC_READ);
    let refused = reader.create_section(&file, PAGE_READONLY, 0);
    assert_eq!(
        os_error(&refused),
        Some(ERROR_SHARING_VIOLATION.cast_signed())
    );
    // SAFETY: `writable` is a view this test mapped and nothing else uses.
    unsafe { UnmapViewOfFile(writable) };
    reader.create_section(&file, PAGE_READONLY, 0).unwrap();
}

#[test]
fn refused_requests_hold_nothing() {
    let scratch = Scratch::new("map-refused");
    let product = product(&scratch);
    let twin = write_product(&scratch.path("twin.exe"), PREFIX, &sample(), 5000);
    let package = load_shared(&product);
    let reader = package.mount().unwrap();
    let vfs = vfs(*reader.index());
    let twin_package = load(&twin);
    let twin_reader = twin_package.mount().unwrap();
    let twin_vfs = crate::common::vfs(*twin_reader.index());

    let foreign = open(&twin_vfs, "ten.bin", access::GENERIC_READ);
    assert!(matches!(
        reader.create_section(&foreign, PAGE_READONLY, 0),
        Err(MapError::ForeignEntry)
    ));
    let ten = open(&vfs, "ten.bin", access::GENERIC_READ);
    let attributes = open(&vfs, "ten.bin", access::FILE_READ_ATTRIBUTES);
    let empty = open(&vfs, r"data\empty.txt", access::GENERIC_READ);
    for (file, protect, size, expected) in [
        (&ten, PAGE_READWRITE, 0, Error::AccessDenied),
        (&attributes, PAGE_READONLY, 0, Error::AccessDenied),
        (&ten, PAGE_READONLY, 11, Error::SectionTooBig),
        (&empty, PAGE_READONLY, 0, Error::MappedFileSizeZero),
    ] {
        assert!(matches!(
            reader.create_section(file, protect, size),
            Err(MapError::Vfs(error)) if error == expected
        ));
    }
    writer(&product.path).unwrap();

    // The product shrinks after loading, which the backing allows; Windows then refuses a
    // section that would end beyond it.
    let big = open(&vfs, BIG, access::GENERIC_READ);
    writer(&product.path).unwrap().set_len(PREFIX).unwrap();
    let refused = reader.create_section(&big, PAGE_READONLY, 0);
    assert!(matches!(refused, Err(MapError::Io(_))));
    writer(&product.path).unwrap();
}
