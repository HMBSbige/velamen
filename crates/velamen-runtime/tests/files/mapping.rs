use std::ffi::c_void;
use std::ptr;
use std::slice;

use velamen_runtime::abi::mapping as abi;
use velamen_testkit::{last_error, wide_z};
use velamen_vfs::{access, map_access, protection};
use windows_sys::Win32::Foundation::{
    DUPLICATE_SAME_ACCESS, ERROR_ACCESS_DENIED, ERROR_MAPPED_ALIGNMENT, ERROR_NOT_ENOUGH_MEMORY,
    ERROR_NOT_SUPPORTED, HANDLE, TRUE,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW as ImportedCreateFileMappingW, MEM_COMMIT, MEM_MAPPED, MEM_RELEASE,
    MEM_RESERVE, MEMORY_BASIC_INFORMATION, MapViewOfFile as ImportedMapViewOfFile, PAGE_NOACCESS,
    PAGE_READONLY as MAPPED_READONLY, UnmapViewOfFile as ImportedUnmapViewOfFile, VirtualAlloc,
    VirtualFree, VirtualQuery,
};
use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};

use crate::common::{close, duplicate, open_at, pattern};

const LARGE: &str = "large.bin";
const LARGE_OFFSET: u64 = 0x1_0000;

fn to_usize(value: u64) -> usize {
    usize::try_from(value).unwrap()
}

fn raw_section(
    handle: HANDLE,
    protect: u32,
    maximum_size: u32,
    name: Option<&[u16]>,
    attributes: Option<&SECURITY_ATTRIBUTES>,
) -> HANDLE {
    // SAFETY: the handle is open, and optional pointers live for the call; a name is
    // NUL-terminated.
    unsafe {
        abi::create_file_mapping_w(
            handle,
            attributes.map_or(ptr::null(), ptr::from_ref),
            protect,
            0,
            maximum_size,
            name.map_or(ptr::null(), <[u16]>::as_ptr),
        )
    }
}

fn section(handle: HANDLE, protect: u32) -> HANDLE {
    let mapping = raw_section(handle, protect, 0, None, None);
    assert!(!mapping.is_null(), "mapping failed: {}", last_error());
    mapping
}

fn section_a(handle: HANDLE) -> HANDLE {
    // SAFETY: the handle is open; the attributes and name are null.
    let mapping = unsafe {
        abi::create_file_mapping_a(
            handle,
            ptr::null(),
            protection::PAGE_READONLY,
            0,
            0,
            ptr::null(),
        )
    };
    assert!(!mapping.is_null(), "mapping failed: {}", last_error());
    mapping
}

fn try_map(mapping: HANDLE, desired_access: u32, offset: u64, length: usize) -> *mut c_void {
    // SAFETY: the mapping handle is one this test holds; the offset halves reconstruct it.
    unsafe {
        abi::map_view_of_file(
            mapping,
            desired_access,
            u32::try_from(offset >> 32).unwrap(),
            u32::try_from(offset & u64::from(u32::MAX)).unwrap(),
            length,
        )
    }
}

fn map(mapping: HANDLE, desired_access: u32, offset: u64, length: usize) -> *mut c_void {
    let address = try_map(mapping, desired_access, offset, length);
    assert!(
        !address.is_null(),
        "mapping a view failed: {}",
        last_error()
    );
    address
}

fn unmap(address: *mut c_void) {
    // SAFETY: the address is a view this test mapped.
    assert_eq!(unsafe { abi::unmap_view_of_file(address) }, TRUE);
}

fn bytes<'a>(address: *const c_void, len: usize) -> &'a [u8] {
    // SAFETY: the caller mapped at least `len` readable bytes at the address.
    unsafe { slice::from_raw_parts(address.cast::<u8>(), len) }
}

/// Asserts that `view`, mapped at `LARGE_OFFSET` of `LARGE`, holds the rest of the file.
fn assert_large_tail(view: *const c_void) {
    let expected = pattern(200_000);
    let tail = &expected[to_usize(LARGE_OFFSET)..];
    assert_eq!(bytes(view, tail.len()), tail);
}

fn page_size() -> usize {
    let mut info = SYSTEM_INFO::default();
    // SAFETY: GetSystemInfo only fills in the writable structure.
    unsafe { GetSystemInfo(&raw mut info) };
    to_usize(info.dwPageSize.into())
}

fn assert_rejected(mapping: HANDLE, code: u32) {
    assert!(mapping.is_null());
    assert_eq!(last_error(), code);
}

fn assert_view_rejected(mapping: HANDLE, desired_access: u32, offset: u64, code: u32) {
    assert!(try_map(mapping, desired_access, offset, 0).is_null());
    assert_eq!(last_error(), code);
}

pub(crate) fn read_only_views(root: &str) {
    let handle = open_at(root, "read.txt", access::GENERIC_READ, 0);
    let mapping = section(handle, protection::PAGE_READONLY);
    let view = map(mapping, map_access::READ, 0, 0);
    assert_eq!(bytes(view, 11), b"hello world");

    let mut info = MEMORY_BASIC_INFORMATION::default();
    // SAFETY: VirtualQuery only inspects the address space and fills the writable info.
    let written = unsafe { VirtualQuery(view.cast(), &raw mut info, size_of_val(&info)) };
    assert_eq!(written, size_of_val(&info));
    assert_eq!((info.Type, info.State), (MEM_MAPPED, MEM_COMMIT));
    assert_eq!(info.Protect, MAPPED_READONLY);
    // Past the file, the rest of the page is the slot's zero padding.
    let mapped = info.RegionSize;
    assert!(bytes(view, mapped)[11..].iter().all(|&byte| byte == 0));

    // Duplicating the handle would share the mapping with another process.
    assert_eq!(duplicate(mapping, 0, DUPLICATE_SAME_ACCESS), None);
    assert_eq!(last_error(), ERROR_NOT_SUPPORTED);

    unmap(view);
    close(mapping);
    close(handle);

    let handle = open_at(root, "read.txt", access::GENERIC_READ, 0);
    let mapping = section_a(handle);
    let view = map(mapping, map_access::READ, 0, 0);
    assert_eq!(bytes(view, 11), b"hello world");
    unmap(view);
    close(mapping);
    close(handle);

    // `PAGE_EXECUTE_READ` is accepted; the view is still a read data view.
    let handle = open_at(
        root,
        LARGE,
        access::GENERIC_READ | access::GENERIC_EXECUTE,
        0,
    );
    let mapping = section(handle, protection::PAGE_EXECUTE_READ);
    let view = map(mapping, map_access::READ, LARGE_OFFSET, 0);
    assert_large_tail(view);
    unmap(view);
    close(mapping);
    close(handle);
}

pub(crate) fn view_limits(root: &str) {
    let handle = open_at(root, LARGE, access::GENERIC_READ, 0);
    let mapping = section(handle, protection::PAGE_READONLY);
    let size = 200_000_u64;

    assert_view_rejected(mapping, map_access::READ, 4096, ERROR_MAPPED_ALIGNMENT);
    assert_view_rejected(mapping, map_access::READ, 0x4_0000, ERROR_ACCESS_DENIED);
    assert_view_rejected(mapping, map_access::WRITE, 0, ERROR_ACCESS_DENIED);
    assert_view_rejected(mapping, map_access::COPY, 0, ERROR_NOT_SUPPORTED);

    assert!(try_map(mapping, map_access::READ, 0, to_usize(size + 1)).is_null());
    assert_eq!(last_error(), ERROR_ACCESS_DENIED);
    assert_rejected(
        raw_section(
            handle,
            protection::PAGE_READONLY,
            u32::try_from(size + 1).unwrap(),
            None,
            None,
        ),
        ERROR_NOT_ENOUGH_MEMORY,
    );

    assert_rejected(
        raw_section(handle, protection::PAGE_READWRITE, 0, None, None),
        ERROR_ACCESS_DENIED,
    );
    let name = wide_z("velamen-named");
    assert_rejected(
        raw_section(handle, protection::PAGE_READONLY, 0, Some(&name), None),
        ERROR_NOT_SUPPORTED,
    );
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap(),
        lpSecurityDescriptor: ptr::null_mut(),
        bInheritHandle: 1,
    };
    assert_rejected(
        raw_section(
            handle,
            protection::PAGE_READONLY,
            0,
            None,
            Some(&attributes),
        ),
        ERROR_NOT_SUPPORTED,
    );

    close(mapping);
    close(handle);
}

pub(crate) fn view_lifetime(root: &str) {
    let handle = open_at(root, LARGE, access::GENERIC_READ, 0);
    let mapping = section(handle, protection::PAGE_READONLY);
    let view = map(mapping, map_access::READ, LARGE_OFFSET, 0);
    close(mapping);
    close(handle);
    assert_large_tail(view);
    unmap(view);
}

pub(crate) fn fixed_address(root: &str) {
    let page = page_size();
    let handle = open_at(root, "read.txt", access::GENERIC_READ, 0);
    let mapping = section(handle, protection::PAGE_READONLY);
    // Reserve and free an address so Windows is free to map there.
    // SAFETY: the size is one page and the protection only reserves address space.
    let reservation = unsafe { VirtualAlloc(ptr::null(), page, MEM_RESERVE, PAGE_NOACCESS) };
    assert!(!reservation.is_null(), "reserving an address failed");
    // SAFETY: the reservation came from VirtualAlloc and owns exactly one range.
    assert_ne!(unsafe { VirtualFree(reservation, 0, MEM_RELEASE) }, 0);
    // SAFETY: the mapping handle is live and the address is free; the base is only read.
    let view = unsafe {
        abi::map_view_of_file_ex(mapping, map_access::READ, 0, 0, 0, reservation.cast_const())
    };
    assert_eq!(
        view,
        reservation,
        "mapping at a fixed address failed: {}",
        last_error()
    );
    assert_eq!(bytes(view, 11), b"hello world");
    unmap(view);
    close(mapping);
    close(handle);
}

pub(crate) fn disk_files_pass_through(root: &str) {
    let handle = open_at(root, "outside.txt", access::GENERIC_READ, 0);
    let mapping = section(handle, protection::PAGE_READONLY);
    let view = map(mapping, map_access::READ, 0, 0);
    assert_eq!(bytes(view, 12), b"outside-data");
    unmap(view);
    close(mapping);
    close(handle);
}

pub(crate) fn imported_calls(root: &str) {
    let handle = open_at(root, "read.txt", access::GENERIC_READ, 0);
    // SAFETY: the handle is open; the attributes and name are null.
    let mapping = unsafe {
        ImportedCreateFileMappingW(
            handle,
            ptr::null(),
            protection::PAGE_READONLY,
            0,
            0,
            ptr::null(),
        )
    };
    assert!(
        !mapping.is_null(),
        "the imported CreateFileMappingW was not intercepted: {}",
        last_error()
    );
    // SAFETY: the mapping handle is live and the offset and length are valid.
    let view = unsafe { ImportedMapViewOfFile(mapping, map_access::READ, 0, 0, 0) };
    assert!(
        !view.Value.is_null(),
        "the imported MapViewOfFile was not intercepted: {}",
        last_error()
    );
    assert_eq!(bytes(view.Value, 11), b"hello world");
    // SAFETY: the view is the one just mapped.
    assert_eq!(unsafe { ImportedUnmapViewOfFile(view) }, TRUE);
    close(mapping);
    close(handle);
}
