//! Native data sections of packaged files answer as those of the deployed files:
//! `NtCreateSection`, `NtMapViewOfSection`, `NtQuerySection`, `NtUnmapViewOfSection[Ex]` and
//! `NtClose`, and apphelp's `SdbGetFileAttributes`, which maps the file it examines through
//! them. What the package does not support fails explicitly.

use std::ffi::c_void;
use std::path::Path;
use std::{fs, ptr, slice};

use velamen_testkit::package::{Item, file};
use velamen_testkit::{last_error, wide_z};
use windows_sys::Wdk::Foundation::{NtClose, OBJECT_ATTRIBUTES};
use windows_sys::Wdk::Storage::FileSystem::NtCreateSection;
use windows_sys::Wdk::System::Memory::{
    NtUnmapViewOfSection, ViewShare, ViewUnmap, ZwMapViewOfSection,
};
use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, GENERIC_READ, HANDLE, NTSTATUS, OBJ_INHERIT, SetLastError, UNICODE_STRING,
};
use windows_sys::Win32::System::Memory::{
    CreateFileMapping2, CreateFileMappingA, CreateFileMappingW, FILE_MAP_EXECUTE, FILE_MAP_READ,
    MEM_ADDRESS_REQUIREMENTS, MEM_EXTENDED_PARAMETER, MEM_PRESERVE_PLACEHOLDER, MEM_RELEASE,
    MEM_REPLACE_PLACEHOLDER, MEM_RESERVE, MEM_RESERVE_PLACEHOLDER, MEM_UNMAP_WITH_TRANSIENT_BOOST,
    MEMORY_BASIC_INFORMATION, MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile3,
    MemExtendedParameterAddressRequirements, MemExtendedParameterNumaNode, PAGE_EXECUTE_READ,
    PAGE_GUARD, PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY, SEC_COMMIT,
    SEC_IMAGE, SEC_LARGE_PAGES, SEC_RESERVE, SECTION_ALL_ACCESS, SECTION_MAP_READ, SECTION_QUERY,
    UnmapViewOfFile, UnmapViewOfFile2, VirtualAlloc, VirtualAlloc2, VirtualFree, VirtualQuery,
};
use windows_sys::Win32::System::SystemServices::MEM_TOP_DOWN;
use windows_sys::Win32::System::Threading::GetCurrentProcess;
use windows_sys::core::BOOL;

use crate::common::{pattern, size_u32};
use crate::twins::{Answers, BEFORE, Twins, at, close, open, status};

/// 0x12C00 bytes: two allocation granules, the second partly used.
const DATA_LEN: usize = 76_800;

#[link(name = "ntdll.dll", kind = "raw-dylib", modifiers = "+verbatim")]
unsafe extern "system" {
    fn NtUnmapViewOfSectionEx(process: HANDLE, base: *const c_void, flags: u32) -> NTSTATUS;
    fn NtQuerySection(
        section: HANDLE,
        class: i32,
        information: *mut c_void,
        length: usize,
        returned: *mut usize,
    ) -> NTSTATUS;
}

/// `ATTRINFO`.
#[repr(C)]
struct AttributeInfo {
    tag: u16,
    flags: u32,
    value: u64,
}

#[link(name = "apphelp.dll", kind = "raw-dylib", modifiers = "+verbatim")]
unsafe extern "system" {
    fn SdbGetFileAttributes(
        path: *const u16,
        info: *mut *mut AttributeInfo,
        count: *mut u32,
    ) -> BOOL;
    fn SdbFreeFileAttributes(info: *mut AttributeInfo) -> BOOL;
}

fn items() -> Vec<Item> {
    let system = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
    vec![
        file("data.bin", &pattern(DATA_LEN)),
        file("empty.bin", b""),
        file(
            "whoami.exe",
            &fs::read(format!(r"{system}\System32\whoami.exe")).unwrap(),
        ),
    ]
}

fn open_read(path: &str) -> HANDLE {
    open(path, GENERIC_READ, 0)
}

fn create(
    file: HANDLE,
    access: u32,
    size: Option<i64>,
    protection: u32,
    allocation: u32,
) -> Result<HANDLE, NTSTATUS> {
    create_with(file, access, ptr::null(), size, protection, allocation)
}

fn create_with(
    file: HANDLE,
    access: u32,
    attributes: *const OBJECT_ATTRIBUTES,
    size: Option<i64>,
    protection: u32,
    allocation: u32,
) -> Result<HANDLE, NTSTATUS> {
    let mut section = ptr::null_mut();
    let size = size.as_ref().map_or(ptr::null(), ptr::from_ref);
    // SAFETY: the handle and size are writable or null and the attributes null or valid.
    let code = unsafe {
        NtCreateSection(
            &raw mut section,
            access,
            attributes,
            size,
            protection,
            allocation,
            file,
        )
    };
    if code < 0 { Err(code) } else { Ok(section) }
}

fn basic(section: HANDLE) -> String {
    let mut information = [0u64; 3];
    let mut returned = 0;
    // SAFETY: the information holds 24 writable bytes and the returned length is writable.
    let code = unsafe {
        NtQuerySection(
            section,
            0,
            information.as_mut_ptr().cast(),
            24,
            &raw mut returned,
        )
    };
    if code < 0 {
        return status(code);
    }
    format!(
        "base {:#x} attributes {:#x} size {} returned {returned}",
        information[0],
        information[1] & 0xFFFF_FFFF,
        information[2]
    )
}

fn section_answer(created: Result<HANDLE, NTSTATUS>) -> String {
    match created {
        Ok(section) => {
            let answer = basic(section);
            // SAFETY: the section is open, and nothing else has it.
            unsafe { NtClose(section) };
            answer
        }
        Err(code) => status(code),
    }
}

#[derive(Clone, Copy)]
struct View {
    base: usize,
    offset: Option<i64>,
    size: usize,
    inherit: i32,
    allocation: u32,
    protection: u32,
    zero_bits: usize,
}

const VIEW: View = View {
    base: 0,
    offset: None,
    size: 0,
    inherit: ViewShare,
    allocation: 0,
    protection: PAGE_READONLY,
    zero_bits: 0,
};

impl View {
    const fn at(self, offset: i64) -> Self {
        Self {
            offset: Some(offset),
            ..self
        }
    }

    const fn sized(self, size: usize) -> Self {
        Self { size, ..self }
    }

    const fn inherited(self, inherit: i32) -> Self {
        Self { inherit, ..self }
    }

    const fn allocated(self, allocation: u32) -> Self {
        Self { allocation, ..self }
    }

    const fn protected(self, protection: u32) -> Self {
        Self { protection, ..self }
    }

    const fn zero_bits(self, zero_bits: usize) -> Self {
        Self { zero_bits, ..self }
    }

    const fn placed(self, base: usize) -> Self {
        Self { base, ..self }
    }
}

fn current_process() -> HANDLE {
    // SAFETY: GetCurrentProcess has no preconditions.
    unsafe { GetCurrentProcess() }
}

fn map(section: HANDLE, view: View) -> (Result<usize, NTSTATUS>, usize, Option<i64>) {
    let mut base = view.base as *mut c_void;
    let mut size = view.size;
    let mut offset = view.offset;
    let offset_pointer = offset.as_mut().map_or(ptr::null_mut(), ptr::from_mut);
    // SAFETY: the outputs are writable locals; Windows places the view.
    let code = unsafe {
        ZwMapViewOfSection(
            section,
            current_process(),
            &raw mut base,
            view.zero_bits,
            0,
            offset_pointer,
            &raw mut size,
            view.inherit,
            view.allocation,
            view.protection,
        )
    };
    let result = if code < 0 {
        Err(code)
    } else {
        Ok(base as usize)
    };
    (result, size, offset)
}

fn unmap(base: usize) -> String {
    // SAFETY: unmapping takes any address; a package view is the test's own.
    status(unsafe { NtUnmapViewOfSection(current_process(), base as *const c_void) })
}

fn byte(address: usize) -> u8 {
    // SAFETY: the callers read bytes of views mapped readable.
    unsafe { *(address as *const u8) }
}

fn view_answer(section: HANDLE, view: View) -> String {
    let (result, size, offset) = map(section, view);
    let base = match result {
        Ok(base) => base,
        Err(code) => return format!("{} size {size} offset {offset:?}", status(code)),
    };
    let start = usize::try_from(view.offset.unwrap_or(0)).unwrap();
    let requested = if view.size == 0 {
        usize::MAX
    } else {
        view.size
    };
    let last = (DATA_LEN - start).min(requested) - 1;
    let bytes = if view.protection == PAGE_READONLY {
        format!(" bytes {} {}", byte(base), byte(base + last))
    } else {
        String::new()
    };
    let top = if base > 0x7FF0_0000_0000 { " top" } else { "" };
    let placed = if base == view.base { " placed" } else { "" };
    format!(
        "ok size {size} offset {offset:?}{bytes}{top}{placed} unmap {}",
        unmap(base)
    )
}

fn creations(root: &Path) -> Answers {
    let file = open_read(&at(root, "data.bin"));
    let empty = open_read(&at(root, "empty.bin"));
    let all = SECTION_ALL_ACCESS;
    let requests = [
        ("default", file, all, None, PAGE_READONLY, SEC_COMMIT),
        (
            "generic read",
            file,
            GENERIC_READ,
            None,
            PAGE_READONLY,
            SEC_COMMIT,
        ),
        (
            "map only",
            file,
            SECTION_MAP_READ,
            None,
            PAGE_READONLY,
            SEC_COMMIT,
        ),
        ("size 0", file, all, Some(0), PAGE_READONLY, SEC_COMMIT),
        ("size 100", file, all, Some(100), PAGE_READONLY, SEC_COMMIT),
        (
            "too big",
            file,
            all,
            Some(1 << 20),
            PAGE_READONLY,
            SEC_COMMIT,
        ),
        ("negative", file, all, Some(-1), PAGE_READONLY, SEC_COMMIT),
        ("read-write", file, all, None, PAGE_READWRITE, SEC_COMMIT),
        ("execute", file, all, None, PAGE_EXECUTE_READ, SEC_COMMIT),
        ("no access", file, all, None, PAGE_NOACCESS, SEC_COMMIT),
        (
            "guard",
            file,
            all,
            None,
            PAGE_READONLY | PAGE_GUARD,
            SEC_COMMIT,
        ),
        ("no attributes", file, all, None, PAGE_READONLY, 0),
        ("reserve", file, all, None, PAGE_READONLY, SEC_RESERVE),
        (
            "both",
            file,
            all,
            None,
            PAGE_READONLY,
            SEC_COMMIT | SEC_RESERVE,
        ),
        (
            "large",
            file,
            all,
            None,
            PAGE_READONLY,
            SEC_COMMIT | SEC_LARGE_PAGES,
        ),
        ("empty", empty, all, None, PAGE_READONLY, SEC_COMMIT),
    ];
    let answers = requests
        .into_iter()
        .map(|(label, file, access, size, protection, allocation)| {
            let created = create(file, access, size, protection, allocation);
            (format!("create {label}"), section_answer(created))
        })
        .collect();
    close(empty);
    close(file);
    answers
}

fn views(section: HANDLE) -> Answers {
    // An address that is free, for a view placed there.
    // SAFETY: reserving and releasing address space touches no memory in use.
    let free = unsafe { VirtualAlloc(ptr::null(), 0x4_0000, MEM_RESERVE, PAGE_NOACCESS) } as usize;
    // SAFETY: as above.
    unsafe { VirtualFree(free as *mut c_void, 0, MEM_RELEASE) };
    let requests = [
        ("default", VIEW),
        ("offset 0", VIEW.at(0)),
        ("second granule", VIEW.at(0x1_0000)),
        ("second granule, 100 bytes", VIEW.at(0x1_0000).sized(100)),
        ("unaligned", VIEW.at(0x1000)),
        ("past the end", VIEW.at(0x2_0000)),
        ("negative", VIEW.at(-0x1_0000)),
        ("whole", VIEW.sized(DATA_LEN)),
        ("too long", VIEW.sized(DATA_LEN + 1)),
        ("unmap inheritance", VIEW.inherited(ViewUnmap)),
        ("no inheritance", VIEW.inherited(0)),
        ("read-write", VIEW.protected(PAGE_READWRITE)),
        ("execute", VIEW.protected(PAGE_EXECUTE_READ)),
        ("no access", VIEW.protected(PAGE_NOACCESS)),
        ("guard", VIEW.protected(PAGE_READONLY | PAGE_GUARD)),
        ("no protection", VIEW.protected(0)),
        ("top down", VIEW.allocated(MEM_TOP_DOWN)),
        ("reserve", VIEW.allocated(MEM_RESERVE)),
        ("zero bits", VIEW.zero_bits(1)),
        ("placed", VIEW.placed(free)),
        ("placed unaligned", VIEW.placed(free + 0x1000)),
    ];
    requests
        .into_iter()
        .map(|(label, view)| (format!("map {label}"), view_answer(section, view)))
        .collect()
}

fn sections_on(root: &Path) -> Answers {
    let mut answers = creations(root);
    let file = open_read(&at(root, "data.bin"));
    let section = create(file, SECTION_ALL_ACCESS, None, PAGE_READONLY, SEC_COMMIT).unwrap();
    answers.extend(views(section));
    let query_only = create(file, SECTION_QUERY, None, PAGE_READONLY, SEC_COMMIT).unwrap();
    answers.push(("map query only".to_owned(), view_answer(query_only, VIEW)));
    // SAFETY: the section is open, and nothing else has it.
    unsafe { NtClose(query_only) };
    answers.extend(queries(section));
    answers.extend(unmapping(section, file));
    // SAFETY: as above.
    answers.push(("close".to_owned(), status(unsafe { NtClose(section) })));
    answers.push(("closed".to_owned(), basic(section)));
    close(file);
    answers.push(("apphelp".to_owned(), attributes(&at(root, "whoami.exe"))));
    answers
}

fn queries(section: HANDLE) -> Answers {
    let mut information = [0u8; 64];
    let mut query = |class: i32, length: usize| {
        let mut returned = 12_345;
        // SAFETY: the information holds `length` writable bytes and the length is writable.
        let code = unsafe {
            NtQuerySection(
                section,
                class,
                information.as_mut_ptr().cast(),
                length,
                &raw mut returned,
            )
        };
        format!("{} returned {returned}", status(code))
    };
    [
        (0, 24),
        (0, 32),
        (0, 23),
        (1, 64),
        (1, 63),
        (2, 8),
        (2, 4),
        (3, 8),
        (4, 16),
        (-1, 8),
    ]
    .into_iter()
    .map(|(class, length)| (format!("query {class} {length}"), query(class, length)))
    .collect()
}

fn unmapping(section: HANDLE, file: HANDLE) -> Answers {
    let view = || map(section, VIEW).0.unwrap();
    let base = view();
    let mut answers = vec![
        ("unmap inside", unmap(base + 0x2000)),
        ("unmap again", unmap(base)),
    ];
    let base = view();
    // SAFETY: unmapping takes any address and flags.
    let preserve = unsafe {
        NtUnmapViewOfSectionEx(
            current_process(),
            base as *const c_void,
            MEM_PRESERVE_PLACEHOLDER,
        )
    };
    // SAFETY: as above.
    let boost = unsafe {
        NtUnmapViewOfSectionEx(
            current_process(),
            base as *const c_void,
            MEM_UNMAP_WITH_TRANSIENT_BOOST,
        )
    };
    answers.push(("unmap preserving a placeholder", status(preserve)));
    answers.push(("unmap with a boost", status(boost)));

    // A view outlives its section.
    let other = create(file, SECTION_ALL_ACCESS, None, PAGE_READONLY, SEC_COMMIT).unwrap();
    let kept = map(other, VIEW).0.unwrap();
    // SAFETY: the section is open, and nothing else has it.
    unsafe { NtClose(other) };
    answers.push(("kept", format!("{} {}", byte(kept + 9), unmap(kept))));

    // SAFETY: the file is open; the other arguments are plain values or null.
    let mapping =
        unsafe { CreateFileMappingW(file, ptr::null(), PAGE_READONLY, 0, 0, ptr::null()) };
    let native = map(mapping, VIEW).0.unwrap();
    let address = MEMORY_MAPPED_VIEW_ADDRESS {
        Value: native as *mut c_void,
    };
    // SAFETY: the view is the test's own.
    answers.push((
        "Win32 unmap of a native view",
        unsafe { UnmapViewOfFile(address) }.to_string(),
    ));
    answers.push(("native query of a Win32 section", basic(mapping)));
    close(mapping);
    answers
        .into_iter()
        .map(|(label, answer)| (label.to_owned(), answer))
        .collect()
}

fn attributes(path: &str) -> String {
    let mut info = ptr::null_mut();
    let mut count = 0;
    // SAFETY: the path is NUL-terminated and the outputs are writable.
    let ok = unsafe { SdbGetFileAttributes(wide_z(path).as_ptr(), &raw mut info, &raw mut count) };
    assert_ne!(ok, 0, "SdbGetFileAttributes({path})");
    // SAFETY: apphelp returned `count` attributes there.
    let attributes = unsafe { slice::from_raw_parts(info, count as usize) };
    let listed: Vec<String> = attributes
        .iter()
        .map(|attribute| {
            let value = if attribute.tag & 0xF000 == 0x6000 && attribute.flags & 1 != 0 {
                // SAFETY: an available string attribute points to a NUL-terminated string.
                let text = unsafe { widestring(attribute.value as *const u16) };
                format!("{text:?}")
            } else {
                format!("{:#x}", attribute.value)
            };
            format!("{:#x}/{}={value}", attribute.tag, attribute.flags)
        })
        .collect();
    // SAFETY: apphelp allocated the attributes.
    unsafe { SdbFreeFileAttributes(info) };
    format!("{count}: {}", listed.join(" "))
}

/// # Safety
///
/// `text` must point to a NUL-terminated string.
unsafe fn widestring(text: *const u16) -> String {
    let mut length = 0;
    // SAFETY: the caller's guarantee: every unit up to the terminator is readable.
    while unsafe { text.wrapping_add(length).read() } != 0 {
        length += 1;
    }
    // SAFETY: as above.
    String::from_utf16_lossy(unsafe { slice::from_raw_parts(text, length) })
}

pub(crate) fn like_disk() {
    let twins = Twins::new(&items());
    twins.compare(sections_on);
}

/// The last error `CreateFileMapping[A/W]` leaves when it succeeds, from a preset one: a stale
/// `ERROR_ALREADY_EXISTS` would read as a mapping that already existed.
fn mapping_errors(root: &Path) -> Answers {
    let file = open_read(&at(root, "data.bin"));
    let mut answers = Answers::new();
    for preset in [0, BEFORE, ERROR_ALREADY_EXISTS] {
        for ansi in [false, true] {
            // SAFETY: SetLastError writes one thread-local value.
            unsafe { SetLastError(preset) };
            let mapping = if ansi {
                // SAFETY: the file is open; the other arguments are plain values or null.
                unsafe { CreateFileMappingA(file, ptr::null(), PAGE_READONLY, 0, 0, ptr::null()) }
            } else {
                // SAFETY: as above.
                unsafe { CreateFileMappingW(file, ptr::null(), PAGE_READONLY, 0, 0, ptr::null()) }
            };
            let error = last_error();
            answers.push((
                format!("CreateFileMapping ANSI {ansi} after {preset}"),
                format!("{} error {error}", !mapping.is_null()),
            ));
            close(mapping);
        }
    }
    close(file);
    answers
}

pub(crate) fn mapping_errors_like_disk() {
    Twins::new(&items()).compare(mapping_errors);
}

/// `CreateFileMapping2`, which creates its section with `NtCreateSectionEx`.
fn mapping_2(file: HANDLE, access: u32, protection: u32, attributes: u32, size: u64) -> String {
    // SAFETY: SetLastError writes one thread-local value.
    unsafe { SetLastError(BEFORE) };
    // SAFETY: the file is open; no name, attributes or extended parameters.
    let mapping = unsafe {
        CreateFileMapping2(
            file,
            ptr::null(),
            access,
            protection,
            attributes,
            size,
            ptr::null(),
            ptr::null_mut(),
            0,
        )
    };
    if mapping.is_null() {
        return format!("error {}", last_error());
    }
    let answer = format!("error {} {}", last_error(), basic(mapping));
    close(mapping);
    answer
}

/// One `MapViewOfFile3` request, which maps with `NtMapViewOfSectionEx`.
#[derive(Clone, Copy)]
struct View3 {
    offset: u64,
    size: usize,
    allocation: u32,
    protection: u32,
    /// The size of a placeholder to map into, reserved for the view.
    placeholder: Option<usize>,
}

const VIEW_3: View3 = View3 {
    offset: 0,
    size: 0,
    allocation: 0,
    protection: PAGE_READONLY,
    placeholder: None,
};

fn view_3(mapping: HANDLE, view: View3) -> String {
    let placeholder = view.placeholder.map(|size| {
        // SAFETY: a reservation of address space touches no memory in use.
        let base = unsafe {
            VirtualAlloc2(
                ptr::null_mut(),
                ptr::null(),
                size,
                MEM_RESERVE | MEM_RESERVE_PLACEHOLDER,
                PAGE_NOACCESS,
                ptr::null_mut(),
                0,
            )
        };
        assert!(!base.is_null(), "{}", last_error());
        base
    });
    // SAFETY: SetLastError writes one thread-local value.
    unsafe { SetLastError(BEFORE) };
    // SAFETY: the mapping is open, and the base null or the test's own placeholder.
    let address = unsafe {
        MapViewOfFile3(
            mapping,
            current_process(),
            placeholder.unwrap_or(ptr::null_mut()),
            view.offset,
            view.size,
            view.allocation,
            view.protection,
            ptr::null_mut(),
            0,
        )
    };
    let error = last_error();
    let answer = if address.Value.is_null() {
        format!("error {error}")
    } else {
        let base = address.Value as usize;
        let mut region = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: the structure is writable for its size.
        unsafe {
            VirtualQuery(
                address.Value,
                &raw mut region,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        let start = usize::try_from(view.offset).unwrap();
        let last = (DATA_LEN - start).min(region.RegionSize) - 1;
        let placed = if Some(address.Value) == placeholder {
            " placed"
        } else {
            ""
        };
        let flags = if placeholder.is_some() {
            MEM_PRESERVE_PLACEHOLDER
        } else {
            0
        };
        let bytes = (byte(base), byte(base + last));
        // SAFETY: the view is the test's own.
        let unmapped = unsafe { UnmapViewOfFile2(current_process(), address, flags) };
        format!(
            "error {error} size {:#x} protection {:#x} bytes {bytes:?}{placed} unmap {unmapped}",
            region.RegionSize, region.Protect,
        )
    };
    if let Some(placeholder) = placeholder {
        // SAFETY: the placeholder is the test's own, and no view is left in it.
        unsafe { VirtualFree(placeholder, 0, MEM_RELEASE) };
    }
    answer
}

fn extended(root: &Path) -> Answers {
    let file = open_read(&at(root, "data.bin"));
    let read = FILE_MAP_READ;
    let query = FILE_MAP_READ | SECTION_QUERY;
    let mut answers = Answers::new();
    for (label, access, protection, attributes, size) in [
        ("read", read, PAGE_READONLY, 0, 0),
        ("read and query", query, PAGE_READONLY, 0, 0),
        ("committed", query, PAGE_READONLY, SEC_COMMIT, 0),
        ("sized", query, PAGE_READONLY, 0, 100),
        ("too big", query, PAGE_READONLY, 0, 1 << 20),
        ("read-write", query, PAGE_READWRITE, 0, 0),
        ("execute", query | FILE_MAP_EXECUTE, PAGE_EXECUTE_READ, 0, 0),
    ] {
        answers.push((
            format!("CreateFileMapping2 {label}"),
            mapping_2(file, access, protection, attributes, size),
        ));
    }
    // SAFETY: the file is open; no name, attributes or extended parameters.
    let mapping = unsafe {
        CreateFileMapping2(
            file,
            ptr::null(),
            query,
            PAGE_READONLY,
            0,
            0,
            ptr::null(),
            ptr::null_mut(),
            0,
        )
    };
    assert!(!mapping.is_null(), "{}", last_error());
    answers.extend(views_3(mapping));
    close(mapping);
    close(file);
    answers
}

fn views_3(mapping: HANDLE) -> Answers {
    let granule = 0x1_0000;
    let mut answers = Answers::new();
    for (label, view) in [
        ("whole", VIEW_3),
        (
            "second granule",
            View3 {
                offset: granule,
                size: 100,
                ..VIEW_3
            },
        ),
        (
            "unaligned",
            View3 {
                offset: 0x1000,
                ..VIEW_3
            },
        ),
        (
            "past the end",
            View3 {
                offset: 0x2_0000,
                ..VIEW_3
            },
        ),
        (
            "read-write",
            View3 {
                protection: PAGE_READWRITE,
                ..VIEW_3
            },
        ),
        (
            "top down",
            View3 {
                allocation: MEM_TOP_DOWN,
                ..VIEW_3
            },
        ),
        (
            "placeholder",
            View3 {
                size: 0x1_0000,
                allocation: MEM_REPLACE_PLACEHOLDER,
                placeholder: Some(0x1_0000),
                ..VIEW_3
            },
        ),
        (
            "placeholder of the second granule",
            View3 {
                offset: granule,
                size: 0x1_0000,
                allocation: MEM_REPLACE_PLACEHOLDER,
                placeholder: Some(0x1_0000),
                ..VIEW_3
            },
        ),
        (
            "part of a placeholder",
            View3 {
                size: 0x1_0000,
                allocation: MEM_REPLACE_PLACEHOLDER,
                placeholder: Some(0x2_0000),
                ..VIEW_3
            },
        ),
        (
            "placeholder without replacing",
            View3 {
                size: 0x1_0000,
                placeholder: Some(0x1_0000),
                ..VIEW_3
            },
        ),
    ] {
        answers.push((format!("MapViewOfFile3 {label}"), view_3(mapping, view)));
    }
    answers
}

pub(crate) fn extended_like_disk() {
    Twins::new(&items()).compare(extended);
}

/// One extended parameter, asking for NUMA node 0.
fn mapping_2_extended(file: HANDLE) -> String {
    let mut parameter = MEM_EXTENDED_PARAMETER::default();
    parameter.Anonymous1._bitfield = u64::from(MemExtendedParameterNumaNode.cast_unsigned());
    // SAFETY: the file is open and the parameter readable; no name or attributes.
    let mapping = unsafe {
        CreateFileMapping2(
            file,
            ptr::null(),
            FILE_MAP_READ,
            PAGE_READONLY,
            0,
            0,
            ptr::null(),
            &raw mut parameter,
            1,
        )
    };
    if mapping.is_null() {
        return format!("error {}", last_error());
    }
    close(mapping);
    "ok".to_owned()
}

/// One extended parameter, which leaves Windows free to place the view.
fn view_3_extended(mapping: HANDLE) -> String {
    let mut requirements = MEM_ADDRESS_REQUIREMENTS::default();
    let mut parameter = MEM_EXTENDED_PARAMETER::default();
    parameter.Anonymous1._bitfield =
        u64::from(MemExtendedParameterAddressRequirements.cast_unsigned());
    parameter.Anonymous2.Pointer = (&raw mut requirements).cast();
    // SAFETY: the mapping is open, and the parameter and the requirements it points to are
    // readable.
    let address = unsafe {
        MapViewOfFile3(
            mapping,
            current_process(),
            ptr::null(),
            0,
            0,
            0,
            PAGE_READONLY,
            &raw mut parameter,
            1,
        )
    };
    if address.Value.is_null() {
        return format!("error {}", last_error());
    }
    // SAFETY: the view is the test's own.
    unsafe { UnmapViewOfFile(address) };
    "ok".to_owned()
}

/// What the package refuses explicitly: an image section, which needs a file object, names and
/// inheritance, copy-on-write views, views in another process, and extended parameters.
pub(crate) fn package_refusals() {
    let twins = Twins::new(&items());
    let path = at(&twins.packaged, "data.bin");
    let answers = twins.hooked(|| {
        let file = open_read(&path);
        let mut name_units = wide_z("velamen-section");
        let name = UNICODE_STRING {
            Length: 30,
            MaximumLength: 32,
            Buffer: name_units.as_mut_ptr(),
        };
        let named = OBJECT_ATTRIBUTES {
            Length: size_u32::<OBJECT_ATTRIBUTES>(),
            ObjectName: &raw const name,
            ..Default::default()
        };
        let inherited = OBJECT_ATTRIBUTES {
            Length: size_u32::<OBJECT_ATTRIBUTES>(),
            Attributes: OBJ_INHERIT,
            ..Default::default()
        };
        let section = create(file, SECTION_ALL_ACCESS, None, PAGE_READONLY, SEC_COMMIT).unwrap();
        let answers = [
            section_answer(create(
                file,
                SECTION_ALL_ACCESS,
                None,
                PAGE_READONLY,
                SEC_IMAGE,
            )),
            section_answer(create_with(
                file,
                SECTION_ALL_ACCESS,
                &raw const named,
                None,
                PAGE_READONLY,
                SEC_COMMIT,
            )),
            section_answer(create_with(
                file,
                SECTION_ALL_ACCESS,
                &raw const inherited,
                None,
                PAGE_READONLY,
                SEC_COMMIT,
            )),
            section_answer(create(
                file,
                SECTION_ALL_ACCESS,
                None,
                PAGE_WRITECOPY,
                SEC_COMMIT,
            )),
            view_answer(section, VIEW.protected(PAGE_WRITECOPY)),
            mapping_2_extended(file),
            view_3_extended(section),
        ];
        // SAFETY: the section is open, and nothing else has it.
        unsafe { NtClose(section) };
        close(file);
        answers
    });
    assert_eq!(
        answers,
        [
            "status 0xC00000BB",
            "status 0xC00000BB",
            "status 0xC00000BB",
            "status 0xC00000BB",
            "status 0xC00000BB size 0 offset None",
            "error 50",
            "error 50",
        ]
    );
}
