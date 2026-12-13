use std::ffi::CStr;
use std::fs;
use std::{ptr, slice};

use velamen_pe::resource_type::{RCDATA, STRING};
use velamen_runtime::hooks::RuntimeHooks;
use velamen_testkit::last_error;
use velamen_testkit::package::{Item, module, write_package};
use velamen_testkit::{Scratch, samples, wide_z};
use windows_sys::Win32::Foundation::{
    ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER, ERROR_MOD_NOT_FOUND,
    ERROR_RESOURCE_DATA_NOT_FOUND, ERROR_RESOURCE_LANG_NOT_FOUND, ERROR_RESOURCE_NAME_NOT_FOUND,
    ERROR_RESOURCE_TYPE_NOT_FOUND, FALSE, HMODULE, HRSRC, SetLastError, TRUE,
};
use windows_sys::Win32::System::LibraryLoader::{
    FindResourceA, FindResourceExA, FindResourceExW, FindResourceW,
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
    GetModuleFileNameA, GetModuleFileNameW, GetModuleHandleA, GetModuleHandleExA,
    GetModuleHandleExW, LOAD_LIBRARY_AS_DATAFILE, LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE,
    LOAD_LIBRARY_AS_IMAGE_RESOURCE, LOAD_LIBRARY_SEARCH_APPLICATION_DIR, LoadResource,
    LockResource, SizeofResource,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{LoadStringA, LoadStringW};

use crate::events::{clear_events, events};
use crate::loader::{free, load, load_ex, load_library_ex, module_handle, proc};
use crate::named;
use crate::service::service;

const BLOB: u16 = 201;
const GREETING: u16 = 101;

/// Both file-name forms fail, as Windows does for a `LOAD_LIBRARY_AS_DATAFILE` handle.
fn assert_no_module_file_name(module: HMODULE, label: &str) {
    let mut wide = [0u16; 512];
    // SAFETY: `wide` is writable for its length.
    let length = unsafe {
        GetModuleFileNameW(
            module,
            wide.as_mut_ptr(),
            u32::try_from(wide.len()).unwrap(),
        )
    };
    assert_eq!(length, 0, "{label}: GetModuleFileNameW reported a name");
    assert_eq!(
        last_error(),
        ERROR_MOD_NOT_FOUND,
        "{label}: GetModuleFileNameW"
    );

    let mut narrow = [0u8; 512];
    // SAFETY: `narrow` is writable for its length.
    let length = unsafe {
        GetModuleFileNameA(
            module,
            narrow.as_mut_ptr(),
            u32::try_from(narrow.len()).unwrap(),
        )
    };
    assert_eq!(length, 0, "{label}: GetModuleFileNameA reported a name");
    assert_eq!(
        last_error(),
        ERROR_MOD_NOT_FOUND,
        "{label}: GetModuleFileNameA"
    );
}

fn module_handle_a(name: &CStr) -> HMODULE {
    // SAFETY: `name` is NUL-terminated.
    unsafe { GetModuleHandleA(name.as_ptr().cast::<u8>()) }
}

/// MAKEINTRESOURCE.
fn id(value: u16) -> *const u16 {
    ptr::without_provenance(usize::from(value))
}

fn read_resource(module: HMODULE, info: HRSRC) -> Option<Vec<u8>> {
    if info.is_null() {
        return None;
    }
    // SAFETY: `info` was found in `module`.
    let size = unsafe { SizeofResource(module, info) };
    if size == 0 {
        return Some(Vec::new());
    }
    // SAFETY: `info` was found in `module`.
    let handle = unsafe { LoadResource(module, info) };
    assert!(!handle.is_null(), "LoadResource failed: {}", last_error());
    // SAFETY: `handle` came from LoadResource.
    let data = unsafe { LockResource(handle) };
    assert!(!data.is_null(), "LockResource failed: {}", last_error());
    // SAFETY: the resource's `size` bytes stay valid until the module is freed.
    let data = unsafe { slice::from_raw_parts(data.cast::<u8>(), size as usize) };
    Some(data.to_vec())
}

fn find_any(module: HMODULE, kind: u16, name: u16) -> (Option<Vec<u8>>, u32) {
    resource_w(module, id(name), id(kind))
}

fn resource_w(module: HMODULE, name: *const u16, kind: *const u16) -> (Option<Vec<u8>>, u32) {
    // SAFETY: the caller passes identifiers or NUL-terminated names.
    let info = unsafe { FindResourceW(module, name, kind) };
    let error = last_error();
    (read_resource(module, info), error)
}

fn resource_a(module: HMODULE, name: *const u8, kind: *const u8) -> (Option<Vec<u8>>, u32) {
    // SAFETY: the caller passes identifiers or NUL-terminated names.
    let info = unsafe { FindResourceA(module, name, kind) };
    let error = last_error();
    (read_resource(module, info), error)
}

fn find_ex(module: HMODULE, kind: u16, name: u16, language: u16) -> (Option<Vec<u8>>, u32) {
    resource_ex_w(module, id(kind), id(name), language)
}

fn resource_ex_w(
    module: HMODULE,
    kind: *const u16,
    name: *const u16,
    language: u16,
) -> (Option<Vec<u8>>, u32) {
    // SAFETY: the caller passes identifiers or NUL-terminated names.
    let info = unsafe { FindResourceExW(module, kind, name, language) };
    let error = last_error();
    (read_resource(module, info), error)
}

fn resource_ex_a(
    module: HMODULE,
    kind: *const u8,
    name: *const u8,
    language: u16,
) -> (Option<Vec<u8>>, u32) {
    // SAFETY: the caller passes identifiers or NUL-terminated names.
    let info = unsafe { FindResourceExA(module, kind, name, language) };
    let error = last_error();
    (read_resource(module, info), error)
}

fn string(module: HMODULE, id: u32) -> (String, u32) {
    let mut buffer = [0u16; 256];
    // SAFETY: `buffer` holds the number of units passed.
    let length = unsafe { LoadStringW(module, id, buffer.as_mut_ptr(), 256) };
    let error = last_error();
    (
        String::from_utf16_lossy(&buffer[..usize::try_from(length).unwrap()]),
        error,
    )
}

fn string_a(module: HMODULE, id: u32) -> (String, u32) {
    let mut buffer = [0u8; 512];
    // SAFETY: `buffer` holds the number of bytes passed.
    let length = unsafe { LoadStringA(module, id, buffer.as_mut_ptr(), 512) };
    let error = last_error();
    (
        String::from_utf8_lossy(&buffer[..usize::try_from(length).unwrap()]).into_owned(),
        error,
    )
}

fn named_resources_in_view() {
    let view = load_ex(&wide_z("named.dll"), LOAD_LIBRARY_AS_DATAFILE);

    let mytype = wide_z("MYTYPE");
    let lowercase = wide_z("mytype");
    let blob = wide_z("BLOB");
    let one = id(1);
    let rcdata = id(RCDATA);

    assert_eq!(
        resource_ex_w(view, mytype.as_ptr(), one, 0x0409)
            .0
            .as_deref(),
        Some(&b"hello"[..])
    );
    assert_eq!(
        resource_ex_w(view, lowercase.as_ptr(), one, 0x0409)
            .0
            .as_deref(),
        Some(&b"hello"[..]),
        "names are case-insensitive"
    );
    assert_eq!(
        resource_w(view, blob.as_ptr(), rcdata).0.as_deref(),
        Some(&b"named blob"[..])
    );
    assert_eq!(
        resource_ex_w(view, mytype.as_ptr(), one, 0x0804)
            .0
            .as_deref(),
        Some("你好".as_bytes())
    );
    assert_eq!(
        resource_ex_w(view, rcdata, id(BLOB), 0x0409).0.as_deref(),
        Some(&b"en"[..])
    );
    assert_eq!(
        resource_ex_w(view, rcdata, id(BLOB), 0x0804).0.as_deref(),
        Some(b"zh".as_slice())
    );
    let (missing, error) = resource_ex_w(view, rcdata, id(BLOB), 0x0407);
    assert!(missing.is_none());
    assert_eq!(error, ERROR_RESOURCE_LANG_NOT_FOUND);

    assert_eq!(
        resource_ex_a(
            view,
            c"MYTYPE".as_ptr().cast::<u8>(),
            one.cast::<u8>(),
            0x0409
        )
        .0
        .as_deref(),
        Some(&b"hello"[..])
    );
    assert_eq!(
        resource_a(view, c"blob".as_ptr().cast::<u8>(), rcdata.cast::<u8>())
            .0
            .as_deref(),
        Some(&b"named blob"[..])
    );
    assert_eq!(
        resource_ex_a(
            view,
            c"MYTYPE".as_ptr().cast::<u8>(),
            one.cast::<u8>(),
            0x0804,
        )
        .0
        .as_deref(),
        Some("你好".as_bytes())
    );

    assert_eq!(string(view, u32::from(GREETING)).0, "named string");
    assert_eq!(string_a(view, u32::from(GREETING)).0, "named string");
    free(view);
}

pub(crate) struct Plugin {
    pub(crate) deployed: String,
    pub(crate) disk: String,
}

pub(crate) fn hooked(case: impl FnOnce(&Plugin)) {
    let dir = samples::require("x64/driver/net10.0");
    let disk = dir.join("plugin.dll");
    let items = [
        module("plugin.dll", &fs::read(&disk).unwrap()),
        module(
            "plugin_core.dll",
            &fs::read(dir.join("plugin_core.dll")).unwrap(),
        ),
        module("named.dll", &named::image()),
    ];
    mounted(&items, |root| {
        case(&Plugin {
            deployed: format!(r"{root}\plugin.dll"),
            disk: disk.to_str().unwrap().to_owned(),
        });
    });
}

pub(crate) fn named_resources() {
    mounted(&[module("named.dll", &named::image())], |_| {
        named_resources_in_view();
    });
}

/// Runs `case` with a view of the synthetic module and Windows' data file of a copy on disk.
fn against_windows(case: impl FnOnce(HMODULE, HMODULE)) {
    let mut case = Some(case);
    against_windows_each(&[("named.dll", named::image())], |_, view, windows| {
        case.take().unwrap()(view, windows);
    });
}

/// As [`against_windows`] for each of several modules, all in one package.
fn against_windows_each(
    images: &[(&'static str, Vec<u8>)],
    mut case: impl FnMut(&str, HMODULE, HMODULE),
) {
    let disk = Scratch::new("views-windows");
    let items: Vec<_> = images
        .iter()
        .map(|(name, image)| {
            fs::write(disk.path(name), image).unwrap();
            module(name, image)
        })
        .collect();
    mounted(&items, |_| {
        for (name, _) in images {
            let view = load_ex(&wide_z(name), LOAD_LIBRARY_AS_DATAFILE);
            let copy = disk.path(name);
            let windows = load_ex(&wide_z(copy.to_str().unwrap()), LOAD_LIBRARY_AS_DATAFILE);
            case(name, view, windows);
            free(view);
            free(windows);
        }
    });
}

fn found((data, error): (Option<Vec<u8>>, u32)) -> Result<Vec<u8>, u32> {
    data.ok_or(error)
}

/// A name or type that starts with `#` is always a decimal ID, never a name.
pub(crate) fn numeric_resource_names() {
    against_windows(|view, windows| {
        let rcdata = id(RCDATA);
        let names = [
            "#12",
            "#012",
            " #12",
            "# \t+12",
            "#12a",
            "#0",
            "#",
            "#a",
            "#-0",
            "#-1",
            "#65535",
            "#65536",
            "#4294967308",
            "#\u{A0}12",
            "#\u{FF11}\u{FF12}",
        ];
        for name in names {
            let wide = wide_z(name);
            let ours = found(resource_w(view, wide.as_ptr(), rcdata));
            assert_eq!(
                ours,
                found(resource_w(windows, wide.as_ptr(), rcdata)),
                "FindResourceW {name:?}"
            );
            assert_eq!(
                found(resource_ex_w(view, rcdata, wide.as_ptr(), 0x0409)),
                ours,
                "FindResourceExW {name:?}"
            );
        }
        assert_eq!(
            found(resource_w(view, wide_z("#12").as_ptr(), rcdata)),
            Ok(b"twelve".to_vec())
        );
        assert_eq!(
            found(resource_w(view, wide_z("#").as_ptr(), rcdata)),
            Err(ERROR_INVALID_PARAMETER)
        );

        for kind in ["#10", "#010", "#", "#70000"] {
            let wide = wide_z(kind);
            assert_eq!(
                found(resource_w(view, id(12), wide.as_ptr())),
                found(resource_w(windows, id(12), wide.as_ptr())),
                "FindResourceW type {kind:?}"
            );
            assert_eq!(
                found(resource_ex_w(view, wide.as_ptr(), id(12), 0x0409)),
                found(resource_ex_w(windows, wide.as_ptr(), id(12), 0x0409)),
                "FindResourceExW type {kind:?}"
            );
        }

        // The A functions read the bytes themselves: `#` alone is 0, and every non-ASCII
        // byte is blank.
        let names: [&[u8]; 5] = [b"#12\0", b"#\0", b"#\xB912\0", b"#70000\0", b"#-1\0"];
        for name in names {
            let name = name.as_ptr();
            let kind = c"#10".as_ptr().cast::<u8>();
            let ours = found(resource_a(view, name, kind));
            assert_eq!(
                ours,
                found(resource_a(windows, name, kind)),
                "FindResourceA {name:?}"
            );
            assert_eq!(
                found(resource_ex_a(view, kind, name, 0x0409)),
                ours,
                "FindResourceExA {name:?}"
            );
        }
        assert_eq!(
            found(resource_a(
                view,
                c"#".as_ptr().cast::<u8>(),
                rcdata.cast::<u8>()
            )),
            Ok(b"zero".to_vec())
        );
    });
}

fn string_pointer(module: HMODULE, id: u32) -> (i32, *const u16, Option<u32>) {
    let mut pointer = ptr::null::<u16>();
    // SAFETY: with no length, LoadStringW stores a pointer through the buffer argument.
    let length = unsafe { LoadStringW(module, id, (&raw mut pointer).cast::<u16>(), 0) };
    let error = (length == 0 && pointer.is_null()).then(last_error);
    (length, pointer, error)
}

fn string_in_place(module: HMODULE, id: u32) -> (Option<String>, Option<u32>) {
    let (length, pointer, error) = string_pointer(module, id);
    let text = (!pointer.is_null()).then(|| {
        assert!(pointer.is_aligned(), "string {id} at {pointer:?}");
        // SAFETY: the string's `length` units stay mapped until the module is freed.
        let units = unsafe { slice::from_raw_parts(pointer, usize::try_from(length).unwrap()) };
        String::from_utf16(units).unwrap()
    });
    (text, error)
}

/// `LoadStringW` with no buffer points into the string's block, also for an empty string.
pub(crate) fn strings_in_place() {
    against_windows(|view, windows| {
        assert_eq!(
            string_in_place(view, u32::from(GREETING)),
            (Some("named string".to_owned()), None)
        );
        for id in [96, 100, 101, 111, 200] {
            assert_eq!(
                string_in_place(view, id),
                string_in_place(windows, id),
                "string {id}"
            );
        }
        for module in [view, windows] {
            let (_, empty, _) = string_pointer(module, 100);
            let (_, greeting, _) = string_pointer(module, 101);
            assert_eq!(
                greeting,
                empty.wrapping_add(1),
                "string 101 follows the length of string 100"
            );
        }
        let (_, first, _) = string_pointer(view, 101);
        string_in_place(view, 200);
        assert_eq!(string_pointer(view, 101).1, first);
        // SAFETY: the view is still loaded.
        let first = unsafe { slice::from_raw_parts(first, 12) };
        assert_eq!(String::from_utf16(first).unwrap(), "named string");
    });
}

fn find_info(module: HMODULE, kind: *const u16, name: *const u16, language: u16) -> HRSRC {
    // SAFETY: the caller passes identifiers or NUL-terminated names.
    let info = unsafe { FindResourceExW(module, kind, name, language) };
    assert!(!info.is_null(), "FindResourceExW failed: {}", last_error());
    info
}

fn locked(module: HMODULE, info: HRSRC) -> *const u8 {
    // SAFETY: `info` was found in `module`.
    let handle = unsafe { LoadResource(module, info) };
    // SAFETY: `handle` came from LoadResource.
    let data = unsafe { LockResource(handle) };
    assert!(!data.is_null(), "LoadResource failed: {}", last_error());
    data.cast()
}

/// Each lookup that chooses the same data entry gets the same handle and data, so finding a
/// resource again does not cost memory.
pub(crate) fn resource_handles() {
    against_windows(|view, windows| {
        let rcdata = id(RCDATA);
        let blob = wide_z("blob");
        for module in [view, windows] {
            // SAFETY: identifiers.
            let info = unsafe { FindResourceW(module, id(12), rcdata) };
            let data = locked(module, info);
            let named = find_info(module, rcdata, blob.as_ptr(), 0x0409);
            for _ in 0..1000 {
                // SAFETY: identifiers.
                assert_eq!(unsafe { FindResourceW(module, id(12), rcdata) }, info);
                assert_eq!(find_info(module, rcdata, blob.as_ptr(), 0x0409), named);
            }
            for language in [0, 0x0400, 0x0409] {
                assert_eq!(find_info(module, rcdata, id(12), language), info);
            }
            let again = find_info(module, rcdata, id(12), 0x0409);
            assert_eq!(locked(module, again), data);
        }
    });
}

/// A view answers only for the data entries it found: one of another module is not its own,
/// and its address means nothing in the view.
pub(crate) fn foreign_resource_handles() {
    against_windows(|view, windows| {
        // SAFETY: identifiers.
        let foreign = unsafe { FindResourceW(windows, id(12), id(RCDATA)) };
        assert!(!foreign.is_null(), "FindResourceW failed: {}", last_error());
        set_last_error(PRESET_ERROR);
        // SAFETY: the call only compares `foreign` with the handles the view gave out.
        assert_eq!(unsafe { SizeofResource(view, foreign) }, 0);
        assert_eq!(last_error(), ERROR_INVALID_HANDLE);
        set_last_error(PRESET_ERROR);
        // SAFETY: as above.
        assert!(unsafe { LoadResource(view, foreign) }.is_null());
        assert_eq!(last_error(), ERROR_INVALID_HANDLE);
    });
}

const PRESET_ERROR: u32 = 9191;

/// What `LoadStringW` and `LoadStringA` return for one module: the length, the last error
/// (preset to [`PRESET_ERROR`]) and the buffer, which starts filled with `'X'`.
#[derive(Debug, PartialEq, Eq)]
struct Loaded<T> {
    length: i32,
    error: u32,
    buffer: Vec<T>,
}

fn load_string_w(module: HMODULE, id: u32, capacity: i32) -> Loaded<u16> {
    let mut buffer = vec![u16::from(b'X'); 16];
    set_last_error(PRESET_ERROR);
    // SAFETY: `buffer` holds at least the number of units passed.
    let length = unsafe { LoadStringW(module, id, buffer.as_mut_ptr(), capacity) };
    loaded(length, last_error(), buffer)
}

fn load_string_a(module: HMODULE, id: u32, capacity: i32) -> Loaded<u8> {
    let mut buffer = vec![b'X'; 16];
    set_last_error(PRESET_ERROR);
    // SAFETY: `buffer` holds at least the number of bytes passed.
    let length = unsafe { LoadStringA(module, id, buffer.as_mut_ptr(), capacity) };
    loaded(length, last_error(), buffer)
}

fn load_string_pointer(module: HMODULE, id: u32) -> (i32, bool, u32) {
    let mut pointer = ptr::null::<u16>();
    set_last_error(PRESET_ERROR);
    // SAFETY: with no length, LoadStringW stores a pointer through the buffer argument.
    let length = unsafe { LoadStringW(module, id, (&raw mut pointer).cast::<u16>(), 0) };
    (length, !pointer.is_null(), last_error())
}

fn set_last_error(error: u32) {
    // SAFETY: no preconditions.
    unsafe { SetLastError(error) };
}

/// Measured on build 26300 for each module the view must match: the low word of an ID names
/// the string; a buffer with room is terminated also for an empty or missing string; a
/// missing block fails as `FindResource` does; `LoadStringA` with no room returns -1 for a
/// string that is not empty and leaves the buffer as it is.
pub(crate) fn load_string_results() {
    let greeting = u32::from(GREETING);
    let ids = [
        greeting,
        greeting + 1,
        201,
        0x1_0065,
        0x10_0065,
        0xFFFF_0065,
    ];
    let images = [
        ("named.dll", named::image()),
        ("no_strings.dll", named::without_strings()),
        ("no_resources.dll", named::without_resources()),
    ];
    against_windows_each(&images, |name, view, windows| {
        for id in ids {
            for capacity in [16, 1] {
                let ours = load_string_w(view, id, capacity);
                let theirs = load_string_w(windows, id, capacity);
                assert_eq!(ours, theirs, "{name}: W {id:#x}, {capacity}");
                let ours = load_string_a(view, id, capacity);
                let theirs = load_string_a(windows, id, capacity);
                assert_eq!(ours, theirs, "{name}: A {id:#x}, {capacity}");
            }
            let ours = load_string_a(view, id, 0);
            assert_eq!(ours, load_string_a(windows, id, 0), "{name}: A {id:#x}, 0");
            let ours = load_string_pointer(view, id);
            let theirs = load_string_pointer(windows, id);
            assert_eq!(ours, theirs, "{name}: W {id:#x} pointer");
        }
        let missing = match name {
            "named.dll" => ERROR_RESOURCE_NAME_NOT_FOUND,
            "no_strings.dll" => ERROR_RESOURCE_TYPE_NOT_FOUND,
            _ => ERROR_RESOURCE_DATA_NOT_FOUND,
        };
        let mut terminated = vec![b'X'; 16];
        terminated[0] = 0;
        let untouched = vec![b'X'; 16];
        for module in [view, windows] {
            let failed = load_string_a(module, 201, 16);
            assert_eq!(failed, loaded(0, missing, terminated.clone()), "{name}");
            let failed = load_string_a(module, 201, 0);
            assert_eq!(failed, loaded(0, missing, untouched.clone()), "{name}");
            assert_eq!(load_string_w(module, 201, 16).error, missing, "{name}");
            let failed = load_string_pointer(module, 201);
            assert_eq!(failed, (0, false, missing), "{name}");
            assert_eq!(find_any(module, STRING, 13), (None, missing), "{name}");
        }
        if name != "named.dll" {
            return;
        }
        let mut text: Vec<u16> = "named string".encode_utf16().collect();
        text.extend([0, u16::from(b'X'), u16::from(b'X'), u16::from(b'X')]);
        let terminated: Vec<u16> = terminated.iter().copied().map(u16::from).collect();
        for module in [view, windows] {
            for id in [greeting, 0x1_0065, 0xFFFF_0065] {
                let found = load_string_w(module, id, 16);
                assert_eq!(found, loaded(12, PRESET_ERROR, text.clone()), "{id:#x}");
            }
            let empty = load_string_w(module, greeting + 1, 16);
            assert_eq!(empty, loaded(0, PRESET_ERROR, terminated.clone()));
            let no_room = load_string_a(module, greeting, 0);
            assert_eq!(no_room, loaded(-1, PRESET_ERROR, untouched.clone()));
        }
    });
}

fn loaded<T>(length: i32, error: u32, buffer: Vec<T>) -> Loaded<T> {
    Loaded {
        length,
        error,
        buffer,
    }
}

fn mounted(items: &[Item], case: impl FnOnce(&str)) {
    let scratch = Scratch::new("views");
    let product = scratch.path("product.pkg");
    write_package(&product, items);
    let service = service(&product, &scratch);
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");
    case(scratch.str());
    hooks.restore().expect("restoring the hooks failed");
}

pub(crate) fn data_views() {
    let flags = [
        ("datafile", LOAD_LIBRARY_AS_DATAFILE),
        ("exclusive", LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE),
        ("image_resource", LOAD_LIBRARY_AS_IMAGE_RESOURCE),
        (
            "image_resource_datafile",
            LOAD_LIBRARY_AS_IMAGE_RESOURCE | LOAD_LIBRARY_AS_DATAFILE,
        ),
        (
            "datafile_search",
            LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_SEARCH_APPLICATION_DIR,
        ),
    ];
    for (label, flags) in flags {
        clear_events();
        let view = load_library_ex(&wide_z("plugin.dll"), flags);
        assert!(
            !view.is_null(),
            "{label}: loading failed with {}",
            last_error()
        );
        assert_eq!(events(), "", "{label}: the module was initialized");

        let (blob, error) = find_any(view, RCDATA, BLOB);
        assert_eq!(
            blob.as_deref(),
            Some(&b"velamen-plugin-resource"[..]),
            "{label}: RCDATA 201, error {error}"
        );
        let (text, error) = string(view, u32::from(GREETING));
        assert_eq!(
            text, "Velamen 测试插件",
            "{label}: string 101, error {error}"
        );
        assert!(
            find_any(view, STRING, 7).0.is_some(),
            "{label}: string block 7"
        );

        assert!(proc(view, c"plugin_version").is_null());
        assert_eq!(last_error(), ERROR_MOD_NOT_FOUND, "{label}: GetProcAddress");

        assert!(
            module_handle("plugin.dll").is_null(),
            "{label}: GetModuleHandleW found the data view"
        );
        assert_eq!(
            last_error(),
            ERROR_MOD_NOT_FOUND,
            "{label}: GetModuleHandleW"
        );
        assert!(
            module_handle_a(c"plugin.dll").is_null(),
            "{label}: GetModuleHandleA found the data view"
        );
        assert_eq!(
            last_error(),
            ERROR_MOD_NOT_FOUND,
            "{label}: GetModuleHandleA"
        );
        assert_no_module_file_name(view, label);

        if label == "datafile" {
            let (missing, error) = find_any(view, 900, BLOB);
            assert!(missing.is_none());
            assert_eq!(error, ERROR_RESOURCE_TYPE_NOT_FOUND);
            let (missing, error) = find_any(view, RCDATA, 9999);
            assert!(missing.is_none());
            assert_eq!(error, ERROR_RESOURCE_NAME_NOT_FOUND);
            let (missing, error) = find_ex(view, RCDATA, BLOB, 0x0407);
            assert!(missing.is_none());
            assert_eq!(error, ERROR_RESOURCE_LANG_NOT_FOUND);
        }

        free(view);
        assert!(module_handle("plugin.dll").is_null());
        assert_eq!(events(), "", "{label}: the module was initialized");
    }
}

pub(crate) fn language_and_directory(disk: &str) {
    let view = load_ex(&wide_z("plugin.dll"), LOAD_LIBRARY_AS_DATAFILE);
    let windows = load_ex(&wide_z(disk), LOAD_LIBRARY_AS_DATAFILE);

    for language in [0_u16, 0x0409, 0x0809, 0x0407, 0x007F] {
        let (ours, our_error) = find_ex(view, RCDATA, BLOB, language);
        let (theirs, their_error) = find_ex(windows, RCDATA, BLOB, language);
        assert_eq!(ours, theirs, "language {language:#06x}");
        assert_eq!(our_error, their_error, "language {language:#06x}");
    }
    assert_eq!(
        find_any(view, RCDATA, BLOB).0,
        find_any(windows, RCDATA, BLOB).0
    );
    assert_eq!(
        string(view, u32::from(GREETING)),
        string(windows, u32::from(GREETING))
    );
    assert_eq!(find_any(view, 900, BLOB), find_any(windows, 900, BLOB));
    assert_eq!(
        find_any(view, RCDATA, 9999),
        find_any(windows, RCDATA, 9999)
    );

    free(view);
    free(windows);
}

pub(crate) fn loaded_image_resources(disk: &str) {
    let windows = load_ex(&wide_z(disk), LOAD_LIBRARY_AS_DATAFILE);

    clear_events();
    let image = load(&wide_z("plugin.dll"));
    let recorded = events();
    assert!(
        recorded.contains("plugin_core:attach") && recorded.contains("plugin:attach"),
        "the image did not initialize: {recorded}"
    );

    assert_eq!(
        find_any(image, RCDATA, BLOB).0,
        find_any(windows, RCDATA, BLOB).0,
        "RCDATA 201"
    );
    assert_eq!(
        find_ex(image, RCDATA, BLOB, 0x0409).0,
        find_ex(windows, RCDATA, BLOB, 0x0409).0,
        "FindResourceEx RCDATA 201"
    );
    assert_eq!(
        string(image, u32::from(GREETING)),
        string(windows, u32::from(GREETING)),
        "string 101"
    );

    free(image);
    free(windows);
}

/// A data view is not in the loader's module list: no name, address or file name finds it.
pub(crate) fn views_have_no_identity(deployed: &str) {
    clear_events();
    let first = load_ex(&wide_z("plugin.dll"), LOAD_LIBRARY_AS_DATAFILE);
    let second = load_ex(&wide_z("plugin.dll"), LOAD_LIBRARY_AS_DATAFILE);
    assert_ne!(first, second, "each data load maps a separate view");

    assert!(
        module_handle(deployed).is_null(),
        "GetModuleHandleW found the data view by its deployment path"
    );
    assert_eq!(last_error(), ERROR_MOD_NOT_FOUND);

    let mut found = ptr::null_mut();
    // SAFETY: `found` is a valid output and the name is NUL-terminated.
    let ok = unsafe { GetModuleHandleExW(0, wide_z("plugin.dll").as_ptr(), &raw mut found) };
    assert_eq!(ok, FALSE, "GetModuleHandleExW found the data view by name");
    assert!(found.is_null());
    assert_eq!(last_error(), ERROR_MOD_NOT_FOUND);

    let mut by_address = ptr::null_mut();
    // SAFETY: `by_address` is a valid output; the address is a live view handle.
    let ok = unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            second.cast::<u16>(),
            &raw mut by_address,
        )
    };
    assert_eq!(ok, FALSE, "a data view has no address identity");
    assert!(by_address.is_null());
    assert_eq!(last_error(), ERROR_MOD_NOT_FOUND);

    let mut by_address_a = ptr::null_mut();
    // SAFETY: `by_address_a` is a valid output; FROM_ADDRESS ignores the name argument.
    let ok = unsafe {
        GetModuleHandleExA(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            second.cast::<u8>(),
            &raw mut by_address_a,
        )
    };
    assert_eq!(ok, FALSE, "a data view has no address identity");
    assert!(by_address_a.is_null());
    assert_eq!(last_error(), ERROR_MOD_NOT_FOUND);

    assert!(find_any(second, RCDATA, BLOB).0.is_some());

    free(first);
    assert!(module_handle("plugin.dll").is_null());
    assert!(find_any(second, RCDATA, BLOB).0.is_some());
    free(second);
    assert!(module_handle("plugin.dll").is_null());
    assert_eq!(events(), "", "a data view was initialized");
}

/// A data load of an already loaded image references that image and keeps its identity.
pub(crate) fn image_identity() {
    clear_events();
    let image = load(&wide_z("plugin.dll"));
    assert_eq!(module_handle("plugin.dll"), image);

    let data = load_ex(&wide_z("plugin.dll"), LOAD_LIBRARY_AS_DATAFILE);
    assert_eq!(data, image, "a data load references the loaded image");
    assert_eq!(module_handle("plugin.dll"), image);
    assert!(find_any(data, RCDATA, BLOB).0.is_some());

    let mut found = ptr::null_mut();
    // SAFETY: `found` is a valid output and the name is NUL-terminated.
    let ok = unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            wide_z("plugin.dll").as_ptr(),
            &raw mut found,
        )
    };
    assert_eq!(ok, TRUE);
    assert_eq!(found, image, "GetModuleHandleEx finds the image by name");

    free(data);
    assert_eq!(module_handle("plugin.dll"), image);
    free(image);
    assert!(module_handle("plugin.dll").is_null());
}

pub(crate) fn view_then_image_identity() {
    clear_events();
    let view = load_ex(&wide_z("plugin.dll"), LOAD_LIBRARY_AS_DATAFILE);
    assert!(module_handle("plugin.dll").is_null());

    let image = load(&wide_z("plugin.dll"));
    assert_ne!(view, image);
    assert_eq!(module_handle("plugin.dll"), image);
    assert_no_module_file_name(view, "view then image");

    free(view);
    assert_eq!(module_handle("plugin.dll"), image);
    free(image);
    assert!(module_handle("plugin.dll").is_null());
}
