//! ntdll's path searches and existence check, which look names up inside ntdll:
//! `RtlDoesFileExists_U`, `RtlDosSearchPath_U` and `RtlDosSearchPath_Ustr`, and through the last
//! kernelbase's `SearchPathW`, `SearchPathA` and `PathSearchAndQualifyW`. A deployment whose
//! files are packed answers as the same files on disk do, in the same order: a packed file before
//! a same-named one later on the search path, and each output (lengths, file parts, buffers too
//! small) as Windows writes it.

use std::ffi::OsString;
use std::{env, fs, ptr, slice};

use velamen_runtime::hooks::RuntimeHooks;
use velamen_testkit::package::{Item, dir, file};
use velamen_testkit::{Scratch, ascii_z, last_error, utf16, wide_z};
use windows_sys::Win32::Foundation::{SetLastError, UNICODE_STRING};
use windows_sys::Win32::Storage::FileSystem::{SearchPathA, SearchPathW};
use windows_sys::Win32::System::WindowsProgramming::RtlFreeUnicodeString;
use windows_sys::core::{BOOL, NTSTATUS};

use crate::common::{export, load_service, module};
use crate::twins::BEFORE;

const FILES: [(&str, &[u8]); 6] = [
    ("root.txt", b"root"),
    (r"bin\leaf.txt", b"bin leaf"),
    (r"bin\tool.txt", b"tool"),
    (r"bin\a.b\leaf", b"dotted directory"),
    (r"lib\leaf.txt", b"lib leaf"),
    (r"lib\sub\deep.txt", b"deep"),
];
const DIRECTORIES: [&str; 4] = ["bin", r"bin\a.b", "lib", r"lib\sub"];
const SENTINEL: usize = 0x5A5A;

type DoesFileExist = unsafe extern "system" fn(*const u16) -> u8;
type SearchTerminated = unsafe extern "system" fn(
    *const u16,
    *const u16,
    *const u16,
    u32,
    *mut u16,
    *mut *mut u16,
) -> u32;
type SearchCounted = unsafe extern "system" fn(
    u32,
    *const UNICODE_STRING,
    *const UNICODE_STRING,
    *const UNICODE_STRING,
    *mut UNICODE_STRING,
    *mut UNICODE_STRING,
    *mut *mut UNICODE_STRING,
    *mut usize,
    *mut usize,
) -> NTSTATUS;
type SearchAndQualify = unsafe extern "system" fn(*const u16, *mut u16, u32) -> BOOL;

/// The functions under test, resolved once the hooks are in place, when ntdll exports the
/// replacements.
struct System {
    exists: DoesFileExist,
    terminated: SearchTerminated,
    counted: SearchCounted,
    qualify: SearchAndQualify,
}

impl System {
    fn resolve() -> Self {
        let (ntdll, shlwapi) = (module("ntdll.dll"), module("shlwapi.dll"));
        Self {
            // SAFETY: each type is the signature of its export.
            exists: unsafe { export(ntdll, c"RtlDoesFileExists_U") }.unwrap(),
            // SAFETY: as above.
            terminated: unsafe { export(ntdll, c"RtlDosSearchPath_U") }.unwrap(),
            // SAFETY: as above.
            counted: unsafe { export(ntdll, c"RtlDosSearchPath_Ustr") }.unwrap(),
            // SAFETY: as above.
            qualify: unsafe { export(shlwapi, c"PathSearchAndQualifyW") }.unwrap(),
        }
    }
}

struct Places {
    root: String,
    outside: String,
}

impl Places {
    fn path(&self, relative: &str) -> String {
        if relative.is_empty() {
            self.root.clone()
        } else {
            format!(r"{}\{relative}", self.root)
        }
    }

    fn outside(&self, relative: &str) -> String {
        format!(r"{}\{relative}", self.outside)
    }

    fn neutral(&self, text: &str) -> String {
        text.replace(&self.root, "<root>")
            .replace(&self.outside, "<outside>")
    }
}

fn counted(units: &[u16]) -> UNICODE_STRING {
    let bytes = u16::try_from(units.len() * 2).unwrap();
    UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: units.as_ptr().cast_mut(),
    }
}

fn text(units: &[u16]) -> String {
    String::from_utf16(units).unwrap()
}

/// # Safety
///
/// `string` must be readable with `Length` readable bytes at its buffer.
unsafe fn written(string: *const UNICODE_STRING) -> String {
    // SAFETY: the caller's guarantee.
    let string = unsafe { &*string };
    // SAFETY: as above.
    let units = unsafe { slice::from_raw_parts(string.Buffer, usize::from(string.Length) / 2) };
    text(units)
}

fn terminated(
    system: &System,
    places: &Places,
    path: &str,
    name: &str,
    ext: Option<&str>,
    size: u32,
) -> String {
    let path = wide_z(path);
    let name = wide_z(name);
    let ext = ext.map(wide_z);
    let mut buffer = vec![0x4141_u16; 600];
    let mut part = SENTINEL as *mut u16;
    // SAFETY: SetLastError writes one thread-local value.
    unsafe { SetLastError(BEFORE) };
    // SAFETY: the strings are NUL-terminated and the buffer holds `size` bytes.
    let length = unsafe {
        (system.terminated)(
            path.as_ptr(),
            name.as_ptr(),
            ext.as_ref().map_or(ptr::null(), Vec::as_ptr),
            size,
            buffer.as_mut_ptr(),
            &raw mut part,
        )
    };
    let end = buffer
        .iter()
        .position(|&unit| unit == 0x4141)
        .unwrap_or(buffer.len());
    let terminator = buffer.iter().position(|&unit| unit == 0).unwrap_or(end);
    let part = match part as usize {
        SENTINEL => "untouched".to_owned(),
        0 => "null".to_owned(),
        address => ((address - buffer.as_ptr() as usize) / 2).to_string(),
    };
    places.neutral(&format!(
        "{length} \"{}\" written {end} part {part} error {:#x}",
        text(&buffer[..terminator.min(end)]),
        last_error()
    ))
}

/// One `RtlDosSearchPath_Ustr` call with a static buffer of `capacity` bytes.
#[derive(Clone, Copy)]
struct Counted<'a> {
    flags: u32,
    path: &'a str,
    name: &'a str,
    ext: Option<&'a str>,
    capacity: u16,
    dynamic: bool,
}

fn counted_search(system: &System, places: &Places, call: Counted<'_>) -> String {
    let Counted {
        flags,
        path,
        name,
        ext,
        capacity,
        dynamic,
    } = call;
    let path = utf16(path);
    let name = utf16(name);
    let ext = ext.map(utf16);
    let (path, name) = (counted(&path), counted(&name));
    let ext = ext.as_deref().map(counted);
    let mut buffer = vec![0x4141_u16; 600];
    let mut static_string = UNICODE_STRING {
        Length: 0,
        MaximumLength: capacity,
        Buffer: buffer.as_mut_ptr(),
    };
    let mut dynamic_string = UNICODE_STRING {
        Length: 0x5A5A,
        MaximumLength: 0x5A5A,
        Buffer: ptr::null_mut(),
    };
    let mut full: *mut UNICODE_STRING = SENTINEL as *mut _;
    let mut part = SENTINEL;
    let mut needed = SENTINEL;
    // SAFETY: SetLastError writes one thread-local value.
    unsafe { SetLastError(BEFORE) };
    // SAFETY: the strings and outputs outlive the call.
    let status = unsafe {
        (system.counted)(
            flags,
            &raw const path,
            &raw const name,
            ext.as_ref().map_or(ptr::null(), ptr::from_ref),
            &raw mut static_string,
            if dynamic {
                &raw mut dynamic_string
            } else {
                ptr::null_mut()
            },
            &raw mut full,
            &raw mut part,
            &raw mut needed,
        )
    };
    let used = if full.is_null() {
        "null".to_owned()
    } else if full as usize == SENTINEL {
        "untouched".to_owned()
    } else if full == &raw mut static_string {
        // SAFETY: the call filled the caller's string.
        format!("static {}", unsafe { written(full) })
    } else if full == &raw mut dynamic_string {
        // SAFETY: as above.
        format!("dynamic {}", unsafe { written(full) })
    } else {
        "elsewhere".to_owned()
    };
    let dynamic_state = (dynamic_string.Length, dynamic_string.MaximumLength != 0);
    if !dynamic_string.Buffer.is_null() {
        // SAFETY: the call allocated the dynamic string.
        unsafe { RtlFreeUnicodeString(&raw mut dynamic_string) };
    }
    places.neutral(&format!(
        "{status:#x} {used} part {part:#x} needed {needed:#x} dynamic {dynamic_state:?} \
         static length {} error {:#x}",
        static_string.Length,
        last_error()
    ))
}

fn search_w(places: &Places, path: Option<&str>, name: &str, ext: Option<&str>) -> String {
    let path = path.map(wide_z);
    let name = wide_z(name);
    let ext = ext.map(wide_z);
    let mut buffer = [0_u16; 600];
    let mut part = ptr::null_mut();
    // SAFETY: SetLastError writes one thread-local value.
    unsafe { SetLastError(BEFORE) };
    // SAFETY: the strings are NUL-terminated and the buffer holds 600 units.
    let length = unsafe {
        SearchPathW(
            path.as_ref().map_or(ptr::null(), Vec::as_ptr),
            name.as_ptr(),
            ext.as_ref().map_or(ptr::null(), Vec::as_ptr),
            600,
            buffer.as_mut_ptr(),
            &raw mut part,
        )
    };
    let terminator = buffer.iter().position(|&unit| unit == 0).unwrap();
    let part = if part.is_null() {
        0
    } else {
        (part as usize - buffer.as_ptr() as usize) / 2
    };
    places.neutral(&format!(
        "{length} \"{}\" part {part} error {:#x}",
        text(&buffer[..terminator]),
        last_error()
    ))
}

fn search_a(places: &Places, path: &str, name: &str, ext: &str) -> String {
    let (path, name, ext) = (ascii_z(path), ascii_z(name), ascii_z(ext));
    let mut buffer = [0_u8; 600];
    // SAFETY: SetLastError writes one thread-local value.
    unsafe { SetLastError(BEFORE) };
    // SAFETY: the strings are NUL-terminated and the buffer holds 600 bytes.
    let length = unsafe {
        SearchPathA(
            path.as_ptr(),
            name.as_ptr(),
            ext.as_ptr(),
            600,
            buffer.as_mut_ptr(),
            ptr::null_mut(),
        )
    };
    let terminator = buffer.iter().position(|&byte| byte == 0).unwrap();
    places.neutral(&format!(
        "{length} \"{}\" error {:#x}",
        String::from_utf8_lossy(&buffer[..terminator]),
        last_error()
    ))
}

fn qualify(system: &System, places: &Places, name: &str) -> String {
    let name = wide_z(name);
    let mut buffer = [0_u16; 600];
    // SAFETY: the name is NUL-terminated and the buffer holds 600 units.
    let ok = unsafe { (system.qualify)(name.as_ptr(), buffer.as_mut_ptr(), 600) };
    let terminator = buffer.iter().position(|&unit| unit == 0).unwrap();
    places.neutral(&format!("{ok} \"{}\"", text(&buffer[..terminator])))
}

fn exists(system: &System, places: &Places, path: &str) -> String {
    let path = wide_z(path);
    // SAFETY: SetLastError writes one thread-local value.
    unsafe { SetLastError(BEFORE) };
    // SAFETY: the path is NUL-terminated.
    let exists = unsafe { (system.exists)(path.as_ptr()) };
    places.neutral(&format!("{exists} error {:#x}", last_error()))
}

struct Observer {
    system: System,
    places: Places,
    observed: Vec<(String, String)>,
}

impl Observer {
    fn record(&mut self, label: &str, answer: String) {
        let label = self.places.neutral(label);
        self.observed.push((label, answer));
    }

    fn p(&self, relative: &str) -> String {
        self.places.path(relative)
    }

    fn o(&self, relative: &str) -> String {
        self.places.outside(relative)
    }

    fn existence(&mut self) {
        for path in [
            self.p("root.txt"),
            self.p("bin"),
            self.p(r"bin\"),
            self.p(r"bin\tool.txt"),
            self.p(r"bin\tool.txt\"),
            self.p(r"bin\missing.txt"),
            self.p(r"lib\sub\deep.txt"),
            r"bin\tool.txt".to_owned(),
            r"lib\sub".to_owned(),
            self.p(r"bin\tool.txt::$DATA"),
            self.p(r"bin\tool.txt:stream"),
        ] {
            let answer = exists(&self.system, &self.places, &path);
            self.record(&format!("exists {path}"), answer);
        }
    }

    /// Search paths, names and default extensions both searches take.
    fn searches(&self) -> Vec<(String, String, Option<&'static str>)> {
        let (p, o) = (|relative| self.p(relative), |relative| self.o(relative));
        vec![
            (
                format!("{};{}", p("bin"), o("")),
                "leaf".into(),
                Some(".txt"),
            ),
            (format!("{};{}", o(""), p("bin")), "leaf.txt".into(), None),
            (
                format!("{};{}", p("lib"), p("bin")),
                "tool".into(),
                Some(".txt"),
            ),
            (
                format!("{};{}", p("lib"), p("bin")),
                "only-outside".into(),
                Some(".txt"),
            ),
            (
                format!("{};{}", p("lib"), o("")),
                "only-outside".into(),
                Some(".txt"),
            ),
            (p("lib"), r"sub\deep".into(), Some(".txt")),
            (format!(r"{}\", p("lib")), r"sub\deep.txt".into(), None),
            (format!("{}/", p("lib")), r"sub\deep.txt".into(), None),
            (p("bin"), r"a.b\leaf".into(), Some(".txt")),
            (p("bin"), "missing".into(), Some(".txt")),
            (p("bin"), "tool.".into(), Some(".txt")),
            (String::new(), "root".into(), Some(".txt")),
            (format!(";{}", o("")), "root.txt".into(), None),
            (format!("{};", o("")), "root.txt".into(), None),
            (format!("{};;{}", o(""), p("bin")), "root.txt".into(), None),
            ("bin".into(), "tool.txt".into(), None),
            (o(""), p(r"bin\tool.txt"), None),
            (o(""), p(r"bin\missing.txt"), None),
            (p("lib"), "sub".into(), None),
            (p("lib"), String::new(), None),
            (p("bin"), r"..\lib\leaf.txt".into(), None),
        ]
    }

    fn terminated_searches(&mut self) {
        for (path, name, ext) in self.searches() {
            let answer = terminated(&self.system, &self.places, &path, &name, ext, 1200);
            self.record(
                &format!("RtlDosSearchPath_U [{path}] [{name}] {ext:?}"),
                answer,
            );
        }
        let full = u32::try_from(self.p(r"bin\leaf.txt").len()).unwrap();
        for size in [0, 2, 10, full * 2, full * 2 + 2, full * 2 + 4] {
            let answer = terminated(
                &self.system,
                &self.places,
                &self.p("bin"),
                "leaf.txt",
                None,
                size,
            );
            self.record(&format!("RtlDosSearchPath_U size {size}"), answer);
        }
    }

    fn counted_searches(&mut self) {
        let as_is = [
            (r".\root.txt".to_owned(), None),
            (r"..\bin\tool.txt".to_owned(), None),
            (self.p(r"bin\tool"), Some(".txt")),
            (self.p(r"bin\tool.x"), Some(".txt")),
            (self.p(r"bin\tool.txt"), Some(".txt")),
            (self.p(r"bin\leaf"), Some("")),
        ];
        for flags in [0, 1, 2, 4, 7, 8] {
            for (path, name, ext) in self.searches() {
                let answer = counted_search(
                    &self.system,
                    &self.places,
                    Counted {
                        flags,
                        path: &path,
                        name: &name,
                        ext,
                        capacity: 1200,
                        dynamic: true,
                    },
                );
                self.record(
                    &format!("RtlDosSearchPath_Ustr {flags} [{path}] [{name}] {ext:?}"),
                    answer,
                );
            }
            for (name, ext) in &as_is {
                let path = self.p("lib");
                let answer = counted_search(
                    &self.system,
                    &self.places,
                    Counted {
                        flags,
                        path: &path,
                        name,
                        ext: *ext,
                        capacity: 1200,
                        dynamic: true,
                    },
                );
                self.record(
                    &format!("RtlDosSearchPath_Ustr {flags} as is [{name}] {ext:?}"),
                    answer,
                );
            }
        }
        let full = u16::try_from(self.p(r"bin\leaf.txt").len()).unwrap();
        for capacity in [0, 10, full * 2, full * 2 + 2] {
            for dynamic in [false, true] {
                let path = self.p("bin");
                let answer = counted_search(
                    &self.system,
                    &self.places,
                    Counted {
                        flags: 0,
                        path: &path,
                        name: "leaf.txt",
                        ext: None,
                        capacity,
                        dynamic,
                    },
                );
                self.record(
                    &format!("RtlDosSearchPath_Ustr capacity {capacity} dynamic {dynamic}"),
                    answer,
                );
            }
        }
    }

    fn kernelbase(&mut self) {
        let search_path = format!("{};{}", self.p("bin"), self.o(""));
        let answer = search_w(&self.places, Some(&search_path), "leaf", Some(".txt"));
        self.record(&format!("SearchPathW {search_path}"), answer);
        let answer = search_a(&self.places, &search_path, "leaf", ".txt");
        self.record(&format!("SearchPathA {search_path}"), answer);
        let answer = search_w(&self.places, None, &self.p(r"lib\sub\deep"), Some(".txt"));
        self.record("SearchPathW absolute", answer);
        let answer = search_w(&self.places, Some(&search_path), "missing", Some(".txt"));
        self.record("SearchPathW missing", answer);

        // A name only a directory on `PATH` holds, searched from another current directory.
        let saved_path = env::var_os("PATH").unwrap_or_default();
        let mut path = OsString::from(self.p("bin"));
        path.push(";");
        path.push(&saved_path);
        // SAFETY: the child process runs this case alone on one thread.
        unsafe { env::set_var("PATH", &path) };
        env::set_current_dir(&self.places.outside).unwrap();
        let answer = search_w(&self.places, None, "tool.txt", None);
        self.record("SearchPathW default tool.txt", answer);
        let answer = qualify(&self.system, &self.places, "tool.txt");
        self.record("PathSearchAndQualifyW tool.txt", answer);
        let answer = qualify(&self.system, &self.places, "absent.txt");
        self.record("PathSearchAndQualifyW absent.txt", answer);
        // SAFETY: as above.
        unsafe { env::set_var("PATH", &saved_path) };
        env::set_current_dir(&self.places.root).unwrap();
    }
}

fn observe(root: &str, outside: &str) -> Vec<(String, String)> {
    let mut observer = Observer {
        system: System::resolve(),
        places: Places {
            root: root.to_owned(),
            outside: outside.to_owned(),
        },
        observed: Vec::new(),
    };
    env::set_current_dir(root).unwrap();
    observer.existence();
    observer.terminated_searches();
    observer.counted_searches();
    observer.kernelbase();
    observer.observed
}

pub(crate) fn like_disk() {
    // Both deployments' paths have one length, so lengths and offsets compare.
    let scratch = Scratch::new("search");
    let outside = scratch.dir("outside");
    fs::write(outside.join("leaf.txt"), b"outside leaf").unwrap();
    fs::write(outside.join("only-outside.txt"), b"outside").unwrap();
    let outside = outside.to_str().unwrap();

    let disk = scratch.dir("disk");
    for (path, data) in FILES {
        scratch.write(disk.join(path), data);
    }
    let on_disk = observe(disk.to_str().unwrap(), outside);

    let packaged = scratch.dir("pack");
    let mut items: Vec<Item> = DIRECTORIES.into_iter().map(dir).collect();
    items.extend(FILES.into_iter().map(|(path, data)| file(path, data)));
    let service = load_service(&packaged, &items);
    let root = packaged.to_str().unwrap();
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");
    let in_package = observe(root, outside);
    hooks.restore().expect("restoring the hooks failed");

    assert_eq!(on_disk.len(), in_package.len());
    let differences: Vec<String> = on_disk
        .iter()
        .zip(&in_package)
        .filter(|(disk, package)| disk != package)
        .map(|((label, disk), (_, package))| {
            format!("{label}\n  disk    {disk}\n  package {package}")
        })
        .collect();
    assert!(
        differences.is_empty(),
        "{} differences:\n{}",
        differences.len(),
        differences.join("\n")
    );
    let found = |label: &str| {
        on_disk
            .iter()
            .find(|(observed, _)| observed.starts_with(label))
            .map(|(_, answer)| answer.clone())
            .unwrap()
    };
    assert!(found("SearchPathW <root>").contains(r"<root>\bin\leaf.txt"));
    assert!(found("PathSearchAndQualifyW tool.txt").contains(r"<root>\bin\tool.txt"));
}
