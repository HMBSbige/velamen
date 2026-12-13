//! Loads whose modules lie in several directories of the load's search order. Windows maps every
//! module of a load before it initializes any, wherever it finds them. Expectations reproduce
//! the same DLLs loaded from disk on Windows 11 build 26300.

use velamen_runtime::hooks::RuntimeHooks;
use velamen_testkit::package::{dir, write_package};
use velamen_testkit::{Scratch, last_error, wide_z};
use windows_sys::Win32::System::LibraryLoader::{
    AddDllDirectory, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
    LOAD_LIBRARY_SEARCH_USER_DIRS, SetDefaultDllDirectories,
};

use crate::common::{
    Fixture, add_dll_directory, assert_unloaded, build_fixtures, export, fixture_items, import,
    load_searching_user_directories, remove_dll_directory,
};
use crate::loader::{call, free, load, load_library_ex, module_file_name, module_handle, proc};
use crate::service::service;

const LOG_VARIABLE: &str = "VELAMEN_TEST_DIRECTORIES_LOG";

/// A `DllMain` that logs `name` when it attaches, followed by `+r` when the module named
/// `root` is loaded at that time and `-r` when not.
fn seeing_dll_main(name: &str, root: &str) -> String {
    format!(
        r#"
#[link(name = "kernel32")]
unsafe extern "system" {{
    fn GetModuleHandleW(name: *const u16) -> usize;
}}

#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub extern "system" fn DllMain(_: *mut u8, reason: u32, _: *mut u8) -> i32 {{
    if reason == 1 {{
        let root: Vec<u16> = "{root}".encode_utf16().chain([0]).collect();
        let seen = if unsafe {{ GetModuleHandleW(root.as_ptr()) }} != 0 {{ "+r" }} else {{ "-r" }};
        let log = std::env::var("{LOG_VARIABLE}").unwrap_or_default();
        unsafe {{ std::env::set_var("{LOG_VARIABLE}", log + "{name}" + seen + " ") }};
    }}
    1
}}
"#
    )
}

fn take_log() -> Option<String> {
    let log = std::env::var(LOG_VARIABLE).ok();
    // SAFETY: no other test thread reads or writes the environment while this child runs.
    unsafe { std::env::remove_var(LOG_VARIABLE) };
    log
}

/// Writes the fixtures as the package's modules, with the directories `directories` both in
/// the package and on disk, where `AddDllDirectory` requires them.
fn package(scratch: &Scratch, fixtures: &[Fixture], directories: &[&'static str]) {
    let images = build_fixtures(fixtures);
    let product = scratch.path("directories.pkg");
    let items: Vec<_> = directories
        .iter()
        .map(|&directory| dir(directory))
        .chain(fixture_items(fixtures, &images))
        .collect();
    write_package(&product, &items);
    for directory in directories {
        std::fs::create_dir_all(scratch.path(directory)).expect("creating a directory");
    }
}

fn path(scratch: &Scratch, name: &str) -> String {
    scratch
        .path(name)
        .to_str()
        .expect("a Unicode path")
        .to_owned()
}

/// `xd_root` imports `xd_a`, which only an added directory holds, then `xd_b`, which is next
/// to it. Windows maps all three before it initializes `xd_a`, which finds `xd_root` loaded.
pub(crate) fn across() {
    let fixtures: [Fixture; 3] = [
        (
            "xd_root.dll",
            import("xd_a", "xd_a_f")
                + &import("xd_b", "xd_b_f")
                + &seeing_dll_main("R", "xd_root.dll")
                + &export("xd_root_f", "unsafe { xd_a_f() + xd_b_f() }"),
            &[],
        ),
        (
            "alt\\xd_a.dll",
            seeing_dll_main("A", "xd_root.dll") + &export("xd_a_f", "1"),
            &[],
        ),
        (
            "xd_b.dll",
            seeing_dll_main("B", "xd_root.dll") + &export("xd_b_f", "2"),
            &[],
        ),
    ];
    let scratch = Scratch::new("across-directories");
    package(&scratch, &fixtures, &["alt"]);
    let service = service(&scratch.path("directories.pkg"), &scratch);
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");
    take_log();

    add_dll_directory(&path(&scratch, "alt"));
    let root = load_searching_user_directories(&path(&scratch, "xd_root.dll"));
    assert_eq!(take_log().as_deref(), Some("A+r B+r R+r "));
    assert_eq!(call(proc(root, c"xd_root_f")), 3);
    assert_eq!(
        module_file_name(module_handle("xd_a")),
        path(&scratch, "alt\\xd_a.dll")
    );
    free(root);
    assert_unloaded(&["xd_root", "xd_a", "xd_b"]);

    hooks.restore().expect("restoring the hooks failed");
}

/// `sc_root`, in `plugins`, imports `sc_a`, next to it, then `sc_b`, in the application
/// directory, while a directory only the package has, whose name holds a `;`, which a search
/// path cannot, is added. Windows still maps all three before it initializes `sc_a`.
pub(crate) fn semicolon_directory() {
    let fixtures: [Fixture; 3] = [
        (
            "plugins\\sc_root.dll",
            import("sc_a", "sc_a_f")
                + &import("sc_b", "sc_b_f")
                + &seeing_dll_main("R", "sc_root.dll")
                + &export("sc_root_f", "unsafe { sc_a_f() + sc_b_f() }"),
            &[],
        ),
        (
            "plugins\\sc_a.dll",
            seeing_dll_main("A", "sc_root.dll") + &export("sc_a_f", "1"),
            &[],
        ),
        (
            "sc_b.dll",
            seeing_dll_main("B", "sc_root.dll") + &export("sc_b_f", "2"),
            &[],
        ),
    ];
    let scratch = Scratch::new("semicolon-directory");
    package(&scratch, &fixtures, &["plugins", "extra;unused"]);
    std::fs::remove_dir(scratch.path("extra;unused")).expect("removing a directory");
    let service = service(&scratch.path("directories.pkg"), &scratch);
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");
    take_log();

    add_dll_directory(&path(&scratch, "extra;unused"));
    let root = load_searching_user_directories(&path(&scratch, "plugins\\sc_root.dll"));
    assert_eq!(take_log().as_deref(), Some("A+r B+r R+r "));
    assert_eq!(call(proc(root, c"sc_root_f")), 3);
    free(root);
    assert_unloaded(&["sc_root", "sc_a", "sc_b"]);

    hooks.restore().expect("restoring the hooks failed");
}

/// `sn_root`, in `plugins`, imports `sn_a`, `sn_b` and `sn_c`, which `plugins`, the application
/// directory and an added directory hold, all but `sn_c` in more than one. The load's search
/// order picks each, whichever placeholders an earlier load left.
pub(crate) fn same_names() {
    let fixtures: [Fixture; 6] = [
        (
            "plugins\\sn_root.dll",
            import("sn_a", "a")
                + &import("sn_b", "b")
                + &import("sn_c", "c")
                + &seeing_dll_main("R", "sn_root.dll")
                + &export("sn_root_f", "unsafe { a() + b() + c() }"),
            &[],
        ),
        (
            "plugins\\sn_a.dll",
            seeing_dll_main("Ap", "sn_root.dll") + &export("a", "1"),
            &[],
        ),
        (
            "alt\\sn_a.dll",
            seeing_dll_main("Aa", "sn_root.dll") + &export("a", "10"),
            &[],
        ),
        (
            "sn_b.dll",
            seeing_dll_main("B", "sn_root.dll") + &export("b", "100"),
            &[],
        ),
        (
            "alt\\sn_b.dll",
            seeing_dll_main("Ba", "sn_root.dll") + &export("b", "1000"),
            &[],
        ),
        (
            "alt\\sn_c.dll",
            seeing_dll_main("Ca", "sn_root.dll") + &export("c", "10000"),
            &[],
        ),
    ];
    let scratch = Scratch::new("same-names");
    package(&scratch, &fixtures, &["plugins", "alt"]);
    let service = service(&scratch.path("directories.pkg"), &scratch);
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");

    // Leaves placeholders of the same names in the added directory's placeholder directory.
    for name in ["alt\\sn_a.dll", "alt\\sn_b.dll"] {
        free(load(&wide_z(&path(&scratch, name))));
    }
    assert_unloaded(&["sn_a", "sn_b"]);
    take_log();

    add_dll_directory(&path(&scratch, "alt"));
    let root = load_searching_user_directories(&path(&scratch, "plugins\\sn_root.dll"));
    assert_eq!(take_log().as_deref(), Some("Ap+r B+r Ca+r R+r "));
    assert_eq!(call(proc(root, c"sn_root_f")), 10_101);
    for (name, deployed) in [
        ("sn_a", "plugins\\sn_a.dll"),
        ("sn_b", "sn_b.dll"),
        ("sn_c", "alt\\sn_c.dll"),
    ] {
        assert_eq!(
            module_file_name(module_handle(name)),
            path(&scratch, deployed)
        );
    }
    free(root);
    assert_unloaded(&["sn_root", "sn_a", "sn_b", "sn_c"]);

    hooks.restore().expect("restoring the hooks failed");
}

fn user_directory_calls(root: &str, outside: &str) -> Vec<String> {
    let place = |text: String| text.replace(root, "<root>").replace(outside, "<outside>");
    let mut observed = Vec::new();
    let add = |directory: &str| {
        // SAFETY: the path is NUL-terminated.
        let cookie = unsafe { AddDllDirectory(wide_z(directory).as_ptr()) };
        (cookie, if cookie.is_null() { last_error() } else { 0 })
    };
    let load = |name: &str, flags: u32| {
        let module = load_library_ex(&wide_z(name), flags);
        if module.is_null() {
            return format!("{name}: error {}", last_error());
        }
        let answer = format!(
            "{name}: {} answers {}",
            module_file_name(module),
            call(proc(module, c"ud_f"))
        );
        free(module);
        answer
    };

    let plugins = format!(r"{root}\plugins");
    let (cookie, error) = add(&plugins);
    observed.push(format!("add plugins: error {error}"));
    observed.push(load("ud_plugin.dll", LOAD_LIBRARY_SEARCH_USER_DIRS));
    observed.push(load(
        &format!(r"{root}\ud_root.dll"),
        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_USER_DIRS,
    ));
    // The most recently added directory comes first.
    let (second, _) = add(outside);
    observed.push(load("ud_plugin.dll", LOAD_LIBRARY_SEARCH_USER_DIRS));
    remove_dll_directory(cookie);
    observed.push(load("ud_plugin.dll", LOAD_LIBRARY_SEARCH_USER_DIRS));
    let (cookie, _) = add(&plugins);
    observed.push(load("ud_plugin.dll", LOAD_LIBRARY_SEARCH_USER_DIRS));
    remove_dll_directory(second);
    remove_dll_directory(cookie);
    observed.push(load("ud_plugin.dll", LOAD_LIBRARY_SEARCH_USER_DIRS));

    // The default directories, once set, apply to a load without search flags.
    let (cookie, _) = add(&plugins);
    // SAFETY: the flags are valid.
    let set = unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS) };
    assert_ne!(set, 0, "SetDefaultDllDirectories failed: {}", last_error());
    observed.push(load("ud_plugin.dll", 0));
    remove_dll_directory(cookie);
    observed.into_iter().map(place).collect()
}

/// `ud_plugin` only in the package's `plugins` directory, which is not on disk, and imported by
/// `ud_root`; a same-named DLL on disk outside. `AddDllDirectory` adds the directory, removes
/// it and orders it with the other, as the same files on disk.
pub(crate) fn package_only_user_directory() {
    let fixtures: [Fixture; 3] = [
        (
            "ud_root.dll",
            import("ud_plugin", "ud_g") + &export("ud_f", "unsafe { ud_g() + 100 }"),
            &[],
        ),
        (
            r"plugins\ud_plugin.dll",
            export("ud_f", "1") + &export("ud_g", "1"),
            &[],
        ),
        (
            "ud_plugin.dll",
            export("ud_f", "2") + &export("ud_g", "2"),
            &[],
        ),
    ];
    let images = build_fixtures(&fixtures);
    let scratch = Scratch::new("user-directories");
    let outside = scratch.write(r"outside\ud_plugin.dll", &images[2]);
    let outside = outside.parent().unwrap().to_str().unwrap();
    let disk = scratch.dir("disk");
    for ((file, _, _), image) in fixtures.iter().zip(&images).take(2) {
        scratch.write(disk.join(file), image);
    }
    let on_disk = user_directory_calls(disk.to_str().unwrap(), outside);
    assert_unloaded(&["ud_root", "ud_plugin"]);

    let root = scratch.dir("pack");
    let product = root.join("directories.pkg");
    let items: Vec<_> = [dir("plugins")]
        .into_iter()
        .chain(fixture_items(&fixtures, &images).take(2))
        .collect();
    write_package(&product, &items);
    let service = service(&product, &root);
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");
    let packaged = user_directory_calls(root.to_str().unwrap(), outside);
    hooks.restore().expect("restoring the hooks failed");

    assert_eq!(packaged, on_disk);
    assert_eq!(
        on_disk[1],
        r"ud_plugin.dll: <root>\plugins\ud_plugin.dll answers 1"
    );
}

fn semicolon_directory_calls(root: &str) -> [String; 2] {
    let cookies = ["a", "logs;tools", "only;here"]
        .map(|directory| add_dll_directory(&format!(r"{root}\{directory}")));
    let observed = ["sp_x.dll", "sp_y.dll"].map(|name| {
        let module = load_library_ex(&wide_z(name), LOAD_LIBRARY_SEARCH_USER_DIRS);
        if module.is_null() {
            return format!("{name}: error {}", last_error());
        }
        let answer = format!(
            "{name}: {} answers {}",
            module_file_name(module).replace(root, "<root>"),
            call(proc(module, c"sp_f"))
        );
        free(module);
        answer
    });
    cookies.into_iter().for_each(remove_dll_directory);
    observed
}

/// `AddDllDirectory` adds `a`, then `logs;tools`, which is also on disk, then `only;here`, all
/// but `logs;tools` only in the package. As the same files on disk, a load searches an added
/// directory whose path holds a `;` as the parts between them, in its place: `<root>\logs`,
/// then `tools` in the current directory.
pub(crate) fn semicolon_user_directories() {
    let fixtures: [Fixture; 4] = [
        (r"a\sp_x.dll", export("sp_f", "11"), &[]),
        (r"logs;tools\sp_x.dll", export("sp_f", "22"), &[]),
        (r"logs\sp_x.dll", export("sp_f", "33"), &[]),
        (r"only;here\sp_y.dll", export("sp_f", "44"), &[]),
    ];
    let images = build_fixtures(&fixtures);
    let scratch = Scratch::new("semicolon-user-directories");
    let disk = scratch.dir("disk");
    for ((file, _, _), image) in fixtures.iter().zip(&images) {
        scratch.write(disk.join(file), image);
    }
    let on_disk = semicolon_directory_calls(disk.to_str().unwrap());
    assert_unloaded(&["sp_x", "sp_y"]);

    let root = scratch.dir("pack");
    std::fs::create_dir(root.join("logs;tools")).expect("creating a directory");
    let product = root.join("directories.pkg");
    let items: Vec<_> = ["a", "logs", "logs;tools", "only;here"]
        .map(dir)
        .into_iter()
        .chain(fixture_items(&fixtures, &images))
        .collect();
    write_package(&product, &items);
    let service = service(&product, &root);
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");
    let packaged = semicolon_directory_calls(root.to_str().unwrap());
    hooks.restore().expect("restoring the hooks failed");

    assert_eq!(packaged, on_disk);
    assert_eq!(
        on_disk,
        [
            r"sp_x.dll: <root>\logs\sp_x.dll answers 33",
            "sp_y.dll: error 126"
        ]
    );
}
