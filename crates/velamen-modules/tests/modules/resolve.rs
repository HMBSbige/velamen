//! "Measured" expectations reproduce what `LoadLibraryExW` did on Windows 11 build 26300 with
//! the same files on disk.

use velamen_modules::{
    DataView, DefaultDirectories, Dependency, LoadFlags, LoadedModules, ModuleId, ModuleKey,
    ModuleName, Request, RequestError, Resolution, Resolver, SearchContext, Target,
    WindowsDependency,
};
use velamen_testkit::utf16;

use crate::env::{Env, id, package, s};

const MODULES: &[&str] = &[
    "a.dll",
    "nc1.dll",
    "nc2.bar",
    "nc3",
    "nc5.bar.dll",
    r"sub\s1.dll",
    r"plugins\codec.dll",
    r"plugins\core.dll",
    "normaliz.dll",
    "api-ms-win-core-file-l1-1-0.dll",
];

#[derive(Default)]
struct Loaded(Vec<(ModuleId, &'static str)>);

impl LoadedModules for Loaded {
    fn loaded_with_base_name(&self, name: ModuleKey<'_>) -> Option<ModuleId> {
        self.0
            .iter()
            .find(|(_, base)| velamen_path::eq_ignore_case(&utf16(base), name.as_units()))
            .map(|(id, _)| *id)
    }

    fn is_loaded(&self, module: ModuleId) -> bool {
        self.0.iter().any(|(id, _)| *id == module)
    }
}

struct Fixture {
    registry: velamen_modules::Registry,
}

#[derive(Debug, PartialEq, Eq)]
enum Got {
    Package(String, Target, String),
    Windows,
    Error(RequestError),
}

impl Fixture {
    fn new() -> Self {
        let modules: Vec<(&str, Vec<u8>)> = MODULES.iter().map(|p| (*p, Vec::new())).collect();
        Self {
            registry: package(&modules).0,
        }
    }

    fn resolver(&self) -> Resolver<'_> {
        self.registry.resolver()
    }

    fn id(&self, path: &str) -> ModuleId {
        id(&self.registry, path)
    }

    fn with(&self, name: &str, flags: u32, loaded: &Loaded, env: &Env) -> Got {
        let request = Request {
            name: &utf16(name),
            flags: LoadFlags(flags),
        };
        match self.resolver().resolve(request, loaded, env) {
            Ok(Resolution::Package(selection)) => Got::Package(
                s(self
                    .registry
                    .catalog()
                    .path(selection.module)
                    .unwrap()
                    .as_units()),
                selection.target,
                s(selection.path.as_units()),
            ),
            Ok(Resolution::Windows) => Got::Windows,
            Err(error) => Got::Error(error),
        }
    }

    fn get(&self, name: &str, flags: u32) -> Got {
        self.with(name, flags, &Loaded::default(), &Env::default())
    }
}

fn image(module: &str, path: &str) -> Got {
    Got::Package(module.into(), Target::Image, path.into())
}

fn view(module: &str, path: &str) -> Got {
    Got::Package(
        module.into(),
        Target::View(DataView {
            image_resource: false,
            exclusive: false,
        }),
        path.into(),
    )
}

#[test]
fn image_names_are_completed_like_the_loader_does() {
    let f = Fixture::new();
    // Measured with nc1.dll, nc2.bar, nc2.bar.dll, nc3, nc5.bar.dll in the application
    // directory.
    assert_eq!(f.get("nc1", 0), image("nc1.dll", r"C:\app\nc1.DLL"));
    assert_eq!(f.get("NC1.DLL", 0), image("nc1.dll", r"C:\app\NC1.DLL"));
    assert_eq!(f.get("nc2.bar", 0), image("nc2.bar", r"C:\app\nc2.bar"));
    assert_eq!(f.get("nc3.", 0), image("nc3", r"C:\app\nc3"));
    assert_eq!(f.get("nc3", 0), Got::Windows);
    assert_eq!(f.get("nc5.bar", 0), Got::Windows);
    assert_eq!(f.get("nc1.", 0), Got::Windows);
    assert_eq!(f.get("nc1.dll.", 0), image("nc1.dll", r"C:\app\nc1.dll"));
    assert_eq!(f.get("nc1.dll  ", 0), image("nc1.dll", r"C:\app\nc1.dll"));
    assert_eq!(f.get("nc1 ", 0), image("nc1.dll", r"C:\app\nc1.DLL"));
    assert_eq!(f.get(r"C:\app\nc1", 0), image("nc1.dll", r"C:\app\nc1.DLL"));
    assert_eq!(f.get(r"C:\app\nc5.bar", 0), Got::Windows);
    assert_eq!(f.get(r"C:\app\nc3.", 0), image("nc3", r"C:\app\nc3"));
    assert_eq!(
        f.get(r"sub\s1", 0),
        image(r"sub\s1.dll", r"C:\app\sub\s1.DLL")
    );
    assert_eq!(f.get("", 0), Got::Windows);
    assert_eq!(f.get("   ", 0), Got::Windows);
}

#[test]
fn data_names_follow_search_path() {
    let f = Fixture::new();
    // Measured: a search-relative name gets `.dll` only without an extension; a full or
    // dot-relative path is tried as is, then with `.dll` even after an extension.
    assert_eq!(f.get("nc1", 2), view("nc1.dll", r"C:\app\nc1.DLL"));
    assert_eq!(f.get("nc3", 2), Got::Windows);
    assert_eq!(f.get("nc3.", 2), view("nc3", r"C:\app\nc3"));
    assert_eq!(f.get("nc5.bar", 2), Got::Windows);
    assert_eq!(
        f.get(r"C:\app\nc5.bar", 2),
        view("nc5.bar.dll", r"C:\app\nc5.bar.dll")
    );
    assert_eq!(f.get(r"C:\app\nc3", 2), view("nc3", r"C:\app\nc3"));
    // The exact file comes first when both exist (measured with a text file in one).
    assert_eq!(
        f.get(r"C:\app\nc2.bar", 2),
        view("nc2.bar", r"C:\app\nc2.bar")
    );
    // Dot-relative data names are resolved against the current directory only.
    assert_eq!(f.get(r".\nc1.dll", 2), Got::Windows);
    let in_app = Env {
        cwd: utf16(r"C:\app"),
        ..Env::default()
    };
    assert_eq!(
        f.with(r".\nc1.dll", 2, &Loaded::default(), &in_app),
        view("nc1.dll", r"C:\app\nc1.dll")
    );
    assert_eq!(
        f.with(r".\nc5.bar", 2, &Loaded::default(), &in_app),
        view("nc5.bar.dll", r"C:\app\nc5.bar.dll")
    );
    // An image load of a dot-relative name searches, starting in the application
    // directory (measured).
    assert_eq!(f.get(r".\a.dll", 0), image("a.dll", r"C:\app\a.dll"));
}

#[test]
fn full_paths_select_only_their_own_file() {
    let f = Fixture::new();
    assert_eq!(f.get(r"C:\app\a.dll", 0), image("a.dll", r"C:\app\a.dll"));
    assert_eq!(f.get(r"c:/APP/A.DLL", 0), image("a.dll", r"c:\APP\A.DLL"));
    assert_eq!(
        f.get(r"C:\app\.\sub\..\a.dll", 0),
        image("a.dll", r"C:\app\a.dll")
    );
    assert_eq!(
        f.get(r"\\?\C:\app\a.dll", 0),
        image("a.dll", r"\\?\C:\app\a.dll")
    );
    assert_eq!(
        f.get(r"\\.\C:\app\a.dll", 0),
        image("a.dll", r"\\.\C:\app\a.dll")
    );
    // Same name outside the root, or a sibling with a longer name: not the package.
    for outside in [
        r"D:\other\a.dll",
        r"C:\app2\a.dll",
        r"C:\a.dll",
        r"\\srv\share\app\a.dll",
    ] {
        assert_eq!(f.get(outside, 0), Got::Windows, "{outside}");
    }
    assert_eq!(f.get(r"C:\app\a.dll\", 0), Got::Windows);
    assert_eq!(f.get(r"C:\app\plugins", 0), Got::Windows);
    assert_eq!(f.get(r"C:\app\missing.dll", 0), Got::Windows);
}

#[test]
fn bare_names_search_only_the_allowed_directories() {
    let f = Fixture::new();
    assert_eq!(f.get("a.dll", 0), image("a.dll", r"C:\app\a.dll"));
    // A module in a subdirectory is not found by its bare name.
    assert_eq!(f.get("codec.dll", 0), Got::Windows);
    assert_eq!(f.get("codec.dll", 0x1000), Got::Windows);
    assert_eq!(f.get("a.dll", 0x200), image("a.dll", r"C:\app\a.dll"));
    assert_eq!(f.get("a.dll", 0x1000), image("a.dll", r"C:\app\a.dll"));
    // System32 alone never reaches the package.
    assert_eq!(f.get("a.dll", 0x800), Got::Windows);
    assert_eq!(f.get("a.dll", 0x4000), Got::Windows);
    // User directories only with their flags (measured: not in the standard order).
    let user = Env {
        user: vec![utf16(r"C:\app\plugins")],
        ..Env::default()
    };
    let none = Loaded::default();
    assert_eq!(f.with("codec.dll", 0, &none, &user), Got::Windows);
    assert_eq!(
        f.with("codec.dll", 0x400, &none, &user),
        image(r"plugins\codec.dll", r"C:\app\plugins\codec.dll")
    );
    assert_eq!(
        f.with("codec.dll", 0x1000, &none, &user),
        image(r"plugins\codec.dll", r"C:\app\plugins\codec.dll")
    );
    // The SetDllDirectory directory is in both the standard and user orders.
    let dll_dir = Env {
        dll_directory: Some(utf16(r"C:\app\plugins")),
        ..Env::default()
    };
    for flags in [0, 0x400] {
        assert_eq!(
            f.with("codec.dll", flags, &none, &dll_dir),
            image(r"plugins\codec.dll", r"C:\app\plugins\codec.dll"),
            "{flags:#x}"
        );
    }
    let cwd = Env {
        cwd: utf16(r"C:\app\plugins"),
        ..Env::default()
    };
    assert_eq!(
        f.with("codec.dll", 0, &none, &cwd),
        image(r"plugins\codec.dll", r"C:\app\plugins\codec.dll")
    );
    assert_eq!(f.with("codec.dll", 0x2000, &none, &cwd), Got::Windows);
    assert_eq!(f.with("codec.dll", 0x1000, &none, &cwd), Got::Windows);
    let path = Env {
        path: Some(utf16(r"C:\x;C:\app\plugins")),
        ..Env::default()
    };
    assert_eq!(
        f.with("codec.dll", 0, &none, &path),
        image(r"plugins\codec.dll", r"C:\app\plugins\codec.dll")
    );
}

#[test]
fn a_file_on_disk_earlier_in_the_search_wins() {
    let f = Fixture::new();
    let none = Loaded::default();
    let cwd = Env {
        cwd: utf16(r"C:\app\plugins"),
        disk: vec![r"C:\Windows\System32\codec.dll".into()],
        ..Env::default()
    };
    assert_eq!(f.with("codec.dll", 0, &none, &cwd), Got::Windows);
    let dependency = f.resolver().resolve_dependency(
        &ModuleName::new(&utf16("codec.dll")),
        &SearchContext::standard(),
        &none,
        &cwd,
    );
    assert_eq!(
        dependency.0,
        Dependency::Windows(WindowsDependency::Found(
            velamen_path::full_path(&utf16(r"C:\Windows\System32\codec.dll"), &cwd).unwrap()
        ))
    );
    // A disk file later in the order does not matter, nor one at the package path.
    let later = Env {
        disk: vec![r"C:\path1\a.dll".into(), r"C:\app\a.dll".into()],
        ..Env::default()
    };
    assert_eq!(
        f.with("a.dll", 0, &none, &later),
        image("a.dll", r"C:\app\a.dll")
    );
}

#[test]
fn relative_names_with_directories() {
    let f = Fixture::new();
    let none = Loaded::default();
    assert_eq!(
        f.get(r"plugins\codec.dll", 0),
        image(r"plugins\codec.dll", r"C:\app\plugins\codec.dll")
    );
    assert_eq!(
        f.get(r"plugins\codec.dll", 0x200),
        image(r"plugins\codec.dll", r"C:\app\plugins\codec.dll")
    );
    assert_eq!(f.get(r"plugins\codec.dll", 0x800), Got::Windows);
    assert_eq!(f.get(r"..\app\a.dll", 0), image("a.dll", r"C:\app\a.dll"));
    // Altered search path with a relative directory: the directory is taken from the
    // current directory and the application directory is not searched (measured).
    assert_eq!(f.get(r"plugins\codec.dll", 0x8), Got::Windows);
    let in_app = Env {
        cwd: utf16(r"C:\app"),
        ..Env::default()
    };
    assert_eq!(
        f.with(r"plugins\codec.dll", 0x8, &none, &in_app),
        image(r"plugins\codec.dll", r"C:\app\plugins\codec.dll")
    );
    // A bare name with the altered flag uses the standard order (measured).
    assert_eq!(f.get("a.dll", 0x8), image("a.dll", r"C:\app\a.dll"));
}

#[test]
fn dll_load_dir_needs_a_full_path() {
    let f = Fixture::new();
    // Measured: ERROR_INVALID_PARAMETER, which Windows reports itself.
    assert_eq!(f.get("a.dll", 0x100), Got::Windows);
    assert_eq!(f.get(r"plugins\codec.dll", 0x100), Got::Windows);
    assert_eq!(
        f.get(r"C:\app\plugins\codec.dll", 0x100),
        image(r"plugins\codec.dll", r"C:\app\plugins\codec.dll")
    );
}

#[test]
fn system_names_are_not_taken_over() {
    let f = Fixture::new();
    // Known DLLs and API sets by bare name go to Windows, even with a package module of
    // that name in the application directory (measured for known DLLs).
    assert_eq!(f.get("normaliz.dll", 0), Got::Windows);
    assert_eq!(f.get("NORMALIZ", 0), Got::Windows);
    assert_eq!(f.get("api-ms-win-core-file-l1-1-0.dll", 0), Got::Windows);
    // The schema is asked about the name as completed, trailing dots included (measured:
    // `api-ms-win-core-file-l1-1-0.dll.` loaded the file of that name).
    assert_eq!(
        f.get("api-ms-win-core-file-l1-1-0.dll.", 0),
        image(
            "api-ms-win-core-file-l1-1-0.dll",
            r"C:\app\api-ms-win-core-file-l1-1-0.dll"
        )
    );
    // By full path they are ordinary files (measured for known DLLs).
    assert_eq!(
        f.get(r"C:\app\normaliz.dll", 0),
        image("normaliz.dll", r"C:\app\normaliz.dll")
    );
    // Data loads consult neither KnownDLLs nor the API set schema (measured: the copies
    // earlier in the search path were opened).
    assert_eq!(
        f.get("normaliz.dll", 2),
        view("normaliz.dll", r"C:\app\normaliz.dll")
    );
    assert_eq!(
        f.get("api-ms-win-core-file-l1-1-0.dll", 2),
        view(
            "api-ms-win-core-file-l1-1-0.dll",
            r"C:\app\api-ms-win-core-file-l1-1-0.dll"
        )
    );
    // An API set name missing from the schema is searched like any name (measured).
    let no_schema = Env {
        api_sets: Vec::new(),
        ..Env::default()
    };
    assert_eq!(
        f.with(
            "api-ms-win-core-file-l1-1-0.dll",
            0,
            &Loaded::default(),
            &no_schema
        ),
        image(
            "api-ms-win-core-file-l1-1-0.dll",
            r"C:\app\api-ms-win-core-file-l1-1-0.dll"
        )
    );
    // A module Windows has loaded under the name wins for bare names.
    let loaded_by_windows = Env {
        windows_loaded: vec!["a.dll".into()],
        ..Env::default()
    };
    assert_eq!(
        f.with("a.dll", 0, &Loaded::default(), &loaded_by_windows),
        Got::Windows
    );
    assert_eq!(
        f.with("a.dll", 2, &Loaded::default(), &loaded_by_windows),
        Got::Windows
    );
    assert_eq!(
        f.with(r"C:\app\a.dll", 0, &Loaded::default(), &loaded_by_windows),
        image("a.dll", r"C:\app\a.dll")
    );
}

#[test]
fn loaded_modules_are_found_by_base_name_before_any_search() {
    let f = Fixture::new();
    let codec = f.id(r"plugins\codec.dll");
    let loaded = Loaded(vec![(codec, "codec.dll")]);
    let env = Env::default();
    let deployed = r"C:\app\plugins\codec.dll";
    // Measured: a bare name returns the loaded module whatever the flags, including
    // SEARCH_SYSTEM32 and SEARCH_DLL_LOAD_DIR, and data loads get the image.
    for flags in [0, 0x8, 0x100, 0x200, 0x800, 0x1000] {
        assert_eq!(
            f.with("codec.dll", flags, &loaded, &env),
            image(r"plugins\codec.dll", deployed),
            "{flags:#x}"
        );
    }
    assert_eq!(
        f.with("CODEC", 0, &loaded, &env),
        image(r"plugins\codec.dll", deployed)
    );
    for flags in [0x2, 0x20, 0x40] {
        assert_eq!(
            f.with("codec.dll", flags, &loaded, &env),
            Got::Package(
                r"plugins\codec.dll".into(),
                Target::LoadedImage,
                deployed.into()
            ),
            "{flags:#x}"
        );
    }
    // GetModuleHandle semantics: a full path (completed) finds it, a relative path does
    // not (measured), so a relative data load maps a separate view.
    assert_eq!(
        f.with(r"C:\app\plugins\codec", 2, &loaded, &env),
        Got::Package(
            r"plugins\codec.dll".into(),
            Target::LoadedImage,
            r"C:\app\plugins\codec.DLL".into()
        )
    );
    assert_eq!(
        f.with(r"plugins\codec.dll", 2, &loaded, &env),
        view(r"plugins\codec.dll", deployed)
    );
}

#[test]
fn flags_are_checked_only_when_a_package_module_is_selected() {
    let f = Fixture::new();
    for flags in [0x1, 0x4, 0x10, 0x80, 0x8000] {
        assert_eq!(
            f.get(r"C:\app\a.dll", flags),
            Got::Error(RequestError::Unsupported(LoadFlags(flags))),
            "{flags:#x}"
        );
        assert_eq!(f.get(r"C:\other\a.dll", flags), Got::Windows, "{flags:#x}");
    }
    assert_eq!(
        f.get(r"C:\app\a.dll", 0x808),
        Got::Error(RequestError::ConflictingSearchFlags(LoadFlags(0x808)))
    );
    assert_eq!(f.get(r"C:\other\a.dll", 0x808), Got::Windows);
    // Flags Windows rejects outright go to Windows even for package paths.
    for flags in [0x1_0000, 0x8000_0000, 0x42] {
        assert_eq!(f.get(r"C:\app\a.dll", flags), Got::Windows, "{flags:#x}");
    }
}

#[test]
fn default_directories_restrict_flagless_loads() {
    let f = Fixture::new();
    let system32 = Env {
        defaults: DefaultDirectories::Set(LoadFlags::SEARCH_SYSTEM32),
        ..Env::default()
    };
    let none = Loaded::default();
    assert_eq!(f.with("a.dll", 0, &none, &system32), Got::Windows);
    assert_eq!(
        f.with("a.dll", 0x200, &none, &system32),
        image("a.dll", r"C:\app\a.dll")
    );
    assert_eq!(
        f.with(r"C:\app\a.dll", 0, &none, &system32),
        image("a.dll", r"C:\app\a.dll")
    );
}

#[test]
fn dependencies_resolve_in_the_context_of_the_load() {
    let f = Fixture::new();
    let env = Env::default();
    let none = Loaded::default();
    let core = f.id(r"plugins\core.dll");
    let select = |flags| match f.resolver().resolve(
        Request {
            name: &utf16(r"C:\app\plugins\codec.dll"),
            flags: LoadFlags(flags),
        },
        &none,
        &env,
    ) {
        Ok(Resolution::Package(selection)) => selection.search,
        other => panic!("{other:?}"),
    };
    let dependency = |search: &SearchContext| {
        f.resolver()
            .resolve_dependency(&ModuleName::new(&utf16("core.dll")), search, &none, &env)
            .0
    };
    // Measured: plain LoadLibrary of a full path does not search the DLL's directory for
    // its imports; the altered search path and SEARCH_DLL_LOAD_DIR do.
    assert_eq!(
        dependency(&select(0)),
        Dependency::Windows(WindowsDependency::Searched)
    );
    assert_eq!(
        dependency(&select(0x1000)),
        Dependency::Windows(WindowsDependency::Searched)
    );
    assert_eq!(dependency(&select(0x8)), Dependency::Package(core));
    assert_eq!(dependency(&select(0x100)), Dependency::Package(core));
    assert_eq!(dependency(&select(0x900)), Dependency::Package(core));
    let a = f.id("a.dll");
    let (found, path) =
        f.resolver()
            .resolve_dependency(&ModuleName::new(&utf16("A.DLL")), &select(0), &none, &env);
    assert_eq!(found, Dependency::Package(a));
    assert_eq!(
        path.map(|path| s(path.as_units())),
        Some(r"C:\app\A.DLL".into())
    );
    // Early checks apply to imports too.
    let resolve = |name: &str| {
        f.resolver()
            .resolve_dependency(&ModuleName::new(&utf16(name)), &select(0x8), &none, &env)
            .0
    };
    assert_eq!(
        resolve("kernel32.dll"),
        Dependency::Windows(WindowsDependency::Loaded)
    );
    assert_eq!(
        resolve("normaliz.dll"),
        Dependency::Windows(WindowsDependency::KnownDll)
    );
    assert_eq!(
        resolve("api-ms-win-core-file-l1-1-0.dll"),
        Dependency::Windows(WindowsDependency::ApiSet)
    );
    let loaded = Loaded(vec![(a, "a.dll")]);
    assert_eq!(
        f.resolver().resolve_dependency(
            &ModuleName::new(&utf16("a.dll")),
            &select(0x800),
            &loaded,
            &env
        ),
        (Dependency::Package(a), None)
    );
}
