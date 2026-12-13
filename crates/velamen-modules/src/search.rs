//! Per [Dynamic-link library search order] and measured with `LoadLibraryExW` on Windows 11
//! build 26300, for a relative name:
//!
//! - **Standard order**: application directory; the `SetDllDirectory` directory; System32;
//!   `%windir%\System`; the Windows directory; the current directory; `PATH`. With
//!   `SafeDllSearchMode` off the current directory follows the application directory.
//!   `SetDllDirectory` with any value, even empty, and `LOAD_LIBRARY_SAFE_CURRENT_DIRS` remove
//!   the current directory, the flag only from an image load's search: a data load keeps it, as
//!   `LdrGetDllPath` lists it, and an image load still finds that directory in `PATH`
//!   (measured). `AddDllDirectory` directories are not searched (measured).
//! - **Altered order** (`LOAD_WITH_ALTERED_SEARCH_PATH` and a directory part): that directory,
//!   as written, replaces the application directory. For a relative path (documented as
//!   undefined) it is resolved against the current directory and the whole name appended:
//!   `sub\a.dll` found `.\sub\sub\a.dll` first and ignored `<app>\sub\a.dll` (measured).
//! - **Explicit order** (any `LOAD_LIBRARY_SEARCH_*` flag, else the `SetDefaultDllDirectories`
//!   flags): the DLL's load directory, the application directory, the user directories
//!   (`AddDllDirectory` most recent first, then `SetDllDirectory`; measured), System32.
//!   Under default directories, an altered search path puts the DLL's directory before
//!   them, and `LOAD_LIBRARY_SAFE_CURRENT_DIRS` alone keeps the standard order, as the flag
//!   of a request does (measured with `LdrGetDllPath` and loads).
//! - **Listed order** (default directories the environment cannot tell): the directories
//!   Windows lists for the load, which never include those only a package has, and for an image
//!   load not the current directory (`.`, measured), so the search is never wider than Windows'.
//!
//! Every directory is joined with the whole relative name, so `sub\a.dll` is looked up as
//! `<dir>\sub\a.dll` (measured; `.\a.dll` too is searched, starting in the application
//! directory).
//!
//! [Dynamic-link library search order]: https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order

use std::borrow::Cow;

use velamen_path::units::{DOT, SEMICOLON, ascii, is_separator};
use velamen_path::{CurrentDirectories, FullPath, PathKind, directory_part, full_path, join};

use crate::flags::{LoadFlags, LoadMode};
use crate::locate::SystemModules;
use crate::name::ModuleKey;

const SYSTEM16: &[u16] = &ascii(b"System");

/// The process state and system facts that decide where Windows looks for a module. Each
/// method is called only when its answer can change the outcome.
pub trait LoadEnvironment: CurrentDirectories + SystemModules {
    /// `GetSystemDirectoryW`.
    fn system_directory(&self) -> &[u16];

    /// `GetWindowsDirectoryW`.
    fn windows_directory(&self) -> &[u16];

    /// The `SetDllDirectoryW` value: `None` when never set or reset with `NULL`, an empty
    /// slice after `SetDllDirectoryW(L"")`.
    fn dll_directory(&self) -> Option<&[u16]>;

    /// The `AddDllDirectory` directories, most recently added first.
    fn user_directories(&self) -> impl Iterator<Item = &[u16]>;

    /// What is known of the `SetDefaultDllDirectories` flags.
    fn default_directories(&self) -> DefaultDirectories;

    /// Under [`DefaultDirectories::Unknown`], the directories Windows searches for a load of
    /// `name` without search flags, with `LOAD_WITH_ALTERED_SEARCH_PATH` when `altered`,
    /// `;`-separated as `LdrGetDllPath` reports them; `None` when it searches none.
    fn listed_directories(&self, name: &[u16], altered: bool) -> Option<Vec<u16>>;

    /// The `SafeDllSearchMode` setting, on unless disabled in the registry.
    fn safe_search_mode(&self) -> bool;

    /// The `PATH` environment variable, unsplit.
    fn path_variable(&self) -> Option<&[u16]>;

    /// Whether Windows itself has a module with this base name loaded.
    fn is_loaded_by_windows(&self, name: ModuleKey<'_>) -> bool;

    /// Whether the Windows loader would find a file at `path`. Called only for candidates
    /// that precede a package module in search order.
    fn exists(&self, path: &FullPath) -> bool;
}

/// What a [`LoadEnvironment`] knows of the `SetDefaultDllDirectories` flags.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DefaultDirectories {
    /// Never set: a load without search flags searches the standard order.
    #[default]
    Unset,
    /// Set to these flags.
    Set(LoadFlags),
    /// Set or not before the environment could tell: a load without search flags searches only
    /// what [`LoadEnvironment::listed_directories`] reports.
    Unknown,
}

/// How a load request and the imports it pulls in are searched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchContext {
    order: Order,
    exclude_current: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Order {
    /// The standard order, with the application directory replaced by `first` under an
    /// altered search path.
    Standard { first: Option<Vec<u16>> },
    /// `load_dir`, then the directories `flags` (a subset of [`LoadFlags::SEARCH`]) name.
    Explicit {
        flags: LoadFlags,
        load_dir: Option<Vec<u16>>,
    },
    /// The `;`-separated directories Windows listed when the request was made.
    Listed(Vec<u16>),
}

impl SearchContext {
    /// The standard order.
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            order: Order::Standard { first: None },
            exclude_current: false,
        }
    }

    /// The context `LoadLibraryEx(name, flags)` establishes for the name and its imports;
    /// `name` is trimmed and completed.
    #[must_use]
    pub fn for_request(flags: LoadFlags, name: &[u16], env: &impl LoadEnvironment) -> Self {
        let dir = || directory_part(name).map(<[u16]>::to_vec);
        let image = flags.mode() == LoadMode::Image;
        let safe = |flags: LoadFlags| image && flags.contains(LoadFlags::SAFE_CURRENT_DIRS);
        if flags.intersects(LoadFlags::SEARCH) {
            return Self {
                order: Order::Explicit {
                    flags: flags.and(LoadFlags::SEARCH),
                    load_dir: flags
                        .contains(LoadFlags::SEARCH_DLL_LOAD_DIR)
                        .then(dir)
                        .flatten(),
                },
                exclude_current: safe(flags),
            };
        }
        let altered = flags
            .contains(LoadFlags::WITH_ALTERED_SEARCH_PATH)
            .then(dir)
            .flatten();
        let (order, safe_defaults) = match env.default_directories() {
            DefaultDirectories::Set(defaults) if defaults.intersects(LoadFlags::SEARCH) => (
                Order::Explicit {
                    flags: defaults.and(LoadFlags::SEARCH),
                    load_dir: altered,
                },
                false,
            ),
            DefaultDirectories::Set(defaults) => {
                (Order::Standard { first: altered }, safe(defaults))
            }
            DefaultDirectories::Unset => (Order::Standard { first: altered }, false),
            // `LOAD_LIBRARY_SAFE_CURRENT_DIRS` may be among them, which no listing shows.
            DefaultDirectories::Unknown => (
                Order::Listed(
                    env.listed_directories(name, altered.is_some())
                        .unwrap_or_default(),
                ),
                image,
            ),
        };
        Self {
            order,
            exclude_current: safe(flags) || safe_defaults,
        }
    }

    /// The directories searched, in order, as written; `application` is the directory of
    /// the process image. Windows joins them with `;` into one search path, so a directory
    /// whose path holds a `;` is searched as the parts between them, in its place (measured: an
    /// application, load, altered-order or `AddDllDirectory` directory `<d>\logs;tools` found a
    /// DLL in `<d>\logs`, and the `AddDllDirectory` one found one in `<current>\tools`).
    #[must_use]
    pub fn directories<'e>(
        &'e self,
        application: &'e [u16],
        env: &'e impl LoadEnvironment,
    ) -> Vec<Cow<'e, [u16]>> {
        let mut dirs = Vec::with_capacity(8);
        let dll_directory = env.dll_directory();
        match &self.order {
            Order::Standard { first } => {
                add(&mut dirs, first.as_deref().unwrap_or(application));
                let current = dll_directory.is_none() && !self.exclude_current;
                let safe = env.safe_search_mode();
                if current && !safe {
                    add(&mut dirs, env.process());
                }
                add(&mut dirs, dll_directory.unwrap_or_default());
                let windows = env.windows_directory();
                add(&mut dirs, env.system_directory());
                let system16 = join(windows, SYSTEM16);
                if system16.contains(&SEMICOLON) {
                    dirs.extend(search_path_parts(&system16).map(|part| Cow::Owned(part.to_vec())));
                } else {
                    dirs.push(Cow::Owned(system16));
                }
                add(&mut dirs, windows);
                if current && safe {
                    add(&mut dirs, env.process());
                }
                add(&mut dirs, env.path_variable().unwrap_or_default());
            }
            Order::Explicit { flags, load_dir } => {
                let default = flags.contains(LoadFlags::SEARCH_DEFAULT_DIRS);
                add(&mut dirs, load_dir.as_deref().unwrap_or_default());
                if default || flags.contains(LoadFlags::SEARCH_APPLICATION_DIR) {
                    add(&mut dirs, application);
                }
                if default || flags.contains(LoadFlags::SEARCH_USER_DIRS) {
                    for directory in env.user_directories() {
                        add(&mut dirs, directory);
                    }
                    add(&mut dirs, dll_directory.unwrap_or_default());
                }
                if default
                    || flags.intersects(
                        LoadFlags::SEARCH_SYSTEM32.or(LoadFlags::SEARCH_SYSTEM32_NO_FORWARDER),
                    )
                {
                    add(&mut dirs, env.system_directory());
                }
            }
            Order::Listed(listed) => dirs.extend(
                search_path_parts(listed)
                    .filter(|dir| !self.exclude_current || *dir != [DOT])
                    .map(Cow::Borrowed),
            ),
        }
        dirs
    }

    /// The full paths a relative `name` is looked up at, in order. Directories that do not
    /// resolve are skipped, as the loader skips paths it cannot open.
    pub(crate) fn candidate_paths<'e>(
        &'e self,
        name: &'e [u16],
        application: &'e [u16],
        env: &'e impl LoadEnvironment,
    ) -> impl Iterator<Item = FullPath> + 'e {
        self.directories(application, env)
            .into_iter()
            .filter_map(move |dir| full_path(&join(&dir, name), env).ok())
    }
}

fn add<'e>(dirs: &mut Vec<Cow<'e, [u16]>>, directory: &'e [u16]) {
    dirs.extend(search_path_parts(directory).map(Cow::Borrowed));
}

/// The directories Windows searches for the search path `path`: the parts between its `;`s
/// that are not empty.
pub fn search_path_parts(path: &[u16]) -> impl Iterator<Item = &[u16]> {
    path.split(|&unit| unit == SEMICOLON)
        .filter(|part| !part.is_empty())
}

#[must_use]
pub(crate) fn is_direct(name: &[u16]) -> bool {
    PathKind::of(name) != PathKind::Relative
}

#[must_use]
pub(crate) fn is_fully_qualified(name: &[u16]) -> bool {
    matches!(
        PathKind::of(name),
        PathKind::DriveAbsolute | PathKind::Unc | PathKind::LocalDevice | PathKind::Verbatim
    )
}

/// Data and resource loads resolve such a path against the current directory only, as
/// `SearchPath` does (measured: a data load of `.\a.dll` ignored `<app>\a.dll`; an image load
/// found it).
#[must_use]
pub(crate) fn is_dot_relative(name: &[u16]) -> bool {
    let first = name
        .split(|&unit| is_separator(unit))
        .next()
        .unwrap_or_default();
    PathKind::of(name) == PathKind::Relative && matches!(first, [DOT] | [DOT, DOT])
}

#[cfg(test)]
mod tests {
    use velamen_testkit::utf16;

    use super::*;
    use crate::name::ModuleName;

    #[derive(Debug, Default)]
    struct Env {
        system: Vec<u16>,
        windows: Vec<u16>,
        cwd: Vec<u16>,
        dll_directory: Option<Vec<u16>>,
        user: Vec<Vec<u16>>,
        defaults: DefaultDirectories,
        /// What Windows lists under unknown default directories.
        listed: Option<Vec<u16>>,
        unsafe_search: bool,
        path: Option<Vec<u16>>,
    }

    impl CurrentDirectories for Env {
        fn process(&self) -> &[u16] {
            &self.cwd
        }

        fn drive(&self, _: u16) -> Option<Cow<'_, [u16]>> {
            None
        }
    }

    impl SystemModules for Env {
        fn is_api_set(&self, _: &ModuleName<'_>) -> bool {
            false
        }
        fn is_known_dll(&self, _: ModuleKey<'_>) -> bool {
            false
        }
    }

    impl LoadEnvironment for Env {
        fn system_directory(&self) -> &[u16] {
            &self.system
        }
        fn windows_directory(&self) -> &[u16] {
            &self.windows
        }
        fn dll_directory(&self) -> Option<&[u16]> {
            self.dll_directory.as_deref()
        }
        fn user_directories(&self) -> impl Iterator<Item = &[u16]> {
            self.user.iter().map(Vec::as_slice)
        }
        fn default_directories(&self) -> DefaultDirectories {
            self.defaults
        }
        fn listed_directories(&self, _: &[u16], _: bool) -> Option<Vec<u16>> {
            self.listed.clone()
        }
        fn safe_search_mode(&self) -> bool {
            !self.unsafe_search
        }
        fn path_variable(&self) -> Option<&[u16]> {
            self.path.as_deref()
        }
        fn is_loaded_by_windows(&self, _: ModuleKey<'_>) -> bool {
            false
        }
        fn exists(&self, _: &FullPath) -> bool {
            false
        }
    }

    fn env() -> Env {
        Env {
            system: utf16(r"C:\W\S32"),
            windows: utf16(r"C:\W"),
            cwd: utf16(r"C:\cwd"),
            path: Some(utf16(r"C:\p1;;C:\p2\")),
            ..Env::default()
        }
    }

    fn dirs(context: &SearchContext, env: &Env) -> Vec<String> {
        context
            .directories(&utf16(r"C:\app"), env)
            .iter()
            .map(|d| String::from_utf16_lossy(d))
            .collect()
    }

    fn context(flags: u32, name: &str, env: &Env) -> SearchContext {
        SearchContext::for_request(LoadFlags(flags), &utf16(name), env)
    }

    #[test]
    fn standard_order() {
        let env = env();
        assert_eq!(
            dirs(&context(0, "a.dll", &env), &env),
            [
                r"C:\app",
                r"C:\W\S32",
                r"C:\W\System",
                r"C:\W",
                r"C:\cwd",
                r"C:\p1",
                r"C:\p2\"
            ]
        );
        let unsafe_env = Env {
            unsafe_search: true,
            ..env
        };
        assert_eq!(
            dirs(&context(0, "a.dll", &unsafe_env), &unsafe_env)[..3],
            [r"C:\app", r"C:\cwd", r"C:\W\S32"]
        );
    }

    #[test]
    fn dll_directory_replaces_the_current_directory() {
        let mut env = env();
        env.dll_directory = Some(utf16(r"C:\y1"));
        assert_eq!(
            dirs(&context(0, "a.dll", &env), &env),
            [
                r"C:\app",
                r"C:\y1",
                r"C:\W\S32",
                r"C:\W\System",
                r"C:\W",
                r"C:\p1",
                r"C:\p2\"
            ]
        );
        env.dll_directory = Some(Vec::new());
        assert!(!dirs(&context(0, "a.dll", &env), &env).contains(&r"C:\cwd".to_owned()));
        let env = self::env();
        assert!(!dirs(&context(0x2000, "a.dll", &env), &env).contains(&r"C:\cwd".to_owned()));
        assert!(dirs(&context(0x2002, "a.dll", &env), &env).contains(&r"C:\cwd".to_owned()));
    }

    #[test]
    fn altered_order_replaces_the_application_directory() {
        let env = env();
        let full = context(0x8, r"C:\other\a.dll", &env);
        assert_eq!(dirs(&full, &env)[..2], [r"C:\other", r"C:\W\S32"]);
        let relative = context(0x8, r"sub\a.dll", &env);
        assert_eq!(dirs(&relative, &env)[0], "sub");
        let names: Vec<String> = relative
            .candidate_paths(&utf16(r"sub\a.dll"), &utf16(r"C:\app"), &env)
            .map(|p| String::from_utf16_lossy(p.as_units()))
            .collect();
        // Measured: `sub\a.dll` with the altered flag found `<cwd>\sub\sub\a.dll`.
        assert_eq!(names[0], r"C:\cwd\sub\sub\a.dll");
        assert!(!names.contains(&r"C:\app\sub\a.dll".to_owned()));
        assert_eq!(dirs(&context(0x8, "a.dll", &env), &env)[0], r"C:\app");
    }

    #[test]
    fn a_directory_holding_a_semicolon_is_searched_as_its_parts() {
        let mut env = env();
        env.user = vec![utf16(r"C:\x\logs;tools"), utf16(r"C:\a")];
        let users = context(0x400, "a.dll", &env);
        let names: Vec<String> = users
            .candidate_paths(&utf16("a.dll"), &utf16(r"C:\app"), &env)
            .map(|p| String::from_utf16_lossy(p.as_units()))
            .collect();
        assert_eq!(
            names,
            [r"C:\x\logs\a.dll", r"C:\cwd\tools\a.dll", r"C:\a\a.dll"]
        );
        let application: Vec<String> = context(0x200, "a.dll", &env)
            .directories(&utf16(r"C:\app;;dir"), &env)
            .iter()
            .map(|d| String::from_utf16_lossy(d))
            .collect();
        assert_eq!(application, [r"C:\app", "dir"]);
    }

    #[test]
    fn explicit_order() {
        let mut env = env();
        env.user = vec![utf16(r"C:\y2"), utf16(r"C:\y1")];
        env.dll_directory = Some(utf16(r"C:\d"));
        let full = r"C:\other\a.dll";
        assert_eq!(dirs(&context(0x200, "a.dll", &env), &env), [r"C:\app"]);
        assert_eq!(dirs(&context(0x800, "a.dll", &env), &env), [r"C:\W\S32"]);
        assert_eq!(dirs(&context(0x4000, "a.dll", &env), &env), [r"C:\W\S32"]);
        assert_eq!(
            dirs(&context(0x400, "a.dll", &env), &env),
            [r"C:\y2", r"C:\y1", r"C:\d"]
        );
        assert_eq!(
            dirs(&context(0x1000, "a.dll", &env), &env),
            [r"C:\app", r"C:\y2", r"C:\y1", r"C:\d", r"C:\W\S32"]
        );
        assert_eq!(
            dirs(&context(0x1100, full, &env), &env),
            [
                r"C:\other",
                r"C:\app",
                r"C:\y2",
                r"C:\y1",
                r"C:\d",
                r"C:\W\S32"
            ]
        );
        assert_eq!(
            dirs(&context(0x900, full, &env), &env),
            [r"C:\other", r"C:\W\S32"]
        );
    }

    #[test]
    fn default_directories_apply_without_flags_after_an_altered_load_directory() {
        let mut env = env();
        env.defaults = DefaultDirectories::Set(LoadFlags::SEARCH_SYSTEM32);
        assert_eq!(dirs(&context(0, "a.dll", &env), &env), [r"C:\W\S32"]);
        assert_eq!(dirs(&context(0, r"C:\o\a.dll", &env), &env), [r"C:\W\S32"]);
        assert_eq!(
            dirs(&context(0x8, r"C:\o\a.dll", &env), &env),
            [r"C:\o", r"C:\W\S32"]
        );
        assert_eq!(dirs(&context(0x200, "a.dll", &env), &env), [r"C:\app"]);
    }

    #[test]
    fn safe_current_directories_alone_keep_the_standard_order() {
        let mut env = env();
        env.defaults = DefaultDirectories::Set(LoadFlags::SAFE_CURRENT_DIRS);
        let standard = dirs(&context(0, "a.dll", &env), &env);
        assert_eq!(
            standard[..4],
            [r"C:\app", r"C:\W\S32", r"C:\W\System", r"C:\W"]
        );
        assert!(!standard.contains(&r"C:\cwd".to_owned()));
        assert!(dirs(&context(0x2, "a.dll", &env), &env).contains(&r"C:\cwd".to_owned()));
    }

    #[test]
    fn unknown_default_directories_search_only_what_windows_lists() {
        let mut env = env();
        env.defaults = DefaultDirectories::Unknown;
        env.user = vec![utf16(r"C:\package")];
        env.listed = Some(utf16(r"C:\app;C:\W\S32;.;;C:\p1"));
        assert_eq!(
            dirs(&context(0, "a.dll", &env), &env),
            [r"C:\app", r"C:\W\S32", r"C:\p1"]
        );
        assert_eq!(
            dirs(&context(0x2, "a.dll", &env), &env),
            [r"C:\app", r"C:\W\S32", ".", r"C:\p1"]
        );
        // Search flags still name their own directories.
        assert_eq!(dirs(&context(0x400, "a.dll", &env), &env), [r"C:\package"]);
        env.listed = None;
        assert_eq!(dirs(&context(0, "a.dll", &env), &env), Vec::<String>::new());
    }

    #[test]
    fn path_kinds() {
        for direct in [
            r"C:\a.dll",
            "C:a.dll",
            r"\a.dll",
            r"\\s\h\a.dll",
            r"\\?\C:\a.dll",
        ] {
            assert!(is_direct(&utf16(direct)), "{direct}");
        }
        for relative in ["a.dll", r"sub\a.dll", r".\a.dll", r"..\a.dll"] {
            assert!(!is_direct(&utf16(relative)), "{relative}");
        }
        assert!(is_fully_qualified(&utf16(r"C:\a.dll")));
        assert!(!is_fully_qualified(&utf16("C:a.dll")));
        assert!(!is_fully_qualified(&utf16(r"\a.dll")));
        for dot in [r".\a", "./a", r"..\a", ".", ".."] {
            assert!(is_dot_relative(&utf16(dot)), "{dot}");
        }
        for other in [".a", "..a", r"a\.\b", r"C:\.\a"] {
            assert!(!is_dot_relative(&utf16(other)), "{other}");
        }
    }
}
