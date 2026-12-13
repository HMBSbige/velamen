//! A temporary directory that `GetTempPath2W` still returns but whose placeholder directory is
//! longer than `MAX_PATH`, in a process that is not long-path aware. The placeholder's path
//! starts with the directory's short path, as the runtime's do: a Toolhelp module snapshot fails
//! once a module's path reaches 256 units.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::ptr;

use velamen_bootstrap::protocol::DIRECTORY_PREFIX;
use velamen_bootstrap::{BootstrapError, FLAG_TEST_SHORT_VIEW};
use velamen_testkit::Scratch;
use velamen_testkit::child::Child;
use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;
use windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW;

use crate::common;

pub(crate) const CASE: &str = "long_temp";
const TEMP_UNITS: usize = 230;

#[test]
fn a_long_temporary_directory_holds_the_placeholder() {
    let scratch = Scratch::new("long-temp");
    common::with_artifacts(Child::new(CASE), &long_directory(&scratch)).run();
}

pub(crate) fn run_in_child() {
    let temp = PathBuf::from(env::var_os("TMP").unwrap());
    let (function, inner) = common::child_artifacts();
    let main = common::main_image_base();

    let failed = common::invoke(
        function,
        &inner,
        "sub\\short.dll",
        FLAG_TEST_SHORT_VIEW,
        main,
    );
    assert_eq!(
        failed.value,
        BootstrapError::FillViewTooSmall.code(),
        "the placeholder must be written and mapped; got {:#x} (win32 {})",
        failed.value,
        failed.last_error
    );
    assert_eq!(
        private_directories(&temp),
        Vec::<PathBuf>::new(),
        "a failed load must remove its placeholder directory"
    );

    let loaded = common::invoke(function, &inner, "sub\\inner_rust.dll", 0, main);
    assert_eq!(
        loaded.value, 0,
        "inner self-check bitmask {:#x} (win32 {})",
        loaded.value, loaded.last_error
    );
    // A mapped placeholder stays until the process exits.
    let directories = private_directories(&temp);
    assert_eq!(directories.len(), 1, "{directories:?}");
    let placeholder = Path::new("sub").join("inner_rust.dll");
    assert!(directories[0].join(&placeholder).is_file());
    // The loader records the spelling it was given, without a `\\?\` prefix.
    let name = directories[0].file_name().unwrap();
    assert_eq!(
        module_file_name(loaded.inner_base),
        short_path(&temp).join(name).join(placeholder)
    );
}

fn short_path(path: &Path) -> PathBuf {
    let long: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut buffer = [0u16; 1024];
    // SAFETY: `long` is NUL-terminated and `buffer` is writable for its length.
    let length = unsafe {
        GetShortPathNameW(
            long.as_ptr(),
            buffer.as_mut_ptr(),
            u32::try_from(buffer.len()).unwrap(),
        )
    };
    let length = usize::try_from(length).unwrap();
    assert!(
        (1..buffer.len()).contains(&length),
        "GetShortPathNameW failed"
    );
    PathBuf::from(OsString::from_wide(&buffer[..length]))
}

fn module_file_name(base: usize) -> PathBuf {
    let mut buffer = [0u16; 1024];
    // SAFETY: `base` is a loaded module and `buffer` is writable for its length.
    let length = unsafe {
        GetModuleFileNameW(
            ptr::with_exposed_provenance_mut(base),
            buffer.as_mut_ptr(),
            u32::try_from(buffer.len()).unwrap(),
        )
    };
    assert!(length > 0, "GetModuleFileNameW failed");
    PathBuf::from(OsString::from_wide(
        &buffer[..usize::try_from(length).unwrap()],
    ))
}

fn long_directory(scratch: &Scratch) -> PathBuf {
    let base = scratch.as_os_str().encode_wide().count();
    let name = TEMP_UNITS
        .checked_sub(base + 1)
        .filter(|units| (1..=255).contains(units))
        .unwrap_or_else(|| panic!("{} leaves no room for one name", scratch.display()));
    let path = scratch.join("d".repeat(name));
    fs::create_dir(&path).unwrap();
    assert_eq!(path.as_os_str().encode_wide().count(), TEMP_UNITS);
    path
}

fn private_directories(temp: &Path) -> Vec<PathBuf> {
    fs::read_dir(temp)
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(DIRECTORY_PREFIX)
        })
        .map(|entry| entry.path())
        .collect()
}
