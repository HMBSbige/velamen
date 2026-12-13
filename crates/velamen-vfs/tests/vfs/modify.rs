use velamen_format::attributes;
use velamen_testkit::utf16;
use velamen_vfs::{Error, Modification, Resolution, Verdict};

use crate::common::{decided, in_root, resolution, resolve, vfs};

#[test]
fn package_entries_cannot_be_modified() {
    let vfs = vfs();
    let check = |path: &str, modification: Modification| modification.check(resolve(&vfs, path));
    for modification in [
        Modification::Delete,
        Modification::RenameSource,
        Modification::RenameTarget { replace: true },
        Modification::LinkTarget { replace: true },
        Modification::Replace,
        Modification::SetAttributes,
    ] {
        for path in [
            r"D:\Tools\appsettings.json",
            r"data",
            r"D:\Tools\data\sub\deep.txt",
        ] {
            assert_eq!(
                check(path, modification),
                Err(Error::AccessDenied),
                "{path} {modification:?}"
            );
        }
    }
    for modification in [
        Modification::CreateDirectory,
        Modification::LinkTarget { replace: false },
        Modification::RenameTarget { replace: false },
    ] {
        assert_eq!(
            check(r"D:\Tools\data", modification),
            Err(Error::ObjectNameCollision),
            "{modification:?}"
        );
        assert!(modification.creates());
    }
    for modification in [
        Modification::Delete,
        Modification::RemoveDirectory,
        Modification::RenameSource,
        Modification::Replace,
        Modification::SetAttributes,
        Modification::LinkSource,
    ] {
        assert!(!modification.creates());
    }
    assert_eq!(
        check("ten.bin", Modification::LinkSource),
        Err(Error::NotSupported)
    );
    assert_eq!(
        check("ten.bin", Modification::RemoveDirectory),
        Err(Error::NotADirectory)
    );
    assert_eq!(
        check("data", Modification::RemoveDirectory),
        Err(Error::DirectoryNotEmpty)
    );
    // An empty package directory still cannot change.
    assert_eq!(
        check(r"enum\sub", Modification::RemoveDirectory),
        Err(Error::AccessDenied)
    );
    // A disk path behind a package file is never reached.
    assert_eq!(
        check(r"ten.bin\shadowed.txt", Modification::Delete),
        Err(Error::ObjectPathNotFound)
    );
}

/// NTFS refuses to remove a read-only directory before it looks for entries.
#[test]
fn removal_refuses_read_only_directories_first() {
    let read_only = attributes::ARCHIVE | attributes::READONLY;
    assert_eq!(
        Modification::remove_directory_error(read_only, || unreachable!("asked for entries")),
        Error::AccessDenied
    );
    assert_eq!(
        Modification::remove_directory_error(attributes::HIDDEN | attributes::SYSTEM, || false),
        Error::DirectoryNotEmpty
    );
    assert_eq!(
        Modification::remove_directory_error(attributes::ARCHIVE, || true),
        Error::AccessDenied
    );
}

/// Each call answers for a stream or attribute as for the open it starts with.
#[test]
fn attributes_are_modified_as_by_their_opens() {
    use Error::{
        AccessDenied as Denied, InvalidParameter as Parameter, NotADirectory as NotDir,
        ObjectNameCollision as Collision, ObjectNameInvalid as Invalid,
        ObjectNameNotFound as NotFound,
    };
    let vfs = vfs();
    let modifications = [
        Modification::Delete,
        Modification::RemoveDirectory,
        Modification::RenameSource,
        Modification::SetAttributes,
        Modification::CreateDirectory,
        Modification::RenameTarget { replace: false },
        Modification::CopyTarget { replace: false },
        Modification::LinkTarget { replace: false },
        Modification::LinkSource,
        Modification::Replace,
    ];
    for (path, expected) in [
        (
            "ten.bin:s",
            [
                NotFound, NotDir, NotFound, NotFound, NotDir, Invalid, Denied, Invalid, NotFound,
                NotFound,
            ],
        ),
        (
            "ten.bin::$INDEX_ALLOCATION",
            [
                Denied, NotDir, NotDir, NotDir, Collision, Invalid, Denied, Invalid, NotDir, Denied,
            ],
        ),
        (
            "ten.bin::$BITMAP",
            [
                Denied, NotDir, Denied, Denied, NotDir, Invalid, Denied, Invalid, Denied, Denied,
            ],
        ),
        (
            "data::$DATA",
            [
                Denied, NotDir, Denied, Denied, NotDir, Invalid, Denied, Invalid, Denied, Denied,
            ],
        ),
        (
            "data::$INDEX_ROOT",
            [
                Denied, NotDir, Denied, Denied, NotDir, Invalid, Denied, Invalid, Denied, Denied,
            ],
        ),
        (
            "ten.bin:x:$INDEX_ALLOCATION",
            [
                Parameter, Parameter, Parameter, Parameter, Parameter, Invalid, Parameter, Invalid,
                Parameter, Parameter,
            ],
        ),
    ] {
        for (modification, expected) in modifications.into_iter().zip(expected) {
            assert_eq!(
                modification.check(resolve(&vfs, path)),
                Err(expected),
                "{path} {modification:?}"
            );
        }
    }
}

/// `CopyFileW` onto a read-only file fails with `ERROR_FILE_EXISTS` when it must not replace it
/// and `ERROR_ACCESS_DENIED` otherwise, onto a directory always with `ERROR_ACCESS_DENIED`.
#[test]
fn copies_onto_package_entries_fail_as_onto_read_only_ones() {
    let vfs = vfs();
    let check =
        |path: &str, replace| Modification::CopyTarget { replace }.check(resolve(&vfs, path));
    assert_eq!(check("ten.bin", false), Err(Error::ObjectNameCollision));
    assert_eq!(check("ten.bin", true), Err(Error::AccessDenied));
    for replace in [false, true] {
        assert_eq!(check("data", replace), Err(Error::AccessDenied));
        assert_eq!(check(r"data\sub", replace), Err(Error::AccessDenied));
        assert_eq!(check("ten.bin:new", replace), Err(Error::AccessDenied));
        assert_eq!(
            check(r"ten.bin\new.txt", replace),
            Err(Error::ObjectPathNotFound)
        );
        assert_eq!(check(r"D:\Other\ten.bin", replace), Ok(()));
        // The virtual root is a real directory: Windows refuses the copy itself.
        assert_eq!(check(r"D:\Tools", replace), Ok(()));
    }
}

#[test]
fn everything_outside_the_package_is_left_to_windows() {
    let vfs = vfs();
    let check = |path: &str, modification: Modification| modification.check(resolve(&vfs, path));
    assert_eq!(
        check(r"D:\Tools\logs\app.log", Modification::Delete),
        Ok(())
    );
    // A new name in a package directory is the disk's, which the runtime decides.
    let Resolution::Missed(miss) = resolution(&vfs, r"data\new.txt") else {
        panic!()
    };
    assert!(miss.names_child());
    assert_eq!(
        check(r"D:\Tools\newdir", Modification::CreateDirectory),
        Ok(())
    );
    assert_eq!(check(r"D:\Tools", Modification::SetAttributes), Ok(()));
    assert_eq!(
        check(r"D:\Other\appsettings.json", Modification::Delete),
        Ok(())
    );
}

#[test]
fn short_paths_keep_package_components_long() {
    let vfs = vfs();
    let plan = |path: &str| decided(vfs.short_path(&utf16(path), &in_root()));
    let long = r"D:\Tools\data\主题.json";
    assert_eq!(
        plan(long),
        Verdict::Package(r"D:\Tools\".encode_utf16().count())
    );
    assert_eq!(plan(r"data\sub\deep.txt"), Verdict::Package(0));
    assert_eq!(plan(r"data\sub\..\big.bin"), Verdict::Package(0));
    assert_eq!(plan(r"D:\Tools"), Verdict::PassThrough);
    assert_eq!(plan(r"D:\Tools\logs\x.log"), Verdict::PassThrough);
    assert_eq!(plan(r"ten.bin:s"), Verdict::Fail(Error::ObjectNameNotFound));
}
