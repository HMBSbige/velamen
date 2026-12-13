//! Path verdicts. Error codes for package-owned failures follow what `CreateFileW` and
//! `GetFileAttributesW` return for the same spelling on NTFS (Windows 11 build 26300).

use velamen_testkit::{CurrentDirs, utf16};
use velamen_vfs::{Base, Error, Resolution, Target, Verdict, Vfs};

use crate::common::{decided, describe, long_name, package, resolution, vfs};

#[test]
fn package_entries_win_inside_the_root() {
    let vfs = vfs();
    let cases = [
        (r"D:\Tools\appsettings.json", "file appsettings.json"),
        (r"d:\TOOLS\APPSETTINGS.JSON", "file appsettings.json"),
        (r"D:/Tools/data/主题.json", r"file data\主题.json"),
        (r"D:\Tools\data\sub\..\big.bin", r"file data\big.bin"),
        (r"D:\Tools\data\.\sub\deep.txt", r"file data\sub\deep.txt"),
        (r"D:\Tools\data", r"dir data"),
        (r"D:\Tools\data\", r"dir data"),
        (r"D:\Tools", "root"),
        (r"D:\Tools\", "root"),
        (r"\\?\D:\Tools\data\big.bin", r"file data\big.bin"),
        (r"\\.\D:\Tools\data\big.bin", r"file data\big.bin"),
        (r"//?/D:/Tools/ten.bin", "file ten.bin"),
        (r"appsettings.json", "file appsettings.json"),
        (r"data\sub", r"dir data\sub"),
        (r"\Tools\ten.bin", "file ten.bin"),
        (r"D:\Tools\data\big.bin.", r"file data\big.bin"),
    ];
    for (path, expected) in cases {
        assert_eq!(describe(resolution(&vfs, path)), expected, "{path}");
    }
}

#[test]
fn everything_else_passes_through() {
    let vfs = vfs();
    for path in [
        r"D:\Tools2\appsettings.json",
        r"D:\appsettings.json",
        r"C:\Tools\appsettings.json",
        r"D:\Tools\missing.txt",
        r"D:\Tools\missing\x.txt",
        r"D:\Tools\data\..\..\Tools2\x",
        r"\\server\share\Tools\ten.bin",
        r"\\?\D:\Tools\ten.bin.",
        r"\\?\D:\Tools\\ten.bin",
        r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\Tools\ten.bin",
        r"\\.\pipe\Tools",
        r"NUL",
        r"D:\Tools\missing:stream",
        r"D:\Tools\missing::$DATA",
        "",
    ] {
        assert_eq!(describe(resolution(&vfs, path)), "pass", "{path:?}");
    }
}

/// A name missing in a package directory is the disk's only where that directory is on disk
/// too; elsewhere it fails as `CreateFileW` and `NtQueryAttributesFile` fail in an NTFS directory
/// without the name.
#[test]
fn names_missing_in_package_directories_depend_on_the_disk() {
    let vfs = vfs();
    for (path, expected) in [
        (r"data\missing.txt", "miss data ObjectNameNotFound"),
        (r"data\missing\", "miss data ObjectNameNotFound"),
        (r"data\missing:s", "miss data ObjectNameNotFound"),
        (
            r"data\missing:x:$INDEX_ALLOCATION",
            "miss data ObjectNameNotFound",
        ),
        (r"data\missing::$BITMAP", "miss data ObjectNameNotFound"),
        (r"data\sub\missing.txt", r"miss data\sub ObjectNameNotFound"),
        (r"only\missing\x.txt", "miss only ObjectPathNotFound"),
        (
            r"only\missing::$INDEX_ALLOCATION\x",
            "miss only ObjectPathNotFound",
        ),
        (
            r"only\inner\missing\x\y",
            r"miss only\inner ObjectPathNotFound",
        ),
        (r"only\z*", "miss only ObjectNameInvalid"),
        (r"only\z?\x", "miss only ObjectNameInvalid"),
        (r"only\missing::$DATA\x", "miss only ObjectNameInvalid"),
        (r"only\missing:s\x", "miss only ObjectNameInvalid"),
        (
            r"only\missing:x:$INDEX_ALLOCATION\x",
            "miss only ObjectNameInvalid",
        ),
        (r"only\missing:x:$BOGUS", "miss only ObjectNameInvalid"),
        // A verbatim path keeps `..` for NTFS, which rejects it.
        (
            r"\\?\D:\Tools\data\..\ten.bin",
            "miss data ObjectNameInvalid",
        ),
    ] {
        assert_eq!(describe(resolution(&vfs, path)), expected, "{path}");
    }
    let Resolution::Missed(miss) = resolution(&vfs, r"only\new.txt") else {
        panic!()
    };
    assert!(miss.names_child());
    let Resolution::Missed(miss) = resolution(&vfs, r"only\new\x.txt") else {
        panic!()
    };
    assert!(!miss.names_child());
}

/// The 8.3 names the disk has for entries of the package's directories name those entries, as
/// they name the deployed ones; see `common::long_name`.
#[test]
fn short_names_on_disk_name_package_entries() {
    let vfs = vfs();
    for (path, expected) in [
        (r"D:\Tools\DATA~1\big.bin", r"file data\big.bin"),
        (
            r"D:\Tools\data~1\SUBDIR~1\deep.txt",
            r"file data\sub\deep.txt",
        ),
        (r"D:\Tools\data\SUBDIR~1\", r"dir data\sub"),
        (r"D:\Tools\APPSET~1.JSO", "file appsettings.json"),
        (
            r"D:\Tools\DATA~1\missing.txt",
            "miss data ObjectNameNotFound",
        ),
        (r"D:\Tools\DATA~1\big.bin\x", "fail ObjectPathNotFound"),
        (
            r"D:\Tools\DATA~1::$INDEX_ALLOCATION\ten.bin",
            "miss data ObjectNameNotFound",
        ),
        // The disk names something the package lacks, or nothing.
        (r"D:\Tools\DISKON~1\x.txt", "pass"),
        (r"D:\Tools\NOSUCH~1\x.txt", "pass"),
        (
            r"D:\Tools\data\NOSUCH~1\x.txt",
            "miss data ObjectPathNotFound",
        ),
        // Only names with the `~` Windows writes in them are asked for.
        (r"D:\Tools\DATALONG\big.bin", "pass"),
    ] {
        assert_eq!(describe(resolution(&vfs, path)), expected, "{path}");
    }
    let root = vfs.index().root();
    assert_eq!(
        describe(vfs.resolve_relative(Base::Merged(root), &utf16(r"DATA~1\SUBDIR~1\deep.txt"))),
        r"file data\sub\deep.txt"
    );
}

#[test]
fn relative_paths_follow_the_current_directory() {
    let vfs = vfs();
    let elsewhere = CurrentDirs::process(r"D:\Work");
    assert_eq!(
        describe(vfs.resolve(&utf16("appsettings.json"), &elsewhere)),
        "pass"
    );
    assert_eq!(
        describe(vfs.resolve(&utf16(r"..\Tools\ten.bin"), &elsewhere)),
        "file ten.bin"
    );
    let inside = CurrentDirs::process(r"D:\Tools\data");
    assert_eq!(
        describe(vfs.resolve(&utf16(r"sub\deep.txt"), &inside)),
        r"file data\sub\deep.txt"
    );
    assert_eq!(describe(vfs.resolve(&utf16(".."), &inside)), "root");
}

#[test]
fn package_files_cannot_be_traversed() {
    let vfs = vfs();
    // CreateFileW("file\x") is ERROR_PATH_NOT_FOUND; "file\" is ERROR_DIRECTORY.
    for path in [
        r"D:\Tools\ten.bin\x",
        r"D:\Tools\ten.bin\x\y",
        r"ten.bin\data",
    ] {
        assert_eq!(
            describe(resolution(&vfs, path)),
            "fail ObjectPathNotFound",
            "{path}"
        );
    }
    for path in [r"D:\Tools\ten.bin\", r"D:\Tools\ten.bin::$DATA\"] {
        assert_eq!(
            describe(resolution(&vfs, path)),
            "fail NotADirectory",
            "{path}"
        );
    }
}

#[test]
fn stream_syntax() {
    let vfs = vfs();
    let cases = [
        (r"D:\Tools\ten.bin::$DATA", "file ten.bin"),
        (r"D:\Tools\ten.bin::$data", "file ten.bin"),
        (r"D:\Tools\ten.bin:s", "stream of ten.bin"),
        (r"D:\Tools\ten.bin:s:$DATA", "stream of ten.bin"),
        (r"D:\Tools\data:s", "stream of data"),
        (r"D:\Tools\data::$INDEX_ALLOCATION", "dir data"),
        (r"D:\Tools\data:$I30:$INDEX_ALLOCATION", "dir data"),
        (
            r"D:\Tools\data::$INDEX_ALLOCATION\big.bin",
            r"file data\big.bin",
        ),
        (r"D:\Tools\ten.bin:", "fail ObjectNameInvalid"),
        (r"D:\Tools\ten.bin::", "fail ObjectNameInvalid"),
        (r"D:\Tools\ten.bin:s:", "fail ObjectNameInvalid"),
        (r"D:\Tools\ten.bin:s:$BOGUS", "fail ObjectNameInvalid"),
        (r"D:\Tools\ten.bin:a:b:c", "fail ObjectNameInvalid"),
        (r"D:\Tools\data::$DATA\big.bin", "fail ObjectNameInvalid"),
        (
            r"D:\Tools\ten.bin::$INDEX_ALLOCATION",
            "FileIndex of ten.bin",
        ),
        (
            r"D:\Tools\ten.bin:$I30:$INDEX_ALLOCATION",
            "FileIndex of ten.bin",
        ),
        (r"D:\Tools\ten.bin::$BITMAP", "Optional of ten.bin"),
        (r"D:\Tools\data::$BITMAP", "Optional of data"),
        (r"D:\Tools\data:$I30:$BITMAP", "Optional of data"),
        (r"D:\Tools\ten.bin:x:$EA", "Optional of ten.bin"),
        (r"D:\Tools\data::$INDEX_ROOT", "Protected of data"),
        (r"D:\Tools\ten.bin:x:$INDEX_ROOT", "Protected of ten.bin"),
        (r"D:\Tools\data:x:$INDEX_ALLOCATION", "InvalidIndex of data"),
        (
            r"D:\Tools\ten.bin:x:$INDEX_ALLOCATION",
            "InvalidIndex of ten.bin",
        ),
        (r"D:\Tools\data:x:$BITMAP", "InvalidIndex of data"),
        (r"D:\Tools\data::$DATA", "DirectoryData of data"),
    ];
    for (path, expected) in cases {
        assert_eq!(describe(resolution(&vfs, path)), expected, "{path}");
    }
    // NtQueryAttributesFile on NTFS, Windows 11 build 26300.
    for (path, error) in [
        (r"D:\Tools\data:x:$BITMAP", Error::InvalidParameter),
        (r"D:\Tools\ten.bin:s", Error::ObjectNameNotFound),
        (r"D:\Tools\ten.bin::$BITMAP", Error::ObjectNameNotFound),
        (r"D:\Tools\data::$BITMAP", Error::ObjectNameNotFound),
        (r"D:\Tools\ten.bin::$INDEX_ROOT", Error::AccessDenied),
        (r"D:\Tools\ten.bin::$INDEX_ALLOCATION", Error::NotADirectory),
        (r"D:\Tools\data::$DATA", Error::FileIsADirectory),
    ] {
        assert_eq!(
            decided(vfs.resolve(&utf16(path), &CurrentDirs::process(r"D:\")))
                .and_then(Target::info),
            Verdict::Fail(error),
            "{path}"
        );
    }
}

#[test]
fn relative_opens_follow_nt_rules() {
    let vfs = vfs();
    let root = vfs.index().root();
    let data = root.find(&utf16("data")).unwrap().as_directory().unwrap();
    let only = root.find(&utf16("only")).unwrap().as_directory().unwrap();
    let relative = |base, name: &str| describe(vfs.resolve_relative(base, &utf16(name)));

    assert_eq!(
        relative(Base::Merged(data), r"sub\deep.txt"),
        r"file data\sub\deep.txt"
    );
    assert_eq!(relative(Base::Merged(data), ""), "dir data");
    assert_eq!(relative(Base::Merged(root), ""), "root");
    assert_eq!(relative(Base::Merged(data), "sub\\"), r"dir data\sub");
    assert_eq!(relative(Base::Merged(data), "missing.txt"), "pass");
    assert_eq!(relative(Base::Merged(data), r"missing\x"), "pass");
    assert_eq!(
        relative(Base::Merged(data), r"sub\missing.txt"),
        r"miss data\sub ObjectNameNotFound"
    );
    assert_eq!(relative(Base::Merged(data), ":s"), "pass");
    assert_eq!(
        relative(Base::Merged(data), r"big.bin\x"),
        "fail ObjectPathNotFound"
    );

    // NtCreateFile relative to a real directory handle on NTFS: a missing name is
    // STATUS_OBJECT_NAME_NOT_FOUND, a missing directory STATUS_OBJECT_PATH_NOT_FOUND,
    // `.`, `..` and `/` STATUS_OBJECT_NAME_INVALID, a leading separator
    // STATUS_INVALID_PARAMETER and a file with a trailing one STATUS_NOT_A_DIRECTORY. A name
    // starting with a colon is a stream of the directory itself. Names the package lacks are
    // the disk's once the directory is on disk.
    let cases = [
        ("inner", r"dir only\inner"),
        (r"inner\leaf.txt", r"file only\inner\leaf.txt"),
        (r"inner\leaf.txt::$DATA", r"file only\inner\leaf.txt"),
        ("missing", "miss only ObjectNameNotFound"),
        ("missing\\", "miss only ObjectNameNotFound"),
        (r"missing\x", "miss only ObjectPathNotFound"),
        (r"inner\missing", r"miss only\inner ObjectNameNotFound"),
        (".", "miss only ObjectNameInvalid"),
        ("..", "miss only ObjectNameInvalid"),
        ("x/y", "miss only ObjectNameInvalid"),
        (r"inner\\leaf.txt", r"miss only\inner ObjectNameInvalid"),
        (r"\inner", "fail InvalidParameter"),
        ("inner\\leaf.txt\\", "fail NotADirectory"),
        ("inner:x:", "fail ObjectNameInvalid"),
        ("::$INDEX_ALLOCATION", "dir only"),
        ("::$DATA", "DirectoryData of only"),
        (":s", "stream of only"),
        ("::$BITMAP", "Optional of only"),
        (":x:$INDEX_ALLOCATION", "InvalidIndex of only"),
        (":", "fail ObjectNameInvalid"),
        ("::", "fail ObjectNameInvalid"),
    ];
    for (name, expected) in cases {
        assert_eq!(relative(Base::PackageOnly(only), name), expected, "{name}");
    }
}

/// `NtCreateFile` and `NtQueryAttributesFile` relative to a file handle on NTFS: the empty name
/// is the file, a name starting with a colon one of its streams, and any other a missing path.
#[test]
fn relative_opens_of_a_file_name_its_streams() {
    let vfs = vfs();
    let file = vfs.index().root().find(&utf16("ten.bin")).unwrap();
    let relative = |name: &str| describe(vfs.resolve_relative(Base::File(file), &utf16(name)));
    for (name, expected) in [
        ("", "file ten.bin"),
        ("::$DATA", "file ten.bin"),
        (":s", "stream of ten.bin"),
        (":s:$DATA", "stream of ten.bin"),
        (":$I30", "stream of ten.bin"),
        ("::$INDEX_ALLOCATION", "FileIndex of ten.bin"),
        (":$I30:$INDEX_ALLOCATION", "FileIndex of ten.bin"),
        ("::$BITMAP", "Optional of ten.bin"),
        ("::$INDEX_ROOT", "Protected of ten.bin"),
        (":x:$INDEX_ALLOCATION", "InvalidIndex of ten.bin"),
        (":", "fail ObjectNameInvalid"),
        ("::", "fail ObjectNameInvalid"),
        ("child", "fail ObjectPathNotFound"),
        (r"missing\child", "fail ObjectPathNotFound"),
        (".", "fail ObjectPathNotFound"),
        ("..", "fail ObjectPathNotFound"),
        ("child*", "fail ObjectPathNotFound"),
        ("child\\", "fail ObjectPathNotFound"),
        (r"\child", "fail InvalidParameter"),
    ] {
        assert_eq!(relative(name), expected, "{name:?}");
    }
}

#[test]
fn unc_roots() {
    use velamen_path::{VirtualRoot, full_path};
    let index = *package().index();
    let root = full_path(&utf16(r"\\srv\share\app"), &CurrentDirs::process(r"C:\")).unwrap();
    let root = VirtualRoot::new(root).unwrap();
    let vfs = Vfs::new(index, root, 1, long_name);
    let dirs = CurrentDirs::process(r"C:\");
    for (path, expected) in [
        (r"\\srv\share\app\ten.bin", "file ten.bin"),
        (r"\\SRV\Share\APP\data", "dir data"),
        (r"\\?\UNC\srv\share\app\ten.bin", "file ten.bin"),
        (r"\\.\UNC\srv\share\app\ten.bin", "file ten.bin"),
        (r"\\srv\share\app2\ten.bin", "pass"),
        (r"\\srv\share2\app\ten.bin", "pass"),
    ] {
        assert_eq!(
            describe(vfs.resolve(&utf16(path), &dirs)),
            expected,
            "{path}"
        );
    }
}
