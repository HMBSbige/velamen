//! Directory enumeration. The wildcard expectations were measured with `FindFirstFileExW`
//! and `NtQueryDirectoryFile(FileFullDirectoryInformation)` in an NTFS directory holding
//! the names of `ENUM_NAMES`, a subdirectory `sub`, and `x.` and `a.b.` (which package
//! names cannot end with, so they are left out here), on Windows 11 build 26300. NTFS
//! also matched some names through their 8.3 short names (`*.htm` found `a.html` as
//! `A5FAB~1.HTM`); package entries have no short names, so those matches are excluded.

use velamen_format::{Entry, Lookup, attributes};
use velamen_status::Win32Error;
use velamen_testkit::utf16;
use velamen_vfs::{
    DiskEntry, EntryInfo, Enumeration, Error, Item, ItemName, Resolution, SearchDirectory, Verdict,
    Vfs, View,
};

use crate::common::{ROOT, decided, in_root, vfs};

#[derive(Debug, Clone, PartialEq, Eq)]
struct Disk(Vec<u16>, bool);

impl DiskEntry for Disk {
    fn name(&self) -> &[u16] {
        &self.0
    }

    fn is_directory(&self) -> bool {
        self.1
    }
}

/// A name ending in `\` is a directory.
fn disk(names: &[&str]) -> Vec<Disk> {
    names
        .iter()
        .map(|name| match name.strip_suffix('\\') {
            Some(directory) => Disk(utf16(directory), true),
            None => Disk(utf16(name), false),
        })
        .collect()
}

fn name_of(item: &Item<'_, '_, Disk>) -> String {
    match item {
        Item::Package(item) => match item.name {
            ItemName::Dot => ".".to_owned(),
            ItemName::DotDot => "..".to_owned(),
            ItemName::Entry(name) => name.to_string(),
        },
        Item::Disk(entry) => String::from_utf16_lossy(&entry.0),
    }
}

fn take(enumeration: &mut Enumeration<'_, Disk>, limit: usize) -> Result<Vec<String>, Error> {
    let mut names = Vec::new();
    while names.len() < limit {
        let Some(item) = enumeration.peek() else {
            break;
        };
        names.push(name_of(&item));
        enumeration.advance();
    }
    if names.is_empty() {
        Err(enumeration.exhausted())
    } else {
        Ok(names)
    }
}

fn entry(vfs: &Vfs<'static>, path: &str) -> Entry<'static> {
    let Lookup::Entry(entry) = vfs.index().find(&utf16(path)) else {
        panic!("{path}");
    };
    entry
}

fn find_all(vfs: &Vfs<'static>, path: &str) -> Result<Vec<String>, Win32Error> {
    let search = match decided(vfs.find(&utf16(path), &in_root())) {
        Verdict::Package(search) => search,
        Verdict::Fail(error) => return Err(error.win32()),
        Verdict::PassThrough => panic!("{path} passed through"),
    };
    let mut enumeration = match search.directory {
        SearchDirectory::Directory(entry) => Enumeration::package_only(entry).unwrap(),
        SearchDirectory::Root(directory) => Enumeration::merged(directory),
    };
    if enumeration.begin_with(Some(search.expression), false, View::Merged) {
        enumeration.set_disk(Vec::new());
    }
    let mut names = take(&mut enumeration, usize::MAX).map_err(Error::win32)?;
    assert!(!enumeration.begin_with(None, false, View::Merged));
    assert_eq!(take(&mut enumeration, 1), Err(Error::NoMoreFiles));
    names.sort();
    Ok(names)
}

const ALL: &[&str] = &[
    ".",
    "..",
    "..y",
    ".x",
    "A.TXTX",
    "a",
    "a.html",
    "a.txt",
    "ab",
    "abc.de",
    "abcdefghijkl.txt",
    "b.c.d",
    "noext",
    "sub",
    "x y",
];

const NO_EXTENSION: &[&str] = &[".", "..", "a", "ab", "noext", "sub", "x y"];

const WILDCARDS: &[(&str, &[&str])] = &[
    ("*", ALL),
    ("*.*", ALL),
    ("**", ALL),
    ("*?", ALL),
    ("?*", ALL),
    ("*\"*", ALL),
    ("*. ", ALL),
    ("*.", NO_EXTENSION),
    ("*..", NO_EXTENSION),
    ("* .", NO_EXTENSION),
    ("<", NO_EXTENSION),
    ("a*.", &["a", "ab"]),
    ("a.*", &["A.TXTX", "a", "a.html", "a.txt"]),
    ("a.", &["a"]),
    ("a..", &["a"]),
    ("a.?", &["a"]),
    ("?", &[".", "..", "a"]),
    (">", &[".", "..", "a"]),
    ("??", &[".", "..", "a", "ab"]),
    ("???", &[".", "..", "a", "ab", "sub", "x y"]),
    ("?.?", &[".", "..", ".x", "a"]),
    (
        "*.?",
        &[
            ".", "..", "..y", ".x", "a", "ab", "b.c.d", "noext", "sub", "x y",
        ],
    ),
    ("a?", &["a", "ab"]),
    ("a???", &["a", "ab"]),
    ("a>", &["a", "ab"]),
    ("a<", &["a", "ab"]),
    ("*.t?t", &["a.txt", "abcdefghijkl.txt"]),
    ("*.TXT", &["a.txt", "abcdefghijkl.txt"]),
    ("*x", &[".x", "A.TXTX"]),
    (".*", &[".", "..", "..y", ".x"]),
    ("..*", &[".", "..", "..y"]),
    ("\"", &[".", ".."]),
    ("*.d", &["b.c.d"]),
    ("b.*", &["b.c.d"]),
    ("b.?.d", &["b.c.d"]),
    ("x*", &["x y"]),
    ("*y", &["..y", "x y"]),
    (
        "?.*",
        &[
            ".", "..", "..y", ".x", "A.TXTX", "a", "a.html", "a.txt", "b.c.d",
        ],
    ),
    (
        "a*",
        &[
            "A.TXTX",
            "a",
            "a.html",
            "a.txt",
            "ab",
            "abc.de",
            "abcdefghijkl.txt",
        ],
    ),
    ("*.html", &["a.html"]),
    ("noext.", &["noext"]),
    ("noext.*", &["noext"]),
    ("noext.?", &["noext"]),
    ("*.x", &[".x"]),
    ("A.TXT", &["a.txt"]),
];

#[test]
fn find_first_file_wildcards() {
    let vfs = vfs();
    for (pattern, expected) in WILDCARDS {
        let path = format!(r"{ROOT}\enum\{pattern}");
        assert_eq!(
            find_all(&vfs, &path),
            Ok(expected.iter().map(|s| (*s).to_owned()).collect()),
            "{pattern}"
        );
    }
    for pattern in ["*.htm", "*.b.", "x ", "x.", "x..", "nothing*"] {
        let path = format!(r"{ROOT}\enum\{pattern}");
        assert_eq!(
            find_all(&vfs, &path),
            Err(Win32Error::FILE_NOT_FOUND),
            "{pattern}"
        );
    }
    for pattern in ["a.txt::$DATA", "a.txt:s"] {
        let path = format!(r"{ROOT}\enum\{pattern}");
        assert_eq!(
            find_all(&vfs, &path),
            Err(Win32Error::INVALID_NAME),
            "{pattern}"
        );
    }
}

#[test]
fn find_first_file_paths() {
    let vfs = vfs();
    let find = |path: &str| find_all(&vfs, path);
    assert_eq!(
        find(r"D:\Tools\enum\sub\*"),
        Ok(vec![".".into(), "..".into()])
    );
    assert_eq!(
        find(r"D:\Tools\enum\sub\..\*.html"),
        Ok(vec!["a.html".into()])
    );
    assert_eq!(find(r"D:\Tools\enum\."), Ok(vec!["enum".into()]));
    assert_eq!(find(r"D:\Tools\enum"), Ok(vec!["enum".into()]));
    assert_eq!(find(r"enum\sub"), Ok(vec!["sub".into()]));
    assert_eq!(find(r"D:\Tools\enum\"), Err(Win32Error::FILE_NOT_FOUND));
    assert_eq!(find(r"D:\Tools\"), Err(Win32Error::FILE_NOT_FOUND));
    assert_eq!(find(r"D:\Tools\enum\a.txt\*"), Err(Win32Error::DIRECTORY));
    assert_eq!(find(r"D:\Tools\enum\a.txt\"), Err(Win32Error::DIRECTORY));
    assert_eq!(
        find(r"D:\Tools\ten.bin\x\*"),
        Err(Win32Error::PATH_NOT_FOUND)
    );
    for path in [r"D:\Tools", r"D:\*", r"D:\Tools\missing\*", r"C:\Tools\*"] {
        assert!(
            matches!(
                vfs.find(&utf16(path), &in_root()),
                Resolution::Decided(Verdict::PassThrough)
            ),
            "{path}"
        );
    }
    for path in [r"D:\Tools\enum\missing\*", r"D:\Tools\enum\missing\"] {
        let Resolution::Missed(miss) = vfs.find(&utf16(path), &in_root()) else {
            panic!("{path}")
        };
        assert_eq!(miss.error(), Error::ObjectPathNotFound, "{path}");
    }
}

fn package_only(vfs: &Vfs<'static>, path: &str) -> Enumeration<'static, Disk> {
    Enumeration::package_only(entry(vfs, path)).unwrap()
}

fn begin(enumeration: &mut Enumeration<'_, Disk>, filter: Option<&str>, restart: bool) {
    let filter = filter.map(utf16);
    assert!(
        !enumeration
            .begin(filter.as_deref(), restart, View::Merged)
            .unwrap()
    );
}

#[test]
fn native_query_filters_and_restarts() {
    let vfs = vfs();
    // Sequences measured with NtQueryDirectoryFile on one NTFS handle each.
    let mut e = package_only(&vfs, "enum");
    begin(&mut e, Some("zzz*"), false);
    assert_eq!(take(&mut e, 10), Err(Error::NoSuchFile));
    begin(&mut e, None, false);
    assert_eq!(take(&mut e, 10), Err(Error::NoMoreFiles));
    begin(&mut e, Some("a*"), false);
    assert_eq!(take(&mut e, 10), Err(Error::NoMoreFiles));
    begin(&mut e, None, true);
    assert_eq!(take(&mut e, 10), Err(Error::NoMoreFiles));
    begin(&mut e, Some("A*"), true);
    assert_eq!(take(&mut e, 1), Ok(vec!["a".into()]));

    let mut e = package_only(&vfs, "enum");
    begin(&mut e, Some("A.TXT"), false);
    assert_eq!(take(&mut e, 1), Ok(vec!["a.txt".into()]));
    begin(&mut e, None, false);
    assert_eq!(take(&mut e, 1), Err(Error::NoMoreFiles));
    begin(&mut e, Some("B*"), true);
    assert_eq!(take(&mut e, 1), Ok(vec!["b.c.d".into()]));
    begin(&mut e, None, true);
    assert_eq!(take(&mut e, 1), Ok(vec!["b.c.d".into()]));
    begin(&mut e, Some(""), true);
    assert_eq!(take(&mut e, 1), Ok(vec!["b.c.d".into()]));

    let mut e = package_only(&vfs, "enum");
    begin(&mut e, None, false);
    assert_eq!(take(&mut e, 1), Ok(vec![".".into()]));
    begin(&mut e, Some("a*"), false);
    assert_eq!(take(&mut e, 1), Ok(vec!["..".into()]));
    begin(&mut e, Some("a*"), true);
    assert_eq!(take(&mut e, 1), Ok(vec!["a".into()]));

    let mut e = package_only(&vfs, "enum");
    begin(&mut e, Some("??"), false);
    assert_eq!(take(&mut e, 10), Ok(vec![".x".into(), "ab".into()]));

    let mut e = package_only(&vfs, "enum");
    for filter in [".", "..", "*:*", r"a\b", "a|b"] {
        assert_eq!(
            e.begin(Some(&utf16(filter)), false, View::Merged),
            Err(Error::ObjectNameInvalid),
            "{filter}"
        );
    }
    begin(&mut e, Some(""), false);
    assert_eq!(take(&mut e, 100).map(|names| names.len()), Ok(15));
}

#[test]
fn an_item_that_does_not_fit_stays_pending() {
    let vfs = vfs();
    let mut e = package_only(&vfs, r"data\sub");
    begin(&mut e, None, false);
    let first = e.peek().map(|item| name_of(&item));
    assert_eq!(first.as_deref(), Some("."));
    begin(&mut e, None, false);
    assert_eq!(
        take(&mut e, 10),
        Ok(vec![".".into(), "..".into(), "deep.txt".into()])
    );
}

#[test]
fn dot_entries_report_the_directory_and_its_parent() {
    let vfs = vfs();
    let mut e = package_only(&vfs, r"data\sub");
    begin(&mut e, None, false);
    let mut infos = Vec::new();
    while let Some(Item::Package(item)) = e.peek() {
        infos.push(item.info);
        e.advance();
    }
    let sub = EntryInfo::of(&entry(&vfs, r"data\sub"));
    let data = EntryInfo::of(&entry(&vfs, "data"));
    assert_eq!(infos[0], sub);
    assert_eq!(infos[1], data);
    assert!(infos[2].attributes & attributes::READONLY != 0);
}

const DISK_ROOT: [&str; 7] = [
    ".",
    "..",
    "APPSETTINGS.JSON",
    "Velamen.exe",
    "data",
    "logs",
    "TEN.BIN",
];

#[test]
fn merged_listings_shadow_disk_names_and_keep_disk_only_entries() {
    let vfs = vfs();
    let mut e = Enumeration::merged(vfs.index().root());
    assert!(e.begin(None, false, View::Merged).unwrap());
    e.set_disk(disk(&DISK_ROOT));
    let names = take(&mut e, usize::MAX).unwrap();
    assert_eq!(
        names,
        [
            ".",
            "..",
            "appsettings.json",
            "data",
            "enum",
            "libnative.dll",
            "logs",
            "only",
            "ten.bin",
            "Velamen.exe",
        ]
    );
    assert!(!e.begin(None, false, View::Merged).unwrap());
    assert_eq!(take(&mut e, 1), Err(Error::NoMoreFiles));
}

#[test]
fn merged_listings_in_batches_are_stable_and_restartable() {
    let vfs = vfs();
    let mut e = Enumeration::merged(vfs.index().root());
    let mut first_pass = Vec::new();
    let mut restart = false;
    loop {
        if e.begin(None, restart, View::Merged).unwrap() {
            e.set_disk(disk(&DISK_ROOT));
        }
        restart = false;
        match take(&mut e, 3) {
            Ok(batch) => first_pass.extend(batch),
            Err(error) => {
                assert_eq!(error, Error::NoMoreFiles);
                break;
            }
        }
    }
    assert_eq!(first_pass.len(), 10);

    assert!(e.begin(None, true, View::Merged).unwrap());
    e.set_disk(disk(&DISK_ROOT));
    assert_eq!(take(&mut e, usize::MAX).unwrap(), first_pass);

    // With a filter, Windows filters the disk listing and the package applies the same
    // filter to its own entries.
    let mut e = Enumeration::merged(vfs.index().root());
    assert!(
        e.begin(Some(&utf16("*.json")), false, View::Merged)
            .unwrap()
    );
    e.set_disk(disk(&["APPSETTINGS.JSON", "other.json"]));
    assert_eq!(
        take(&mut e, usize::MAX).unwrap(),
        ["appsettings.json", "other.json"]
    );
    let mut e = Enumeration::merged(vfs.index().root());
    assert!(
        e.begin(Some(&utf16("*.none")), false, View::Merged)
            .unwrap()
    );
    e.set_disk(Vec::new());
    assert_eq!(take(&mut e, 1), Err(Error::NoSuchFile));
}

#[test]
fn a_merged_listing_waits_for_its_disk_entries() {
    let vfs = vfs();
    let mut e = Enumeration::merged(vfs.index().root());
    // The caller could not read the real directory and failed its first call.
    assert!(
        e.begin(Some(&utf16("*.none")), false, View::Merged)
            .unwrap()
    );
    // The next call is asked again; it keeps the first filter and is the first query.
    assert!(
        e.begin(Some(&utf16("*.json")), false, View::Merged)
            .unwrap()
    );
    e.set_disk(Vec::new());
    assert_eq!(take(&mut e, 1), Err(Error::NoSuchFile));
    assert!(!e.begin(None, false, View::Merged).unwrap());
    assert_eq!(take(&mut e, 1), Err(Error::NoMoreFiles));

    // The same for a restart, which is no first query.
    assert!(e.begin(Some(&utf16("*.none")), true, View::Merged).unwrap());
    assert!(e.begin(None, false, View::Merged).unwrap());
    e.set_disk(Vec::new());
    assert_eq!(take(&mut e, 1), Err(Error::NoMoreFiles));

    assert!(e.begin(Some(&utf16("*.json")), true, View::Merged).unwrap());
    e.set_disk(Vec::new());
    assert_eq!(take(&mut e, usize::MAX).unwrap(), ["appsettings.json"]);
}

fn layers(enumeration: &mut Enumeration<'_, Disk>) -> Vec<String> {
    let mut names = Vec::new();
    while let Some(item) = enumeration.peek() {
        let layer = if matches!(item, Item::Disk(_)) {
            "disk"
        } else {
            "package"
        };
        names.push(format!("{layer} {}", name_of(&item)));
        enumeration.advance();
    }
    names
}

#[test]
fn a_disk_directory_stands_for_the_package_directory_of_its_name() {
    let vfs = vfs();
    let mut e = merged_data(&vfs, View::Merged, &[".", "..", "BIG.BIN", r"sub\"]);
    assert_eq!(
        layers(&mut e),
        [
            "disk .",
            "disk ..",
            "package big.bin",
            "package empty.txt",
            "disk sub",
            "package 主题.json"
        ]
    );
}

#[test]
fn a_package_only_listing_adopts_the_disk_from_its_next_start() {
    let vfs = vfs();
    let mut e = Enumeration::package_only(entry(&vfs, "data")).unwrap();
    assert!(!e.begin(None, false, View::Merged).unwrap());
    assert_eq!(take(&mut e, 3).unwrap(), [".", "..", "big.bin"]);
    e.adopt_disk();
    assert!(!e.begin(None, false, View::Merged).unwrap());
    assert_eq!(
        take(&mut e, usize::MAX).unwrap(),
        ["empty.txt", "sub", "主题.json"]
    );
    assert!(e.begin(None, true, View::Merged).unwrap());
    e.set_disk(disk(&[".", "..", "new.txt", r"sub\"]));
    assert_eq!(
        layers(&mut e),
        [
            "disk .",
            "disk ..",
            "package big.bin",
            "package empty.txt",
            "disk new.txt",
            "disk sub",
            "package 主题.json"
        ]
    );
}

fn merged_data(vfs: &Vfs<'static>, view: View, names: &[&str]) -> Enumeration<'static, Disk> {
    let mut e = Enumeration::merged(entry(vfs, "data").as_directory().unwrap());
    assert!(e.begin(None, false, view).unwrap());
    e.set_disk(disk(names));
    e
}

#[test]
fn merged_listings_interleave_both_layers_in_name_order() {
    let vfs = vfs();
    // The order NTFS listed these names in, without the package's.
    let mut e = merged_data(
        &vfs,
        View::Merged,
        &[
            ".", "..", "!bang", "-dash", ".hidden", "BIG.BIN", "Cat", "sub", "zeta", "_under",
            "~tilde",
        ],
    );
    assert_eq!(
        take(&mut e, usize::MAX).unwrap(),
        [
            ".",
            "..",
            "!bang",
            "-dash",
            ".hidden",
            "big.bin",
            "Cat",
            "empty.txt",
            "sub",
            "zeta",
            "_under",
            "~tilde",
            "主题.json",
        ]
    );
}

#[test]
fn a_disk_listing_out_of_order_is_merged_in_name_order() {
    let vfs = vfs();
    // As FAT lists, in directory order; the shadowed `SUB` and `BIG.BIN` stay hidden.
    let mut e = merged_data(
        &vfs,
        View::Merged,
        &["zeta", "BIG.BIN", "..", "Cat", ".", "SUB", "!bang"],
    );
    assert_eq!(
        take(&mut e, usize::MAX).unwrap(),
        [
            ".",
            "..",
            "!bang",
            "big.bin",
            "Cat",
            "empty.txt",
            "sub",
            "zeta",
            "主题.json"
        ]
    );
}

#[test]
fn a_disk_entry_matched_by_its_short_name_stays_shadowed() {
    let vfs = vfs();
    // Windows matched the real `big.bin` through an 8.3 name the package entry lacks.
    let mut e = Enumeration::merged(entry(&vfs, "data").as_directory().unwrap());
    assert!(
        e.begin(Some(&utf16("BIG~1.BIN")), false, View::Merged)
            .unwrap()
    );
    e.set_disk(disk(&["big.bin"]));
    assert_eq!(take(&mut e, 10), Err(Error::NoSuchFile));

    assert!(
        e.begin(Some(&utf16("BIG~1.BIN")), true, View::OnDisk)
            .unwrap()
    );
    e.set_disk(disk(&["big.bin"]));
    assert_eq!(take(&mut e, 10), Ok(vec!["big.bin".into()]));
}

#[test]
fn the_on_disk_view_lists_what_is_on_disk() {
    let vfs = vfs();
    let mut e = merged_data(&vfs, View::OnDisk, &[".", "..", "BIG.BIN", "user.log"]);
    assert_eq!(
        take(&mut e, usize::MAX).unwrap(),
        [".", "..", "BIG.BIN", "user.log"]
    );

    let mut e = package_only(&vfs, "enum");
    assert!(!e.begin(None, false, View::OnDisk).unwrap());
    assert_eq!(take(&mut e, 10), Err(Error::NoSuchFile));
    assert!(!e.begin(None, false, View::Merged).unwrap());
    assert_eq!(take(&mut e, 1), Ok(vec![".".into()]));
}

#[test]
fn a_listing_goes_on_after_the_names_either_view_passed() {
    let vfs = vfs();
    let names = [".", "..", "BIG.BIN", "Cat", "user.log"];
    let mut e = merged_data(&vfs, View::OnDisk, &names);
    assert_eq!(take(&mut e, 3).unwrap(), [".", "..", "BIG.BIN"]);
    assert!(!e.begin(None, false, View::Merged).unwrap());
    assert_eq!(
        take(&mut e, usize::MAX).unwrap(),
        ["Cat", "empty.txt", "sub", "user.log", "主题.json"]
    );

    assert!(e.begin(None, true, View::Merged).unwrap());
    e.set_disk(disk(&names));
    assert_eq!(take(&mut e, 4).unwrap(), [".", "..", "big.bin", "Cat"]);
    assert!(!e.begin(None, false, View::OnDisk).unwrap());
    assert_eq!(take(&mut e, usize::MAX).unwrap(), ["user.log"]);
}

#[test]
fn a_disk_listing_read_again_keeps_the_position() {
    let vfs = vfs();
    let mut e = merged_data(&vfs, View::Merged, &[".", "..", "Cat", "user.log"]);
    assert_eq!(take(&mut e, 4).unwrap(), [".", "..", "big.bin", "Cat"]);
    assert!(!e.begin(None, false, View::Merged).unwrap());
    // Read in another class, after `dog` was created.
    e.replace_disk(disk(&[".", "..", "Cat", "dog", "user.log"]));
    assert_eq!(
        take(&mut e, usize::MAX).unwrap(),
        ["dog", "empty.txt", "sub", "user.log", "主题.json"]
    );

    let mut e = merged_data(&vfs, View::Merged, &[".", "..", "Cat"]);
    assert_eq!(take(&mut e, 1).unwrap(), ["."]);
    e.replace_disk(disk(&[".", "..", "Cat"]));
    assert_eq!(
        take(&mut e, usize::MAX).unwrap(),
        ["..", "big.bin", "Cat", "empty.txt", "sub", "主题.json"]
    );
}
