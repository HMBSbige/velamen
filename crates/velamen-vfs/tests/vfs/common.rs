use std::io::Cursor;
use std::sync::LazyLock;

use velamen_format::{Index, InputEntry, InputKind, Layout, Package, attributes};
use velamen_path::{LogicalPath, VirtualRoot, full_path};
use velamen_testkit::package::{CREATION_TIME, LAST_WRITE_TIME, noise};
use velamen_testkit::{CurrentDirs, utf16};
use velamen_vfs::{
    Attribute, FileObject, Miss, OpenRequest, Opened, Resolution, Target, Verdict, Vfs, creation,
    share,
};

pub(crate) const ROOT: &str = r"D:\Tools";
pub(crate) const SERIAL: u32 = 0x1234_ABCD;

fn input(path: &str, kind: InputKind, extra: u32) -> InputEntry {
    InputEntry {
        path: LogicalPath::new(&utf16(path)).unwrap(),
        kind,
        attributes: extra,
        creation_time: CREATION_TIME,
        last_write_time: LAST_WRITE_TIME,
    }
}

/// Names of the NTFS directory the wildcard expectations were measured in, without
/// `x.` and `a.b.`, which package names cannot end with.
pub(crate) const ENUM_NAMES: [&str; 12] = [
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
    "x y",
];

pub(crate) fn file_data(path: &str) -> Vec<u8> {
    match path {
        "appsettings.json" => br#"{"Theme":"Dark"}"#.to_vec(),
        r"data\big.bin" => noise(200_000, 7),
        r"data\主题.json" => "{\"名称\":\"深色\"}".as_bytes().to_vec(),
        r"data\sub\deep.txt" => b"deep".to_vec(),
        "libnative.dll" => noise(5000, 3),
        "ten.bin" => (1..=10).collect(),
        _ => Vec::new(),
    }
}

fn tree() -> Vec<InputEntry> {
    let file = |path: &str, extra: u32| {
        let size = file_data(path).len() as u64;
        input(
            path,
            InputKind::File {
                size,
                module: false,
                dll_flag_added: false,
            },
            extra,
        )
    };
    let dir = |path: &str| input(path, InputKind::Directory, 0);
    let mut entries = vec![
        file("appsettings.json", attributes::ARCHIVE),
        dir("data"),
        file(r"data\big.bin", 0),
        file(r"data\empty.txt", 0),
        dir(r"data\sub"),
        file(r"data\sub\deep.txt", attributes::HIDDEN),
        file(r"data\主题.json", 0),
        dir("enum"),
        dir(r"enum\sub"),
        input(
            "libnative.dll",
            InputKind::File {
                size: 5000,
                module: true,
                dll_flag_added: false,
            },
            0,
        ),
        dir("only"),
        dir(r"only\inner"),
        file(
            r"only\inner\leaf.txt",
            attributes::ARCHIVE | attributes::NOT_CONTENT_INDEXED,
        ),
        file("ten.bin", 0),
    ];
    entries.extend(
        ENUM_NAMES
            .iter()
            .map(|name| file(&format!(r"enum\{name}"), 0)),
    );
    entries
}

fn write_tree(data: fn(&str) -> Vec<u8>) -> Vec<u8> {
    let inputs = tree();
    let layout = Layout::new(&inputs).unwrap();
    let mut out = Cursor::new(Vec::new());
    layout
        .write(&mut out, |i| {
            let path = String::from_utf16(inputs[i].path.as_units()).unwrap();
            Ok(Cursor::new(data(&path)))
        })
        .unwrap();
    out.into_inner()
}

pub(crate) static PACKAGE: LazyLock<Vec<u8>> = LazyLock::new(|| write_tree(file_data));

pub(crate) static TWIN: LazyLock<Vec<u8>> =
    LazyLock::new(|| write_tree(|path| file_data(path).iter().map(|byte| !byte).collect()));

pub(crate) fn package() -> Package<'static> {
    Package::parse(&PACKAGE).unwrap()
}

fn view(bytes: &'static [u8]) -> Vfs<'static> {
    let index: Index<'static> = *Package::parse(bytes).unwrap().index();
    let root = full_path(&utf16(ROOT), &CurrentDirs::process(ROOT)).unwrap();
    Vfs::new(index, VirtualRoot::new(root).unwrap(), SERIAL, long_name)
}

/// The disk below [`ROOT`]: the 8.3 names of some package entries, one written without a `~`,
/// and of a directory only the disk has.
pub(crate) fn long_name(directory: &[u16], short: &[u16]) -> Option<Vec<u16>> {
    let directory = String::from_utf16(directory).unwrap();
    let short = String::from_utf16(short).unwrap().to_uppercase();
    let long = match (directory.as_str(), short.as_str()) {
        (r"\\?\D:\Tools", "DATA~1" | "DATALONG") => "data",
        (r"\\?\D:\Tools", "APPSET~1.JSO") => "appsettings.json",
        (r"\\?\D:\Tools", "DISKON~1") => "disk-only",
        (r"\\?\D:\Tools\data", "SUBDIR~1") => "sub",
        _ => return None,
    };
    Some(utf16(long))
}

pub(crate) fn vfs() -> Vfs<'static> {
    view(&PACKAGE)
}

pub(crate) fn twin_vfs() -> Vfs<'static> {
    view(&TWIN)
}

pub(crate) fn in_root() -> CurrentDirs {
    CurrentDirs::process(ROOT)
}

pub(crate) fn resolution(vfs: &Vfs<'static>, path: &str) -> Resolution<'static, Target<'static>> {
    vfs.resolve(&utf16(path), &in_root())
}

pub(crate) fn resolve(vfs: &Vfs<'static>, path: &str) -> Verdict<Target<'static>> {
    decided(resolution(vfs, path))
}

pub(crate) fn open<'v>(vfs: &'v Vfs<'static>, path: &str, desired: u32) -> FileObject<'v> {
    open_with(vfs, path, desired, 0)
}

/// Opens a package file as `CreateFileW` with `OPEN_EXISTING` and read and delete sharing.
pub(crate) fn open_with<'v>(
    vfs: &'v Vfs<'static>,
    path: &str,
    desired: u32,
    flags_and_attributes: u32,
) -> FileObject<'v> {
    let request = OpenRequest::from_create_file(
        desired,
        share::READ | share::DELETE,
        creation::OPEN_EXISTING,
        flags_and_attributes,
    )
    .unwrap();
    let Verdict::Package(target) = resolve(vfs, path) else {
        panic!("{path}");
    };
    match vfs.open(target, &request).unwrap() {
        Opened::File(file) => file,
        _ => panic!("{path} is not a file"),
    }
}

pub(crate) fn decided<T>(resolution: Resolution<'_, T>) -> Verdict<T> {
    match resolution {
        Resolution::Decided(verdict) => verdict,
        Resolution::Missed(miss) => panic!("{}", describe_miss(&miss)),
    }
}

fn describe_miss(miss: &Miss<'_>) -> String {
    format!(
        "miss {} {:?}",
        String::from_utf16_lossy(&miss.directory().path()),
        miss.error()
    )
}

pub(crate) fn describe(resolution: Resolution<'_, Target<'_>>) -> String {
    let verdict = match resolution {
        Resolution::Decided(verdict) => verdict,
        Resolution::Missed(miss) => return describe_miss(&miss),
    };
    match verdict {
        Verdict::Package(Target::Root(_)) => "root".to_owned(),
        Verdict::Package(Target::File(entry)) => {
            format!("file {}", String::from_utf16_lossy(&entry.path()))
        }
        Verdict::Package(Target::Directory(entry)) => {
            format!("dir {}", String::from_utf16_lossy(&entry.path()))
        }
        Verdict::Package(Target::Attribute(entry, Attribute::Stream)) => {
            format!("stream of {}", String::from_utf16_lossy(&entry.path()))
        }
        Verdict::Package(Target::Attribute(entry, attribute)) => {
            format!(
                "{attribute:?} of {}",
                String::from_utf16_lossy(&entry.path())
            )
        }
        Verdict::PassThrough => "pass".to_owned(),
        Verdict::Fail(error) => format!("fail {error:?}"),
    }
}

pub(crate) fn bytes(range: std::ops::Range<u64>) -> &'static [u8] {
    let start = usize::try_from(range.start).unwrap();
    let end = usize::try_from(range.end).unwrap();
    &PACKAGE[start..end]
}
