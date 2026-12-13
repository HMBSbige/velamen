//! Expected values measured with `GetFullPathNameW` and `RtlDosPathNameToNtPathName_U` on
//! Windows 11 build 26300.

use std::borrow::Cow;
use std::error::Error;

use velamen_path::{
    CurrentDirectories, FullPath, MAX_PATH_UNITS, Namespace, PathError, Placement, RootError,
    VirtualRoot, full_path, join,
};
use velamen_testkit::utf16;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

struct Dirs {
    process: Vec<u16>,
    drives: Vec<(u16, Vec<u16>)>,
}

impl Dirs {
    fn new(process: &str) -> Self {
        Self {
            process: utf16(process),
            drives: Vec::new(),
        }
    }

    fn with_drive(mut self, drive: u8, dir: &str) -> Self {
        self.drives.push((drive.into(), utf16(dir)));
        self
    }
}

impl CurrentDirectories for Dirs {
    fn process(&self) -> &[u16] {
        &self.process
    }

    fn drive(&self, drive: u16) -> Option<Cow<'_, [u16]>> {
        self.drives
            .iter()
            .find(|(d, _)| *d == drive)
            .map(|(_, dir)| Cow::Borrowed(dir.as_slice()))
    }
}

fn resolve(dirs: &Dirs, path: &str) -> Result<FullPath, PathError> {
    full_path(&utf16(path), dirs)
}

fn text(path: &FullPath) -> String {
    String::from_utf16_lossy(path.as_units())
}

fn assert_resolves(dirs: &Dirs, cases: &[(&str, &str, Namespace)]) -> TestResult {
    for &(input, expected, namespace) in cases {
        let resolved = resolve(dirs, input)?;
        assert_eq!(text(&resolved), expected, "{input}");
        assert_eq!(resolved.namespace(), namespace, "{input}");
    }
    Ok(())
}

#[test]
fn drive_paths_collapse_separators_dots_and_trailing_characters() -> TestResult {
    let drive = Namespace::Drive;
    assert_resolves(
        &Dirs::new(r"C:\Windows"),
        &[
            (r"C:\a\b\..\c", r"C:\a\c", drive),
            (r"C:\a\.\b", r"C:\a\b", drive),
            (r"C:\..\..\x", r"C:\x", drive),
            (r"C:/a//b\\c", r"C:\a\b\c", drive),
            (r"C:\\\x", r"C:\x", drive),
            (r"C:\a.\b", r"C:\a\b", drive),
            (r"C:\a..\b", r"C:\a..\b", drive),
            (r"C:\...\b", r"C:\...\b", drive),
            (r"C:\a.b.\c", r"C:\a.b\c", drive),
            (r"C:\a .\c", r"C:\a \c", drive),
            (r"C:\a. .\c", r"C:\a. \c", drive),
            (r"C:\a \b", r"C:\a \b", drive),
            (r"C:\a\ \b", r"C:\a\ \b", drive),
            (r"C:\a\b. .", r"C:\a\b", drive),
            (r"C:\a\b. ", r"C:\a\b", drive),
            (r"C:\a\b\\", r"C:\a\b\", drive),
            (r"C:\a\b\.", r"C:\a\b", drive),
            (r"C:\a\b\..", r"C:\a", drive),
            (r"C:\a\b\..\", r"C:\a\", drive),
            (r"C:\a\b\..\.", r"C:\a", drive),
            (r"C:\a\b\ ", r"C:\a\b\", drive),
            (r"C:\a\b\. ", r"C:\a\b\", drive),
            (r"C:\a\b\.. ", r"C:\a\b\", drive),
            (r"C:\x\....", r"C:\x\", drive),
            (r"C:\x..\", r"C:\x..\", drive),
            (r"C:\x.\", r"C:\x\", drive),
            (r"C:\x \", r"C:\x \", drive),
            // Trailing dots and spaces are trimmed after `..` and `.` are applied.
            (r"C:\a \.", r"C:\a", drive),
            (r"C:\a..\b\..", r"C:\a", drive),
            (r"C:\x\...\y\..", r"C:\x\", drive),
            (r"C:\x. \..", r"C:\", drive),
            // Only ASCII dots and spaces are trimmed.
            ("C:\\a\u{3000}.", "C:\\a\u{3000}", drive),
            ("C:\\a\t.", "C:\\a\t", drive),
        ],
    )
}

#[test]
fn relative_forms_use_the_current_directories() -> TestResult {
    let drive = Namespace::Drive;
    assert_resolves(
        &Dirs::new(r"C:\Windows"),
        &[
            (r"foo\bar", r"C:\Windows\foo\bar", drive),
            (".", r"C:\Windows", drive),
            ("..", r"C:\", drive),
            (r"..\..\..\x", r"C:\x", drive),
            (r"\foo", r"C:\foo", drive),
            ("/", r"C:\", drive),
            ("C:foo", r"C:\Windows\foo", drive),
            ("c:foo", r"C:\Windows\foo", drive),
            ("C:", r"C:\Windows", drive),
            ("D:foo", r"D:\foo", drive),
            ("d:foo", r"D:\foo", drive),
            ("D:", r"D:\", drive),
            (r"D:..\..\x", r"D:\x", drive),
            (r"\??\", r"C:\??\", drive),
        ],
    )?;
    assert_resolves(
        &Dirs::new(r"C:\Windows\"),
        &[
            ("foo", r"C:\Windows\foo", drive),
            (r"\foo", r"C:\foo", drive),
            ("C:", r"C:\Windows", drive),
            (". ", r"C:\Windows\", drive),
        ],
    )?;
    assert_eq!(
        resolve(&Dirs::new(r"C:\Windows"), "  "),
        Err(PathError::Blank)
    );
    // Windows keeps a UNC current directory with a trailing separator, so climbing to the share
    // leaves `\\server\share\`.
    assert_resolves(
        &Dirs::new(r"\\localhost\C$\Windows").with_drive(b'C', r"C:\Users"),
        &[
            ("foo", r"\\localhost\C$\Windows\foo", Namespace::Unc),
            (r"a\..", r"\\localhost\C$\Windows", Namespace::Unc),
            (r"..\..", r"\\localhost\C$\", Namespace::Unc),
            (r"x\\..\\..\a\..", r"\\localhost\C$\", Namespace::Unc),
            (r"foo\..\..\..\x", r"\\localhost\C$\x", Namespace::Unc),
            (r"\foo", r"\\localhost\C$\foo", Namespace::Unc),
            ("C:foo", r"C:\Users\foo", drive),
            (r"C:..\..\..", r"C:\", drive),
            ("D:foo", r"D:\foo", drive),
        ],
    )?;
    assert_resolves(
        &Dirs::new(r"\\localhost\C$"),
        &[
            (".", r"\\localhost\C$\", Namespace::Unc),
            ("..", r"\\localhost\C$\", Namespace::Unc),
        ],
    )?;
    // A drive directory on another drive is not used, as Windows finds it missing.
    let wrong_drive = Dirs::new(r"\\localhost\C$").with_drive(b'C', r"E:\x");
    assert_eq!(text(&resolve(&wrong_drive, "C:foo")?), r"C:\foo");
    Ok(())
}

#[test]
fn verbatim_current_directory_resolves_relative_paths() -> TestResult {
    let dirs = Dirs::new(r"\\?\C:\Windows");
    let resolved = resolve(&dirs, "foo.")?;
    assert_eq!(text(&resolved), r"\\?\C:\Windows\foo");
    assert_eq!(resolved.namespace(), Namespace::Drive);
    let above = resolve(&dirs, r"..\..\..\..\..\x")?;
    assert_eq!(text(&above), r"\\?\x");
    assert_eq!(above.namespace(), Namespace::Device);
    assert_eq!(text(&resolve(&dirs, "C:foo")?), r"C:\foo");
    for path in [r"\foo", "/"] {
        assert_eq!(
            resolve(&dirs, path),
            Err(PathError::UnsupportedCurrentDirectory),
            "{path}"
        );
    }
    assert_eq!(
        resolve(&Dirs::new(r"\\.\C:\Windows"), "foo"),
        Err(PathError::UnsupportedCurrentDirectory)
    );
    assert_eq!(
        resolve(&Dirs::new("relative"), "foo"),
        Err(PathError::InvalidCurrentDirectory)
    );
    Ok(())
}

#[test]
fn unc_paths_keep_their_root() -> TestResult {
    let unc = Namespace::Unc;
    assert_resolves(
        &Dirs::new(r"C:\Windows"),
        &[
            (r"\\srv\share\a\..\..\b", r"\\srv\share\b", unc),
            (r"\\srv\share", r"\\srv\share", unc),
            (r"\\srv\share\", r"\\srv\share\", unc),
            (r"\\srv\share\..", r"\\srv\share", unc),
            (r"\\srv\sh\x.\..", r"\\srv\sh", unc),
            (r"\\srv\sh\.", r"\\srv\sh", unc),
            (r"\\srv", r"\\srv", unc),
            (r"\\srv\", r"\\srv\", unc),
            ("//srv/share/x", r"\\srv\share\x", unc),
            (r"\\srv\sh\\x", r"\\srv\sh\x", unc),
            (r"\\a\b\c\..\..\..\d", r"\\a\b\d", unc),
            // Separators and dots inside the root are not collapsed...
            (r"\\srv.\share.\x", r"\\srv.\share.\x", unc),
            (r"\\srv\..\x", r"\\srv\..\x", unc),
            (r"\\srv\.\sh\x", r"\\srv\.\sh\x", unc),
            (r"\\..\share\x", r"\\..\share\x", unc),
            // ...but a separator right after the server leaves the share empty.
            (r"\\srv\\share\..\x", r"\\srv\x", unc),
            (r"\\srv\\\share\x", r"\\srv\share\x", unc),
            (r"\\\srv\share\..\..\x", r"\\\srv\x", unc),
            (r"\\\\x", r"\\\x", unc),
            // Trailing dots and spaces are trimmed from the root as well.
            (r"\\srv\sh.", r"\\srv\sh", unc),
            (r"\\srv\sh \..", r"\\srv\sh", unc),
            (r"\\srv\..", r"\\srv\", unc),
            (r"\\srv\...", r"\\srv\", unc),
            (r"\\a..", r"\\a", unc),
            (r"\\..", r"\\", unc),
            (r"\\srv\sh.\", r"\\srv\sh.\", unc),
        ],
    )
}

#[test]
fn device_and_pipe_paths() -> TestResult {
    let device = Namespace::Device;
    assert_resolves(
        &Dirs::new(r"C:\Windows"),
        &[
            (r"\\.\C:\a\..\..\x", r"\\.\x", device),
            (r"\\.", r"\\.\", device),
            (r"\\?", r"\\?\", device),
            (r"\\.\\x", r"\\.\x", device),
            (r"\\.\x.\y", r"\\.\x\y", device),
            (r"\\.\x. ", r"\\.\x", device),
            (r"\\.\x \..", r"\\.\", device),
            (r"\\.\UNC\srv\share\a\..\..\..", r"\\.\UNC", device),
            (r"\\.\COM1", r"\\.\COM1", device),
            (r"\\.\PhysicalDrive0", r"\\.\PhysicalDrive0", device),
            (
                r"\\.\GLOBALROOT\Device\X",
                r"\\.\GLOBALROOT\Device\X",
                device,
            ),
            (
                r"\\.\Volume{12345678-1234-1234-1234-123456789abc}\x",
                r"\\.\Volume{12345678-1234-1234-1234-123456789abc}\x",
                device,
            ),
            (r"\\.\pipe\foo", r"\\.\pipe\foo", Namespace::NamedPipe),
            (r"\\.\PIPE\a\..\b", r"\\.\PIPE\b", Namespace::NamedPipe),
        ],
    )
}

// `RtlDosPathNameToNtPathName_U` turns each into `\??\` plus what follows the expected prefix.
#[test]
fn device_spellings_of_drive_paths_are_collapsed_then_classified() -> TestResult {
    let drive = Namespace::Drive;
    let device = Namespace::Device;
    assert_resolves(
        &Dirs::new(r"C:\Windows"),
        &[
            (r"\\.\C:\a\..\b", r"\\.\C:\b", drive),
            (r"\\.\c:\a", r"\\.\c:\a", drive),
            (r"\\.\C:\", r"\\.\C:\", drive),
            (r"\\.\C:\ ", r"\\.\C:\", drive),
            (r"\\.\C:\x.", r"\\.\C:\x", drive),
            (r"\\.\C:\x. .", r"\\.\C:\x", drive),
            (r"\\.\C:.\x", r"\\.\C:\x", drive),
            (r"\\.\C:\x\..\", r"\\.\C:\", drive),
            (r"\\.\C:\..\D:\x", r"\\.\D:\x", drive),
            (r"\\.\C:/x", r"\\.\C:\x", drive),
            ("//./C:/x", r"\\.\C:\x", drive),
            (r"\/.\C:\x", r"\\.\C:\x", drive),
            (r"\\.\\C:\x", r"\\.\C:\x", drive),
            (r"\\.\.\C:\x", r"\\.\C:\x", drive),
            ("//?/C:/x/../y", r"\\?\C:\y", drive),
            (r"\\?/C:\x", r"\\?\C:\x", drive),
            (r"/\?\C:\x", r"\\?\C:\x", drive),
            // DOS device names are not looked up in device paths.
            (r"\\.\C:\x\NUL", r"\\.\C:\x\NUL", drive),
            (r"\\.\C:\x\CON", r"\\.\C:\x\CON", drive),
            ("//?/C:/x/NUL", r"\\?\C:\x\NUL", drive),
            // As in `1:\x`, any code unit before the colon is a drive.
            (r"\\.\1:\x", r"\\.\1:\x", drive),
            // Without a separator after the colon the path names the volume; `..` can climb out
            // of the drive because the root is `\\.\`.
            (r"\\.\C:", r"\\.\C:", device),
            (r"\\.\C:\x\..", r"\\.\C:", device),
            ("//?/C:/x/..", r"\\?\C:", device),
            (r"\\.\C:\..", r"\\.\", device),
            (r"\\.\C:x", r"\\.\C:x", device),
            (r"\\.\CC:\x", r"\\.\CC:\x", device),
            (r"\\.\C: \x", r"\\.\C: \x", device),
        ],
    )?;
    let path = resolve(&Dirs::new(r"C:\"), r"//./d:/x/")?;
    assert_eq!(String::from_utf16_lossy(path.root()), r"\\.\d:\");
    assert_eq!(path.drive(), Some(u16::from(b'd')));
    assert_eq!(strings(path.components()), ["x"]);
    assert!(path.has_trailing_separator());
    Ok(())
}

#[test]
fn device_spellings_of_unc_paths_are_collapsed_then_classified() -> TestResult {
    let unc = Namespace::Unc;
    assert_resolves(
        &Dirs::new(r"C:\Windows"),
        &[
            (r"\\.\UNC\srv\share\x", r"\\.\UNC\srv\share\x", unc),
            ("//?/UNC/srv/share/x", r"\\?\UNC\srv\share\x", unc),
            (r"\\.\unc\srv\share\x", r"\\.\unc\srv\share\x", unc),
            (r"\\.\UNC\srv\\share\x", r"\\.\UNC\srv\share\x", unc),
            (r"\\.\UNC\srv\share\..\..\x", r"\\.\UNC\x", unc),
        ],
    )?;
    let path = resolve(&Dirs::new(r"C:\"), r"\\.\UNC\srv\share\a\b")?;
    assert_eq!(String::from_utf16_lossy(path.root()), r"\\.\UNC\srv\share");
    assert_eq!(strings(path.components()), ["a", "b"]);
    Ok(())
}

#[test]
fn unc_share_names() -> TestResult {
    let dirs = Dirs::new(r"C:\");
    for (path, server, share) in [
        (r"\\srv\share\a", "srv", "share"),
        (r"\\srv\share", "srv", "share"),
        (r"\\srv", "srv", ""),
        (r"\\srv\", "srv", ""),
        (r"\\srv\\x", "srv", ""),
        (r"\\?\UNC\srv\share\a", "srv", "share"),
        (r"\??\UNC\srv\share", "srv", "share"),
        (r"\\.\UNC\srv\share\a", "srv", "share"),
        (r"\\.\UNC\x", "x", ""),
    ] {
        let resolved = resolve(&dirs, path)?;
        let (s, h) = resolved.unc_share().ok_or(path)?;
        assert_eq!(
            (String::from_utf16_lossy(s), String::from_utf16_lossy(h)),
            (server.to_owned(), share.to_owned()),
            "{path}"
        );
    }
    let base = resolve(&Dirs::new(r"\\localhost\C$\Windows"), r"..\..")?;
    assert_eq!(String::from_utf16_lossy(base.root()), r"\\localhost\C$\");
    assert_eq!(
        base.unc_share(),
        Some((utf16("localhost").as_slice(), utf16("C$").as_slice()))
    );
    assert_eq!(resolve(&dirs, r"C:\x")?.unc_share(), None);
    assert_eq!(resolve(&dirs, r"\\.\pipe\x")?.unc_share(), None);
    Ok(())
}

#[test]
fn verbatim_paths_are_kept_as_written() -> TestResult {
    let dirs = Dirs::new(r"C:\Windows");
    let cases = [
        (r"\\?\C:\a\..\b", Namespace::Drive),
        (r"\\?\C:/a", Namespace::Device),
        (r"\\?\c:\a\\b\", Namespace::Drive),
        (r"\??\C:\a\..\b", Namespace::Drive),
        (r"\??\C:", Namespace::Device),
        (r"\\?\C:", Namespace::Device),
        (r"\\?\\x", Namespace::Device),
        (r"\\?\UNC\srv\share\a", Namespace::Unc),
        (r"\\?\pipe\foo", Namespace::NamedPipe),
        (
            r"\\?\Volume{12345678-1234-1234-1234-123456789abc}\x",
            Namespace::Device,
        ),
        (r"\\?\", Namespace::Device),
        (r"\\?\C:\x\CON", Namespace::Drive),
    ];
    for (input, namespace) in cases {
        let resolved = resolve(&dirs, input)?;
        assert_eq!(text(&resolved), input);
        assert_eq!(resolved.namespace(), namespace, "{input}");
        // Win32 file APIs take them as written, too.
        assert_eq!(
            resolved.to_extended_length(),
            resolved.as_units(),
            "{input}"
        );
    }
    let unc = resolve(&dirs, r"\\?\UNC\srv\share\a")?;
    assert_eq!(String::from_utf16_lossy(unc.root()), r"\\?\UNC\srv\share");
    Ok(())
}

#[test]
fn dos_device_names_follow_windows_11() -> TestResult {
    let dirs = Dirs::new(r"C:\Windows");
    for (input, expected) in [
        ("CON", r"\\.\CON"),
        ("con", r"\\.\con"),
        ("NUL.", r"\\.\NUL"),
        ("CON. :", r"\\.\CON"),
        ("COM¹", r"\\.\COM¹"),
        ("CONOUT$", r"\\.\CONOUT$"),
        (r"C:\x\NUL", r"\\.\NUL"),
        (r"C:\x\nul.", r"\\.\nul"),
        (r"C:\x\NUL::", r"\\.\NUL"),
        (r"x\y\NUL", r"\\.\NUL"),
        (r"..\NUL", r"\\.\NUL"),
        ("C:NUL", r"\\.\NUL"),
        (r"C:\x\nul\..\NUL", r"\\.\NUL"),
    ] {
        let resolved = resolve(&dirs, input)?;
        assert_eq!(text(&resolved), expected, "{input}");
        assert_eq!(resolved.namespace(), Namespace::Device, "{input}");
    }
    for (input, expected) in [
        (r"C:\x\CON", r"C:\x\CON"),
        (r"C:\x\con.txt", r"C:\x\con.txt"),
        (r"C:\x\CON.", r"C:\x\CON"),
        (r"C:\x\nul.txt", r"C:\x\nul.txt"),
        (r"C:\x\NUL\", r"C:\x\NUL\"),
        (r"C:\x\NUL\.", r"C:\x\NUL"),
        (r"C:\x\NUL:x", r"C:\x\NUL:x"),
        ("C:CON", r"C:\Windows\CON"),
        ("CON.txt", r"C:\Windows\CON.txt"),
        ("COM0", r"C:\Windows\COM0"),
        (r"x\CON", r"C:\Windows\x\CON"),
    ] {
        assert_eq!(text(&resolve(&dirs, input)?), expected, "{input}");
    }
    assert_eq!(resolve(&dirs, r"\\srv\sh\NUL")?.namespace(), Namespace::Unc);
    Ok(())
}

#[test]
fn keeps_non_bmp_and_unpaired_surrogates() -> TestResult {
    let dirs = Dirs::new(r"C:\Windows");
    for tail in [utf16("😀"), vec![0xD800, 0x79], vec![0xDC00]] {
        let path = [utf16(r"C:\x\"), tail].concat();
        assert_eq!(full_path(&path, &dirs)?.as_units(), path.as_slice());
    }
    Ok(())
}

#[test]
fn rejects_invalid_input() -> TestResult {
    let dirs = Dirs::new(r"C:\Windows");
    assert_eq!(full_path(&[], &dirs), Err(PathError::Empty));
    assert_eq!(resolve(&dirs, "C:\\a\0b"), Err(PathError::EmbeddedNul));

    let longest = [utf16(r"C:\"), vec![0x61; MAX_PATH_UNITS - 3]].concat();
    assert_eq!(full_path(&longest, &dirs)?.as_units().len(), MAX_PATH_UNITS);
    let too_long = [longest, utf16("a")].concat();
    assert_eq!(full_path(&too_long, &dirs), Err(PathError::TooLong));
    // Short enough as input, too long once joined with the current directory.
    let relative = vec![0x61; MAX_PATH_UNITS - 5];
    assert_eq!(full_path(&relative, &dirs), Err(PathError::TooLong));
    Ok(())
}

fn strings<'a>(components: impl Iterator<Item = &'a [u16]>) -> Vec<String> {
    components.map(String::from_utf16_lossy).collect()
}

#[test]
fn components_parent_and_trailing_separator() -> TestResult {
    let dirs = Dirs::new(r"C:\Windows");
    let path = resolve(&dirs, r"C:\a\b\")?;
    assert!(path.has_trailing_separator());
    assert_eq!(strings(path.components()), ["a", "b"]);
    assert_eq!(path.drive(), Some(u16::from(b'C')));
    let parent = path.parent().ok_or("no parent")?;
    assert_eq!(text(&parent), r"C:\a");
    let root = parent.parent().ok_or("no parent")?;
    assert_eq!(text(&root), r"C:\");
    assert_eq!(root.parent(), None);
    assert_eq!(root.components().count(), 0);

    let unc = resolve(&dirs, r"\\srv\share\a")?;
    assert_eq!(text(&unc.parent().ok_or("no parent")?), r"\\srv\share");
    assert_eq!(unc.drive(), None);

    let verbatim = resolve(&dirs, r"\\?\C:\a\\b")?;
    assert_eq!(strings(verbatim.components()), ["a", "", "b"]);
    assert_eq!(verbatim.drive(), Some(u16::from(b'C')));
    assert_eq!(text(&verbatim.parent().ok_or("no parent")?), r"\\?\C:\a\");
    Ok(())
}

#[test]
fn extended_length_forms_prefix_only_drive_and_unc_paths() -> TestResult {
    let dirs = Dirs::new(r"C:\Windows");
    for (input, expected) in [
        (r"C:\a\b", r"\\?\C:\a\b"),
        (r"\\srv\share\a", r"\\?\UNC\srv\share\a"),
        (r"\\?\C:\a", r"\\?\C:\a"),
        (r"\\?\UNC\srv\share", r"\\?\UNC\srv\share"),
        (r"\\.\C:\a", r"\\.\C:\a"),
        (r"//?/C:/a", r"\\?\C:\a"),
        (r"\\.\pipe\name", r"\\.\pipe\name"),
        ("NUL", r"\\.\NUL"),
    ] {
        let extended = resolve(&dirs, input)?.to_extended_length();
        assert_eq!(String::from_utf16(&extended)?, expected, "{input}");
    }
    Ok(())
}

#[test]
fn join_appends_a_relative_name() {
    for (directory, name, expected) in [
        (r"\\?\C:\a", r"b\c", r"\\?\C:\a\b\c"),
        (r"C:\", "b", r"C:\b"),
        (r"C:\a", r"b\", r"C:\a\b"),
        (r"C:\a", "", r"C:\a"),
        (r"C:\a", r"\", r"C:\a"),
        (r"C:\a", "::$INDEX_ALLOCATION", r"C:\a::$INDEX_ALLOCATION"),
        (r"C:\", ":s", r"C:\:s"),
    ] {
        let joined = join(&utf16(directory), &utf16(name));
        assert_eq!(
            String::from_utf16_lossy(&joined),
            expected,
            "{directory} {name}"
        );
    }
}

fn root(path: &str) -> TestResult<VirtualRoot> {
    Ok(VirtualRoot::new(resolve(&Dirs::new(r"C:\"), path)?)?)
}

fn place(root: &VirtualRoot, dirs: &Dirs, path: &str) -> TestResult<Option<(Vec<String>, bool)>> {
    let resolved = resolve(dirs, path)?;
    Ok(match root.place(&resolved) {
        Placement::Inside(relative) => Some((
            strings(relative.components()),
            relative.has_trailing_separator(),
        )),
        Placement::Outside | Placement::Foreign => None,
    })
}

fn under(components: &[&str], trailing: bool) -> (Vec<String>, bool) {
    (
        components.iter().map(ToString::to_string).collect(),
        trailing,
    )
}

#[test]
fn placement_matches_whole_components_ignoring_case() -> TestResult {
    let tools = root(r"D:\Tools")?;
    let dirs = Dirs::new(r"D:\Tools");
    let inside = |path: &str| place(&tools, &dirs, path);
    assert_eq!(
        inside(r"D:\Tools\data\主题.json")?,
        Some(under(&["data", "主题.json"], false))
    );
    assert_eq!(inside(r"d:\TOOLS\Data\")?, Some(under(&["Data"], true)));
    assert_eq!(inside(r"D:\Tools")?, Some(under(&[], false)));
    assert_eq!(inside(r"D:\Tools\")?, Some(under(&[], true)));
    assert_eq!(
        inside(r"data\主题.json")?,
        Some(under(&["data", "主题.json"], false))
    );
    assert_eq!(inside(r"\Tools\x")?, Some(under(&["x"], false)));
    assert_eq!(
        inside(r"D:\Tools\a\..\..\Tools\x.")?,
        Some(under(&["x"], false))
    );
    assert_eq!(inside(r"D:\Tools.\x")?, Some(under(&["x"], false)));
    for outside in [r"D:\Tools2", r"D:\Tool", r"D:\", r"..\x", r"C:\Tools\x"] {
        assert_eq!(inside(outside)?, None, "{outside}");
    }
    // Verbatim paths match without normalization, so `.` stays a component.
    assert_eq!(
        inside(r"\\?\D:\Tools\data\主题.json")?,
        Some(under(&["data", "主题.json"], false))
    );
    assert_eq!(
        inside(r"\\?\d:\tools\.\x")?,
        Some(under(&[".", "x"], false))
    );
    assert_eq!(inside(r"\\?\D:\Tools.\x")?, None);
    assert_eq!(inside(r"\\?\D:\\Tools")?, None);
    Ok(())
}

#[test]
fn device_spellings_of_drive_paths_are_placed() -> TestResult {
    let tools = root(r"D:\Tools")?;
    let dirs = Dirs::new(r"C:\");
    let inside = |path: &str| place(&tools, &dirs, path);
    assert_eq!(inside(r"\\.\D:\Tools\x")?, Some(under(&["x"], false)));
    assert_eq!(inside("//./d:/tools/a/../b/")?, Some(under(&["b"], true)));
    assert_eq!(inside("//?/D:/Tools/x.")?, Some(under(&["x"], false)));
    assert_eq!(inside(r"\\?/D:\Tools")?, Some(under(&[], false)));
    assert_eq!(inside(r"\\.\D:\Tools.\x")?, Some(under(&["x"], false)));
    assert_eq!(inside(r"\\.\C:\..\D:\Tools\x")?, Some(under(&["x"], false)));
    // Device paths skip the DOS device lookup, so `NUL` here is an ordinary name.
    assert_eq!(inside(r"\\.\D:\Tools\NUL")?, Some(under(&["NUL"], false)));
    for outside in [
        r"\\.\D:\Tools2",
        r"\\.\D:\",
        r"\\.\C:\Tools\x",
        "//?/D:/Tool",
    ] {
        assert_eq!(inside(outside)?, None, "{outside}");
    }
    for foreign in [
        r"\\.\D:",
        r"\\.\D:\Tools\..",
        r"\\.\D:\..\..",
        r"\\.\D:Tools",
    ] {
        assert_eq!(
            tools.place(&resolve(&dirs, foreign)?),
            Placement::Foreign,
            "{foreign}"
        );
    }

    let device_root = VirtualRoot::new(resolve(&dirs, "//./D:/Tools/")?)?;
    assert_eq!(
        place(&device_root, &dirs, r"d:\tools\a")?,
        Some(under(&["a"], false))
    );
    assert_eq!(place(&device_root, &dirs, r"D:\Tools2\a")?, None);
    Ok(())
}

#[test]
fn foreign_namespaces_are_left_to_windows() -> TestResult {
    let dirs = Dirs::new(r"D:\Tools");
    for tools in [root(r"D:\Tools")?, root(r"\\srv\share\Tools")?] {
        for path in [
            r"\\.\pipe\x",
            r"\\?\pipe\x",
            r"\\.\COM1",
            r"\\.\PhysicalDrive0",
            r"\\?\Volume{12345678-1234-1234-1234-123456789abc}\Tools",
            r"\\?\Global\D:\Tools",
            r"\\.\UNC",
            "NUL",
            r"D:\Tools\NUL",
        ] {
            assert_eq!(
                tools.place(&resolve(&dirs, path)?),
                Placement::Foreign,
                "{path}"
            );
        }
    }
    let tools = root(r"D:\Tools")?;
    for path in [r"E:\Tools", r"\\srv\share\Tools", r"\\?\UNC\srv\share"] {
        assert_eq!(
            tools.place(&resolve(&dirs, path)?),
            Placement::Outside,
            "{path}"
        );
    }
    Ok(())
}

#[test]
fn unc_roots_match_server_share_and_components() -> TestResult {
    let share = root(r"\\srv\share")?;
    let dirs = Dirs::new(r"C:\");
    let inside = |path: &str| place(&share, &dirs, path);
    assert_eq!(inside(r"\\srv\share")?, Some(under(&[], false)));
    assert_eq!(inside(r"\\srv\share\")?, Some(under(&[], false)));
    assert_eq!(inside(r"\\SRV\Share\x")?, Some(under(&["x"], false)));
    assert_eq!(inside("//srv/share/a/")?, Some(under(&["a"], true)));
    assert_eq!(
        inside(r"\\srv\share\x\..\..\y")?,
        Some(under(&["y"], false))
    );
    assert_eq!(inside(r"\\?\UNC\srv\share\x")?, Some(under(&["x"], false)));
    assert_eq!(inside(r"\\?\UNC\SRV\share")?, Some(under(&[], false)));
    assert_eq!(inside(r"\\.\UNC\srv\SHARE\x")?, Some(under(&["x"], false)));
    assert_eq!(
        inside("//?/UNC/srv/share/a/../x")?,
        Some(under(&["x"], false))
    );
    for outside in [
        r"\\srv\share2",
        r"\\srv\share2\x",
        r"\\srv\shar",
        r"\\srv\share.\x",
        r"\\srv2\share\x",
        r"\\srv.\share\x",
        r"\\srv",
        r"\\srv\",
        r"\\srv\\share\x",
        r"\\?\UNC\srv\share2",
        r"\\.\UNC\srv\share\..\..\x",
        r"C:\x",
        r"\\.\C:\x",
    ] {
        assert_eq!(inside(outside)?, None, "{outside}");
    }

    let tools = root(r"\\srv\share\Tools")?;
    let cwd = Dirs::new(r"\\srv\share\Tools");
    let inside = |path: &str| place(&tools, &cwd, path);
    assert_eq!(inside(r"data\x")?, Some(under(&["data", "x"], false)));
    assert_eq!(inside(".")?, Some(under(&[], false)));
    assert_eq!(inside(r"\TOOLS\x")?, Some(under(&["x"], false)));
    assert_eq!(inside(r"\\srv\share\tools\a\")?, Some(under(&["a"], true)));
    for outside in [r"..\x", r"\\srv\share\Tools2", r"\\srv\share", r"\x"] {
        assert_eq!(inside(outside)?, None, "{outside}");
    }

    let base = VirtualRoot::new(resolve(&Dirs::new(r"\\srv\share\x"), "..")?)?;
    assert_eq!(
        place(&base, &dirs, r"\\srv\share\a")?,
        Some(under(&["a"], false))
    );
    assert_eq!(
        place(&share, &Dirs::new(r"\\srv\share\x"), r"..\..")?,
        Some(under(&[], false))
    );
    let verbatim = VirtualRoot::new(resolve(&dirs, r"\\?\UNC\Srv\Share\Tools\")?)?;
    assert_eq!(
        place(&verbatim, &dirs, r"\\srv\share\tools\a")?,
        Some(under(&["a"], false))
    );
    Ok(())
}

#[test]
fn aliases_spell_each_component_either_way() -> TestResult {
    let dirs = Dirs::new(r"C:\");
    let mut tools = root(r"D:\Program Files\My Tools")?;
    tools.add_alias(&resolve(&dirs, r"\\?\D:\PROGRA~1\MYTOOL~1")?)?;
    // The other spelling of a root written short.
    tools.add_alias(&resolve(&dirs, r"d:\program files\my tools")?)?;
    let inside = |path: &str| place(&tools, &dirs, path);
    for path in [
        r"D:\PROGRA~1\MYTOOL~1\x",
        r"d:\progra~1\My Tools\x",
        r"D:\Program Files\mytool~1\x",
        r"\\?\D:\PROGRA~1\MYTOOL~1\x",
    ] {
        assert_eq!(inside(path)?, Some(under(&["x"], false)), "{path}");
    }
    assert_eq!(inside(r"D:\PROGRA~1\MYTOOL~1")?, Some(under(&[], false)));
    for (path, root, aliased) in [
        (r"D:\PROGRA~1\MYTOOL~1\x", r"D:\PROGRA~1\MYTOOL~1", true),
        (
            r"\\?\D:\Program Files\mytool~1",
            r"\\?\D:\Program Files\mytool~1",
            true,
        ),
        (
            r"d:\PROGRAM FILES\my tools\x\",
            r"d:\PROGRAM FILES\my tools",
            false,
        ),
        (
            r"D:\Program Files\My Tools",
            r"D:\Program Files\My Tools",
            false,
        ),
    ] {
        let resolved = resolve(&dirs, path)?;
        let Placement::Inside(relative) = tools.place(&resolved) else {
            panic!("{path} is inside");
        };
        assert_eq!(
            String::from_utf16(relative.spelled_root().as_units())?,
            root,
            "{path}"
        );
        assert_eq!(relative.uses_alias(), aliased, "{path}");
    }
    let drive = root(r"D:\")?;
    let resolved = resolve(&dirs, r"d:\x")?;
    let Placement::Inside(relative) = drive.place(&resolved) else {
        panic!("a path on the drive is inside its root");
    };
    assert_eq!(
        String::from_utf16(relative.spelled_root().as_units())?,
        r"d:\"
    );
    // An alias names one component at one depth only.
    for outside in [
        r"D:\MYTOOL~1\PROGRA~1\x",
        r"D:\PROGRA~2\MYTOOL~1\x",
        r"E:\PROGRA~1\MYTOOL~1\x",
    ] {
        assert_eq!(inside(outside)?, None, "{outside}");
    }
    for mismatch in [r"D:\PROGRA~1", r"E:\PROGRA~1\MYTOOL~1", r"\\srv\D\PROGRA~1"] {
        assert_eq!(
            tools.add_alias(&resolve(&dirs, mismatch)?),
            Err(RootError::AliasMismatch),
            "{mismatch}"
        );
    }
    Ok(())
}

#[test]
fn drive_and_unc_roots_are_never_equivalent() -> TestResult {
    let dirs = Dirs::new(r"C:\");
    let drive = root(r"D:\Tools")?;
    let unc = root(r"\\localhost\D$\Tools")?;
    assert_eq!(place(&drive, &dirs, r"\\localhost\D$\Tools\x")?, None);
    assert_eq!(place(&drive, &dirs, r"\\?\UNC\localhost\D$\Tools\x")?, None);
    assert_eq!(place(&unc, &dirs, r"D:\Tools\x")?, None);
    assert_eq!(place(&unc, &dirs, r"\\.\D:\Tools\x")?, None);
    Ok(())
}

#[test]
fn drive_root_and_verbatim_roots() -> TestResult {
    let dirs = Dirs::new(r"D:\");
    let drive = root(r"D:\")?;
    assert_eq!(place(&drive, &dirs, r"D:\a")?, Some(under(&["a"], false)));
    assert_eq!(
        place(&drive, &dirs, r"\\?\D:\a")?,
        Some(under(&["a"], false))
    );
    assert_eq!(
        place(&drive, &dirs, r"\\.\D:\a")?,
        Some(under(&["a"], false))
    );

    let verbatim = VirtualRoot::new(resolve(&dirs, r"\\?\D:\Tools\")?)?;
    assert_eq!(
        place(&verbatim, &dirs, r"D:\TOOLS\a")?,
        Some(under(&["a"], false))
    );
    assert_eq!(place(&verbatim, &dirs, r"D:\Tools2\a")?, None);
    Ok(())
}

#[test]
fn rejects_roots_without_a_drive_or_share() -> TestResult {
    let dirs = Dirs::new(r"D:\");
    for (path, error) in [
        (r"\\srv", RootError::IncompleteShare),
        (r"\\srv\", RootError::IncompleteShare),
        (r"\\srv\\x", RootError::IncompleteShare),
        (r"\\?\UNC\srv", RootError::IncompleteShare),
        (r"\\.\UNC\srv\share\..\..\x", RootError::IncompleteShare),
        (r"\\?\C:", RootError::NotFileSystem),
        (r"\\.\D:", RootError::NotFileSystem),
        (r"\\.\pipe\x", RootError::NotFileSystem),
        (r"\\.\COM1", RootError::NotFileSystem),
        ("NUL", RootError::NotFileSystem),
    ] {
        assert_eq!(
            VirtualRoot::new(resolve(&dirs, path)?),
            Err(error),
            "{path}"
        );
    }
    Ok(())
}

#[test]
fn root_comparison_uses_the_nls_table() -> TestResult {
    let dirs = Dirs::new(r"C:\");
    let greek = root(r"D:\Σοφία")?;
    assert!(place(&greek, &dirs, r"D:\ΣΟΦΊΑ\x")?.is_some());
    let turkish = root(r"D:\ı")?;
    assert!(place(&turkish, &dirs, r"D:\I\x")?.is_none());
    assert!(place(&turkish, &dirs, r"D:\ı\x")?.is_some());
    let sharp = root(r"D:\straße")?;
    assert!(place(&sharp, &dirs, r"D:\STRASSE\x")?.is_none());
    assert!(place(&sharp, &dirs, r"D:\STRAßE\x")?.is_some());
    Ok(())
}
