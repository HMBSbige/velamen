use std::ffi::c_void;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use std::thread;

use velamen_pe::{PeError, PeFile, ResourceKey, ResourceLanguage, resource_type};
use velamen_runtime::LanguageFallback;
use velamen_testkit::pe::resources::{Key, Node, lay_out, string_block};
use velamen_testkit::pe::{AMD64, Image, SECTION_ALIGNMENT, n32};
use velamen_testkit::{Scratch, utf16, utf16_le_text};
use windows_sys::Win32::Foundation::{FreeLibrary, HRSRC};
use windows_sys::Win32::Globalization::{
    GetThreadLocale, GetThreadPreferredUILanguages, MUI_LANGUAGE_ID, MUI_THREAD_LANGUAGES,
    SetThreadLocale, SetThreadPreferredUILanguages,
};
use windows_sys::Win32::System::LibraryLoader::{
    FindResourceExW, FindResourceW, LOAD_LIBRARY_AS_DATAFILE, LoadLibraryExW, LoadResource,
    LockResource, SizeofResource,
};
use windows_sys::Win32::UI::WindowsAndMessaging::LoadStringW;

const RSRC_RVA: u32 = 0x1000;

fn image(rsrc: &[u8]) -> Vec<u8> {
    let data_rva = (RSRC_RVA + n32(rsrc.len())).next_multiple_of(SECTION_ALIGNMENT);
    Image::new(AMD64)
        .characteristics(0x2022)
        .base(0x1_8000_0000)
        .subsystem(2)
        .section(".rsrc", RSRC_RVA, rsrc.to_vec())
        .section(".data", data_rva, vec![0xD7; 0x100])
        .dir(2, RSRC_RVA, n32(rsrc.len()))
        .build()
}

fn to_usize(value: u64) -> usize {
    usize::try_from(value).unwrap()
}

/// The resources of a file in memory, looked up as the runtime looks up those of a file it
/// reads as data.
struct Resources<'a> {
    file: &'a [u8],
    pe: PeFile<'a>,
}

impl<'a> Resources<'a> {
    fn of(file: &'a [u8]) -> Self {
        Self {
            file,
            pe: PeFile::parse(file).unwrap(),
        }
    }

    fn read(&self) -> impl FnMut(u64, &mut [u8]) -> Result<(), PeError> {
        |offset, buf| {
            buf.copy_from_slice(&self.file[to_usize(offset)..][..buf.len()]);
            Ok(())
        }
    }

    fn find(
        &self,
        kind: ResourceKey<'_>,
        name: ResourceKey<'_>,
        language: ResourceLanguage<'_>,
    ) -> Option<Vec<u8>> {
        let found = self
            .pe
            .find_resource_in(kind, name, language, self.read())
            .unwrap()?;
        let range = self.pe.resource_range(&found).unwrap();
        Some(self.file[to_usize(range.start)..to_usize(range.end)].to_vec())
    }

    fn string(&self, id: u16, language: ResourceLanguage<'_>) -> Option<String> {
        let found = self.pe.find_string_in(id, language, self.read()).unwrap()?;
        let units = &self.file[to_usize(found.string.start)..to_usize(found.string.end)];
        Some(utf16_le_text(units))
    }
}

enum WinKey {
    Id(u16),
    Name(Vec<u16>),
}

impl WinKey {
    fn of(key: ResourceKey<'_>) -> Self {
        match key {
            ResourceKey::Id(id) => Self::Id(id),
            ResourceKey::Name(name) => Self::Name(name.iter().copied().chain([0]).collect()),
        }
    }

    fn as_ptr(&self) -> *const u16 {
        match self {
            // MAKEINTRESOURCE.
            Self::Id(id) => ptr::without_provenance(usize::from(*id)),
            Self::Name(name) => name.as_ptr(),
        }
    }
}

struct DataFile(*mut c_void);

impl DataFile {
    fn load(path: &Path) -> Self {
        let path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: `path` is NUL-terminated; a data-file load runs no code of the module.
        let module =
            unsafe { LoadLibraryExW(path.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_AS_DATAFILE) };
        assert!(!module.is_null(), "{}", std::io::Error::last_os_error());
        Self(module)
    }

    fn find(&self, kind: ResourceKey<'_>, name: ResourceKey<'_>, language: u16) -> Option<Vec<u8>> {
        let (kind, name) = (WinKey::of(kind), WinKey::of(name));
        // SAFETY: the module is loaded; the keys are identifiers or NUL-terminated names.
        let info = unsafe { FindResourceExW(self.0, kind.as_ptr(), name.as_ptr(), language) };
        self.data(info)
    }

    fn find_any(&self, kind: ResourceKey<'_>, name: ResourceKey<'_>) -> Option<Vec<u8>> {
        let (kind, name) = (WinKey::of(kind), WinKey::of(name));
        // SAFETY: the module is loaded; the keys are identifiers or NUL-terminated names.
        let info = unsafe { FindResourceW(self.0, name.as_ptr(), kind.as_ptr()) };
        self.data(info)
    }

    fn data(&self, info: HRSRC) -> Option<Vec<u8>> {
        if info.is_null() {
            return None;
        }
        // SAFETY: `info` was found in this module.
        let size = unsafe { SizeofResource(self.0, info) };
        if size == 0 {
            return Some(Vec::new());
        }
        // SAFETY: `info` was found in this module.
        let handle = unsafe { LoadResource(self.0, info) };
        // SAFETY: `handle` came from LoadResource.
        let data = unsafe { LockResource(handle) };
        assert!(!data.is_null());
        // SAFETY: the resource's `size` bytes stay mapped, read-only, until FreeLibrary in drop.
        let data = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), to_usize(size.into())) };
        Some(data.to_vec())
    }

    fn string(&self, id: u16) -> String {
        let mut buf = [0_u16; 256];
        // SAFETY: `buf` holds the number of units passed.
        let len = unsafe { LoadStringW(self.0, id.into(), buf.as_mut_ptr(), 256) };
        String::from_utf16(&buf[..usize::try_from(len).unwrap()]).unwrap()
    }
}

impl Drop for DataFile {
    fn drop(&mut self) {
        // SAFETY: the module was loaded by `load` and is freed once.
        unsafe { FreeLibrary(self.0) };
    }
}

/// `RT_RCDATA` resource `i + 1` of [`multilingual`] has the languages `LANGUAGE_SETS[i]`, each
/// entry holding its `LANGID`. Ascending, because Windows searches directories by bisection.
const LANGUAGE_SETS: &[&[u16]] = &[
    &[0x0409],
    &[0x0804],
    &[0x0409, 0x0804],
    &[0x0000],
    &[0x0000, 0x0409],
    &[0x0000, 0x0804],
    &[0x0407],
    &[0x0407, 0x0409],
    &[0x0407, 0x040C],
    &[0x0004, 0x0409],
    &[0x0009, 0x0407],
    &[0x0C04, 0x1004],
    &[0x0400, 0x0407],
    &[0x0007, 0x0409],
    &[0x0004],
    &[0x0009],
    &[0x0407, 0x7C04],
    &[0x0407, 0x0409, 0x0804],
    &[0x0005, 0x0007],
    &[0x0005, 0x0407],
    &[0x0005, 0x0809],
    &[0x0005, 0x1000],
    &[0x0000, 0x0004],
    &[0x0000, 0x0046],
    &[0x0409, 0x7804],
    &[0x001A, 0x0804],
    &[0x0004, 0x0804],
];

/// Neutral requests, then particular ones, including languages whose parent locale differs
/// from their primary language, one whose parent has no `LANGID`, and one Windows does not know.
const REQUESTS: &[u16] = &[
    0x0000, 0x0400, 0x0800, 0x0C00, 0x0409, 0x0804, 0x0407, 0x0009, 0x0007, 0x0004, 0x0404, 0x0C04,
    0x0809, 0x0446, 0x7804, 0x241A, 0x7C09, 0x007F,
];

fn multilingual() -> Node {
    let rcdata = LANGUAGE_SETS
        .iter()
        .zip(1..)
        .map(|(languages, name)| {
            let entries = languages
                .iter()
                .map(|&language| (Key::Id(language), Node::Data(language.to_le_bytes().into())))
                .collect();
            (Key::Id(name), Node::Dir(entries))
        })
        .collect();
    let block = |language, strings: &[(usize, &str)]| {
        (Key::Id(language), Node::Data(string_block(strings)))
    };
    let strings = vec![
        (
            Key::Id(7),
            Node::Dir(vec![
                block(0x0409, &[(5, "en101"), (6, "en102")]),
                block(0x0804, &[(5, "zh101")]),
            ]),
        ),
        (Key::Id(8), Node::Dir(vec![block(0x0407, &[(1, "de113")])])),
        (
            Key::Id(9),
            Node::Dir(vec![
                block(0x0000, &[(1, "neutral129")]),
                block(0x0409, &[(1, "en129")]),
            ]),
        ),
        (
            Key::Id(10),
            Node::Dir(vec![
                block(0x0407, &[(1, "de145")]),
                block(0x040C, &[(1, "fr145")]),
            ]),
        ),
    ];
    Node::Dir(vec![
        (Key::Id(resource_type::STRING), Node::Dir(strings)),
        (Key::Id(resource_type::RCDATA), Node::Dir(rcdata)),
    ])
}

fn agree_on_this_thread(image: &[u8], dll: &Path) {
    let windows = DataFile::load(dll);
    let resources = Resources::of(image);
    let rcdata = ResourceKey::Id(resource_type::RCDATA);
    let icon = ResourceKey::Id(resource_type::ICON);
    // One more than there are, which is missing.
    let names =
        || (1..=LANGUAGE_SETS.len() + 1).map(|name| ResourceKey::Id(u16::try_from(name).unwrap()));
    for &requested in REQUESTS {
        let fallback = LanguageFallback::query(requested).unwrap();
        let language = fallback.language();
        for (kind, name) in names()
            .map(|name| (rcdata, name))
            .chain([(icon, ResourceKey::Id(1))])
        {
            assert_eq!(
                resources.find(kind, name, language),
                windows.find(kind, name, requested),
                "{kind:?} {name:?} {language:x?}"
            );
        }
    }
    let default = LanguageFallback::query(0).unwrap();
    for name in names() {
        assert_eq!(
            resources.find(rcdata, name, default.language()),
            windows.find_any(rcdata, name),
            "{name:?} {:x?}",
            default.language()
        );
    }
    // LoadString reports an empty string as missing.
    for id in [96, 101, 102, 103, 113, 129, 145, 200] {
        let string = resources.string(id, default.language()).unwrap_or_default();
        assert_eq!(string, windows.string(id), "string {id}");
    }
}

struct ThreadLanguages {
    locale: u32,
}

impl ThreadLanguages {
    fn set(ui: &[u16], locale: Option<u32>) -> Self {
        // SAFETY: GetThreadLocale only reads the calling thread's locale.
        let saved = unsafe { GetThreadLocale() };
        if !ui.is_empty() {
            let list: Vec<u16> = ui
                .iter()
                .flat_map(|language| utf16(&format!("{language:04X}\0")))
                .chain([0])
                .collect();
            let mut set = 0;
            // SAFETY: `list` holds NUL-terminated LANGIDs and ends with an empty one.
            let done = unsafe {
                SetThreadPreferredUILanguages(MUI_LANGUAGE_ID, list.as_ptr(), &raw mut set)
            };
            assert_ne!(done, 0, "{}", std::io::Error::last_os_error());
        }
        if let Some(locale) = locale {
            // SAFETY: SetThreadLocale only changes the calling thread's locale.
            assert_ne!(unsafe { SetThreadLocale(locale) }, 0);
        }
        Self { locale: saved }
    }

    fn preferred() -> Vec<u16> {
        let flags = MUI_LANGUAGE_ID | MUI_THREAD_LANGUAGES;
        let (mut count, mut len) = (0, 0);
        // SAFETY: with no buffer, the call only writes the two counts.
        let sized = unsafe {
            GetThreadPreferredUILanguages(flags, &raw mut count, ptr::null_mut(), &raw mut len)
        };
        assert_ne!(sized, 0);
        let mut list = vec![0; to_usize(len.into())];
        // SAFETY: `list` holds `len` writable units.
        let read = unsafe {
            GetThreadPreferredUILanguages(flags, &raw mut count, list.as_mut_ptr(), &raw mut len)
        };
        assert_ne!(read, 0);
        list.split(|&unit| unit == 0)
            .filter(|language| !language.is_empty())
            .map(|language| {
                u16::from_str_radix(&String::from_utf16(language).unwrap(), 16).unwrap()
            })
            .collect()
    }
}

impl Drop for ThreadLanguages {
    fn drop(&mut self) {
        let mut set = 0;
        // SAFETY: no list clears the calling thread's preferred UI languages.
        unsafe { SetThreadPreferredUILanguages(MUI_LANGUAGE_ID, ptr::null(), &raw mut set) };
        // SAFETY: SetThreadLocale only changes the calling thread's locale.
        unsafe { SetThreadLocale(self.locale) };
    }
}

#[test]
fn language_choices_agree_with_windows() {
    let scratch = Scratch::new("languages");
    let image = image(&lay_out(&multilingual(), RSRC_RVA).bytes.0);
    let dll = scratch.path("multilingual.dll");
    fs::write(&dll, &image).unwrap();
    let settings: [(&[u16], Option<u32>); 7] = [
        (&[], None),
        (&[0x0407], None),
        (&[0x040C, 0x0407], None),
        // pa-IN: its parent locale pa-Guru has no LANGID and is listed as 0x1000.
        (&[0x0446], None),
        (&[0x0C04], None),
        (&[0x0409], Some(0x0405)),
        (&[], Some(0x0407)),
    ];
    thread::scope(|scope| {
        for (ui, locale) in settings {
            let (image, dll) = (&image, &dll);
            scope.spawn(move || {
                let languages = ThreadLanguages::set(ui, locale);
                let default = LanguageFallback::query(0).unwrap();
                let ResourceLanguage::Neutral {
                    ui_languages,
                    thread_locale,
                    ..
                } = default.language()
                else {
                    panic!("{:x?}", default.language());
                };
                assert_eq!(
                    ui_languages.first(),
                    ui.first().or_else(|| ui_languages.first())
                );
                if let Some(locale) = locale {
                    assert_eq!(u32::from(thread_locale), locale);
                }
                agree_on_this_thread(image, dll);
                drop(languages);
                assert_eq!(ThreadLanguages::preferred(), []);
            });
        }
    });
}
