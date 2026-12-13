//! Expected choices are what `FindResourceEx` returned on Windows 11 for the same trees in a
//! module loaded as a data file; `velamen-runtime` checks the same against Windows itself.

use std::iter;
use std::ops::Range;

use velamen_pe::ResourceLanguage::{Exact, First, Neutral, Specific};
use velamen_pe::{ErrorKind, PeFile, PeHeaders, ResourceKey, ResourceLanguage, resource_type};
use velamen_testkit::pe::resources::{Key, data, dir, lay_out, string_block};

use crate::resources::{SECTION_RVA, build_laid, find_resource, reading, text};

const RCDATA: ResourceKey<'static> = ResourceKey::Id(resource_type::RCDATA);

/// The thread's UI languages on a zh-CN system whose user also lists en-US, as
/// `GetThreadPreferredUILanguages(MUI_LANGUAGE_ID | MUI_UI_FALLBACK)` reports them.
const ZH_CN: &[u16] = &[0x0804, 0x0004, 0x7804, 0x0409, 0x0009];
/// The same after `SetThreadPreferredUILanguages` with de-DE.
const DE_DE_FIRST: &[u16] = &[0x0407, 0x0007, 0x0804, 0x0004, 0x7804, 0x0409, 0x0009];

/// A module whose `RT_RCDATA` resource `i + 1` has the languages of `sets[i]` in the
/// order given; the data of each language entry is its `LANGID` and its position.
fn module(sets: &[&[u16]]) -> Vec<u8> {
    let names = sets
        .iter()
        .zip(1..)
        .map(|(languages, name)| {
            let entries = languages
                .iter()
                .zip(0..)
                .map(|(&language, at)| {
                    let [lo, hi] = language.to_le_bytes();
                    (Key::Id(language), data(&[lo, hi, at]))
                })
                .collect();
            (Key::Id(name), dir(entries))
        })
        .collect();
    let root = dir(vec![(Key::Id(resource_type::RCDATA), dir(names))]);
    build_laid(&lay_out(&root, SECTION_RVA))
}

/// The `LANGID` and position of the entry `language` chooses for resource `name`.
fn chosen(file: &[u8], name: u16, language: ResourceLanguage<'_>) -> Option<(u16, u8)> {
    let pe = PeFile::parse(file).unwrap();
    let found = find_resource(&pe, RCDATA, ResourceKey::Id(name), language).unwrap()?;
    let &[lo, hi, at] = pe.resource_bytes(&found).unwrap() else {
        panic!("not a language entry");
    };
    Some((u16::from_le_bytes([lo, hi]), at))
}

fn neutral(requested: u16, ui_languages: &[u16], thread_locale: u16) -> ResourceLanguage<'_> {
    Neutral {
        requested,
        ui_languages,
        thread_locale,
    }
}

fn specific(requested: u16, parents: &[u16]) -> ResourceLanguage<'_> {
    Specific { requested, parents }
}

#[test]
fn only_a_neutral_primary_language_asks_for_the_threads_languages() {
    for language in [0x0000, 0x0400, 0x0800, 0x0C00, 0x1000, 0x7C00, 0xFC00] {
        assert!(ResourceLanguage::is_neutral(language), "{language:#06x}");
    }
    for language in [
        0x0001, 0x0004, 0x0009, 0x007F, 0x0409, 0x0804, 0x7C04, 0x03FF,
    ] {
        assert!(!ResourceLanguage::is_neutral(language), "{language:#06x}");
    }
}

#[test]
fn neutral_requests_follow_the_thread() {
    let sets: [&[u16]; 15] = [
        &[0x0409],
        &[0x0409, 0x0804],
        &[0x0000, 0x0409],
        &[0x0000, 0x0804],
        &[0x0407, 0x0409],
        &[0x0407],
        &[0x0407, 0x040C],
        &[0x0004, 0x0409],
        &[0x0009, 0x0407],
        &[0x0400, 0x0407],
        &[0x0409, 0x7804],
        &[0x0407, 0x0409, 0x0804],
        &[0x0007, 0x0409],
        &[0x0005, 0x0407],
        &[0x0005, 0x0007],
    ];
    let file = module(&sets);
    let pick = |set: usize, language: ResourceLanguage<'_>| {
        chosen(&file, u16::try_from(set + 1).unwrap(), language)
    };
    let zh = |requested| neutral(requested, ZH_CN, 0x0804);
    let cases = [
        (0, zh(0), 0x0409),
        // The UI languages in their order, not the entries in theirs.
        (1, zh(0), 0x0804),
        (11, zh(0), 0x0804),
        (4, zh(0), 0x0409),
        (7, zh(0), 0x0004),
        (8, zh(0), 0x0009),
        (10, zh(0), 0x7804),
        // The requested language comes first: LANG_NEUTRAL itself only when asked for.
        (2, zh(0), 0x0000),
        (3, zh(0), 0x0000),
        (2, zh(0x0400), 0x0409),
        (3, zh(0x0800), 0x0804),
        (9, zh(0x0400), 0x0400),
        // None of the languages: the first entry.
        (5, zh(0), 0x0407),
        (6, zh(0), 0x0407),
        (9, zh(0), 0x0400),
        // Preferred UI languages of the thread come first.
        (4, neutral(0, DE_DE_FIRST, 0x0804), 0x0407),
        (9, neutral(0, DE_DE_FIRST, 0x0804), 0x0407),
        (9, neutral(0x0400, DE_DE_FIRST, 0x0804), 0x0400),
        (12, neutral(0, DE_DE_FIRST, 0x0804), 0x0007),
        // The thread locale after all UI languages, without its parents.
        (13, neutral(0, ZH_CN, 0x0407), 0x0407),
        (4, neutral(0, ZH_CN, 0x0407), 0x0409),
        (8, neutral(0, ZH_CN, 0x0407), 0x0009),
        (14, neutral(0, ZH_CN, 0x0407), 0x0005),
    ];
    for (set, language, expected) in cases {
        assert_eq!(
            pick(set, language).map(|(id, _)| id),
            Some(expected),
            "{:x?} {language:x?}",
            sets[set]
        );
    }

    // A UI language without an identifier of its own is listed as 0x1000, and taken as one.
    let file = module(&[&[0x0005, 0x1000]]);
    let pa_in = [0x0446, 0x1000, 0x0804, 0x0004, 0x7804, 0x0409, 0x0009];
    assert_eq!(
        chosen(&file, 1, neutral(0, &pa_in, 0x0804)),
        Some((0x1000, 1))
    );
}

#[test]
fn specific_requests_fall_back_to_their_parents() {
    let sets: [&[u16]; 10] = [
        &[0x0409],
        &[0x0000],
        &[0x0009, 0x0407],
        &[0x0004, 0x0409],
        &[0x0409, 0x7804],
        &[0x0000, 0x0004],
        &[0x0004],
        &[0x0005, 0x1000],
        &[0x0000, 0x0046],
        &[0x0407],
    ];
    let file = module(&sets);
    let pick = |set: usize, language: ResourceLanguage<'_>| {
        chosen(&file, u16::try_from(set + 1).unwrap(), language)
    };
    // zh-CN: zh-Hans, zh. zh-TW: zh-Hant, zh. pa-IN: pa-Guru, which has no LANGID.
    let (zh_cn, zh_tw, pa_in) = (&[0x0004, 0x7804][..], &[0x7C04, 0x7804][..], &[0x1000][..]);
    let cases = [
        (0, specific(0x0409, &[0x0009]), Some(0x0409)),
        (0, specific(0x0804, zh_cn), None),
        (1, specific(0x0409, &[0x0009]), Some(0x0000)),
        (2, specific(0x0409, &[0x0009]), Some(0x0009)),
        (2, specific(0x0407, &[0x0007]), Some(0x0407)),
        // en-GB: en.
        (2, specific(0x0809, &[0x0009]), Some(0x0009)),
        (3, specific(0x0804, zh_cn), Some(0x0004)),
        (4, specific(0x0804, zh_cn), Some(0x7804)),
        (4, specific(0x0409, &[0x0009]), Some(0x0409)),
        // The primary language comes after LANG_NEUTRAL.
        (5, specific(0x0404, zh_tw), Some(0x0000)),
        (6, specific(0x0404, zh_tw), Some(0x0004)),
        (7, specific(0x0446, pa_in), Some(0x1000)),
        (8, specific(0x0446, pa_in), Some(0x0000)),
        // A LANGID Windows does not know still falls back to its primary language.
        (2, specific(0x7C09, &[]), Some(0x0009)),
        // Never the first entry.
        (9, specific(0x0409, &[0x0009]), None),
        (0, specific(0x0007, &[]), None),
    ];
    for (set, language, expected) in cases {
        assert_eq!(
            pick(set, language).map(|(id, _)| id),
            expected,
            "{:x?} {language:x?}",
            sets[set]
        );
    }

    assert_eq!(pick(1, Exact(0x0409)), None);
    assert_eq!(pick(4, Exact(0x7804)), Some((0x7804, 1)));
}

#[test]
fn only_identifiers_are_languages() {
    let root = dir(vec![(
        Key::Id(resource_type::RCDATA),
        dir(vec![
            (
                Key::Id(1),
                dir(vec![
                    (Key::Name("X".into()), data(b"named")),
                    (Key::Id(0x0407), data(b"de")),
                ]),
            ),
            (Key::Id(2), dir(Vec::new())),
        ]),
    )]);
    let file = build_laid(&lay_out(&root, SECTION_RVA));
    let pe = PeFile::parse(&file).unwrap();
    let find = |name, language| {
        find_resource(&pe, RCDATA, ResourceKey::Id(name), language)
            .unwrap()
            .map(|found| pe.resource_bytes(&found).unwrap().to_vec())
    };
    assert_eq!(find(1, neutral(0, ZH_CN, 0x0804)), Some(b"de".to_vec()));
    assert_eq!(find(1, specific(0x0409, &[0x0009])), None);
    assert_eq!(find(1, First), Some(b"de".to_vec()));
    assert_eq!(find(2, neutral(0, ZH_CN, 0x0804)), None);
    assert_eq!(find(2, specific(0x0409, &[0x0009])), None);
    assert_eq!(find(2, First), None);
}

/// As a satellite's lookups take it, measured with `FindResourceEx` in a satellite of zh-CN.
#[test]
fn the_first_entry_whatever_its_language() {
    let file = module(&[&[0x0407, 0x0804], &[0x0804, 0x0407], &[0x0409, 0x0407]]);
    assert_eq!(chosen(&file, 1, First), Some((0x0407, 0)));
    assert_eq!(chosen(&file, 2, First), Some((0x0804, 0)));
    assert_eq!(chosen(&file, 3, First), Some((0x0409, 0)));
}

#[test]
fn a_language_is_chosen_in_one_pass() {
    // More entries than are read at once.
    let languages: Vec<u16> = iter::once(0).chain(0x0401..=0x0463).collect();
    let file = module(&[&languages]);
    let mut nt = Vec::new();
    let mut header_reads = Vec::new();
    let headers = PeHeaders::read_from(
        file.len() as u64,
        &mut nt,
        reading(&file, &mut header_reads),
    )
    .unwrap()
    .unwrap();
    let reads_for = |language: ResourceLanguage<'_>| {
        let mut reads: Vec<Range<usize>> = Vec::new();
        let found = headers
            .find_resource_in(
                RCDATA,
                ResourceKey::Id(1),
                language,
                reading(&file, &mut reads),
            )
            .unwrap()
            .unwrap();
        (found, reads)
    };
    // Many languages to try, none of them there but the last entry's.
    let absent: Vec<u16> = (0x0801..=0x0832).chain([0x0463]).collect();
    let (last, many) = reads_for(neutral(0x0400, &absent, 0x0804));
    let (also_last, one) = reads_for(Exact(0x0463));
    assert_eq!(last, also_last);
    assert_eq!(many, one);
    let mut sorted = many.clone();
    sorted.sort_by_key(|r| r.start);
    assert!(
        sorted.windows(2).all(|w| w[0].end <= w[1].start),
        "{many:?}"
    );
    // The requested language is the first entry: the entries after the first read are not.
    let (_, first) = reads_for(neutral(0, &absent, 0x0804));
    let read = |reads: &[Range<usize>]| reads.iter().map(ExactSizeIterator::len).sum::<usize>();
    assert!(
        read(&first) + 8 * 64 <= read(&one),
        "{first:?} against {one:?}"
    );
}

#[test]
fn a_chosen_directory_is_an_error() {
    let root = dir(vec![(
        Key::Id(resource_type::RCDATA),
        dir(vec![(
            Key::Id(1),
            dir(vec![
                (Key::Id(0x0407), dir(vec![(Key::Id(1), data(b"deep"))])),
                (Key::Id(0x0409), data(b"en")),
            ]),
        )]),
    )]);
    let file = build_laid(&lay_out(&root, SECTION_RVA));
    let pe = PeFile::parse(&file).unwrap();
    let error = |language| {
        find_resource(&pe, RCDATA, ResourceKey::Id(1), language)
            .unwrap_err()
            .kind()
    };
    assert_eq!(error(neutral(0, DE_DE_FIRST, 0x0804)), ErrorKind::TooDeep);
    assert_eq!(error(neutral(0, &[], 0x0804)), ErrorKind::TooDeep);
    assert_eq!(error(specific(0x0407, &[0x0007])), ErrorKind::TooDeep);
    let en = find_resource(&pe, RCDATA, ResourceKey::Id(1), neutral(0, ZH_CN, 0x0804))
        .unwrap()
        .unwrap();
    assert_eq!(pe.resource_bytes(&en).unwrap(), b"en");
}

#[test]
fn strings_come_from_the_chosen_block() {
    let block = |strings: &[(usize, &str)]| data(&string_block(strings));
    let root = dir(vec![(
        Key::Id(resource_type::STRING),
        dir(vec![(
            Key::Id(7),
            dir(vec![
                (Key::Id(0x0409), block(&[(5, "en101"), (6, "en102")])),
                (Key::Id(0x0804), block(&[(5, "zh101")])),
            ]),
        )]),
    )]);
    let file = build_laid(&lay_out(&root, SECTION_RVA));
    let pe = PeFile::parse(&file).unwrap();
    let string = |id, language| {
        let mut reads = Vec::new();
        pe.find_string_in(id, language, reading(&file, &mut reads))
            .unwrap()
            .map(|found| text(&file, &found))
    };
    let zh = neutral(0, ZH_CN, 0x0804);
    let en = neutral(0, &[0x0409, 0x0009, 0x0804, 0x0004, 0x7804], 0x0804);
    assert_eq!(string(101, zh).as_deref(), Some("zh101"));
    assert_eq!(string(102, zh).as_deref(), Some(""));
    assert_eq!(string(102, en).as_deref(), Some("en102"));
    assert_eq!(string(101, specific(0x0809, &[0x0009])).as_deref(), None);
    assert_eq!(
        string(101, specific(0x0409, &[0x0009])).as_deref(),
        Some("en101")
    );
    assert_eq!(string(200, zh), None);
}
