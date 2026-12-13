use std::ffi::CStr;

use velamen_pe::{DirectoryIndex, ErrorKind, Import, ImportedSymbol, PeFile, Structure};
use velamen_testkit::pe::{AMD64, Blob, I386, Image, with_data};

const IMPORTS: usize = DirectoryIndex::Import as usize;
const DELAY: usize = DirectoryIndex::DelayImport as usize;

fn ordinal_flag(pe32_plus: bool) -> u64 {
    if pe32_plus { 1 << 63 } else { 1 << 31 }
}

/// Two static imports and one delay import, all inside a section at RVA 0x1000.
pub(crate) fn image(machine: u16) -> Image {
    let plus = machine != I386;
    let width = if plus { 8 } else { 4 };
    let mut d = Blob::new();
    // KERNEL32.dll with a lookup table; USER32.dll with only an IAT.
    d.u32(0x00, 0x1100).u32(0x0C, 0x1300).u32(0x10, 0x1200);
    d.u32(0x14, 0).u32(0x20, 0x1310).u32(0x24, 0x1240);
    for table in [0x100, 0x200] {
        d.addr(table, 0x1400, plus)
            .addr(table + width, ordinal_flag(plus) | 7, plus);
    }
    d.addr(0x240, 0x1420, plus);
    d.cstr(0x300, "KERNEL32.dll").cstr(0x310, "USER32.dll");
    d.u16(0x400, 5).cstr(0x402, "CreateFileW");
    d.u16(0x420, 0).cstr(0x422, "MessageBoxW");
    d.u32(0x500, 1)
        .u32(0x504, 0x1310)
        .u32(0x508, 0x1600)
        .u32(0x50C, 0x1610)
        .u32(0x510, 0x1620)
        .u32(0x51C, 0x1234_5678);
    d.addr(0x620, 0x1420, plus)
        .addr(0x620 + width, ordinal_flag(plus) | 3, plus);
    d.bytes(0x700, &[0; 0x100]);
    with_data(machine, &d)
        .dir(IMPORTS, 0x1000, 60)
        .dir(DELAY, 0x1500, 64)
}

fn name(text: &CStr, hint: u16) -> ImportedSymbol<'_> {
    ImportedSymbol::Name { hint, name: text }
}

fn imports<'a>(pe: &PeFile<'a>) -> Vec<(&'a CStr, Vec<Import<'a>>)> {
    pe.imports()
        .unwrap()
        .map(|d| {
            let d = d.unwrap();
            (d.name, d.entries().unwrap().map(Result::unwrap).collect())
        })
        .collect()
}

#[test]
fn reads_static_imports() {
    for (machine, width) in [(AMD64, 8), (I386, 4)] {
        let data = image(machine).build();
        let pe = PeFile::parse(&data).unwrap();
        assert_eq!(
            imports(&pe),
            [
                (
                    c"KERNEL32.dll",
                    vec![
                        Import {
                            symbol: name(c"CreateFileW", 5),
                            iat_rva: 0x1200
                        },
                        Import {
                            symbol: ImportedSymbol::Ordinal(7),
                            iat_rva: 0x1200 + width
                        },
                    ]
                ),
                (
                    c"USER32.dll",
                    vec![Import {
                        symbol: name(c"MessageBoxW", 0),
                        iat_rva: 0x1240
                    }]
                ),
            ],
            "machine {machine:#x}"
        );
        let first = pe.imports().unwrap().next().unwrap().unwrap();
        assert_eq!(
            (first.original_first_thunk, first.first_thunk),
            (0x1100, 0x1200)
        );
    }
}

#[test]
fn reads_delay_imports() {
    for (machine, width) in [(AMD64, 8), (I386, 4)] {
        let data = image(machine).build();
        let pe = PeFile::parse(&data).unwrap();
        let descriptors: Vec<_> = pe.delay_imports().unwrap().map(Result::unwrap).collect();
        assert_eq!(descriptors.len(), 1);
        let d = &descriptors[0];
        assert_eq!(d.name, c"USER32.dll");
        assert_eq!(
            (d.module_handle_rva, d.iat_rva, d.name_table_rva),
            (0x1600, 0x1610, 0x1620)
        );
        assert_eq!(d.time_date_stamp, 0x1234_5678);
        let entries: Vec<_> = d.entries().unwrap().map(Result::unwrap).collect();
        assert_eq!(
            entries,
            [
                Import {
                    symbol: name(c"MessageBoxW", 0),
                    iat_rva: 0x1610
                },
                Import {
                    symbol: ImportedSymbol::Ordinal(3),
                    iat_rva: 0x1610 + width
                },
            ]
        );
    }
}

#[test]
fn reads_va_based_delay_imports() {
    let base = 0x40_0000;
    let mut d = Blob::new();
    d.u32(0x00, 0)
        .u32(0x04, base + 0x1100)
        .u32(0x08, base + 0x1200)
        .u32(0x0C, base + 0x1210)
        .u32(0x10, base + 0x1220);
    d.cstr(0x100, "old.dll");
    d.u32(0x220, base + 0x1300);
    d.u16(0x300, 9).cstr(0x302, "Legacy");
    let data = with_data(I386, &d).dir(DELAY, 0x1000, 64).build();
    let pe = PeFile::parse(&data).unwrap();
    let d = pe.delay_imports().unwrap().next().unwrap().unwrap();
    assert_eq!(d.name, c"old.dll");
    assert_eq!((d.module_handle_rva, d.iat_rva), (0x1200, 0x1210));
    let entry = d.entries().unwrap().next().unwrap().unwrap();
    assert_eq!(entry.symbol, name(c"Legacy", 9));
}

#[test]
fn stops_where_the_loader_stops() {
    // A descriptor with a zero FirstThunk ends the list even if later ones look valid.
    let mut d = Blob::new();
    d.u32(0x0C, 0x1100).u32(0x10, 0);
    d.u32(0x20, 0x1100).u32(0x24, 0x1200);
    d.cstr(0x100, "never.dll");
    let data = with_data(AMD64, &d).dir(IMPORTS, 0x1000, 0).build();
    let pe = PeFile::parse(&data).unwrap();
    assert_eq!(pe.imports().unwrap().count(), 0);

    let data = Image::new(AMD64)
        .section(".text", 0x1000, vec![0; 4])
        .build();
    let pe = PeFile::parse(&data).unwrap();
    assert_eq!(pe.imports().unwrap().count(), 0);
    assert_eq!(pe.delay_imports().unwrap().count(), 0);
}

#[test]
fn reports_malformed_imports() {
    // The descriptor array runs off the end of the section's file data.
    let mut d = Blob::new();
    d.bytes(0, &[0xAA; 0x1F8]);
    let data = with_data(AMD64, &d).dir(IMPORTS, 0x11F0, 20).build();
    let pe = PeFile::parse(&data).unwrap();
    let mut iter = pe.imports().unwrap();
    let err = iter.next().unwrap().unwrap_err();
    assert_eq!(
        (err.structure(), err.kind()),
        (Structure::Imports, ErrorKind::Truncated)
    );
    assert!(iter.next().is_none());

    // A module name that runs to the end of the file data without a NUL.
    let mut d = Blob::new();
    d.u32(0x0C, 0x11FC).u32(0x10, 0x1100);
    d.bytes(0x1FC, b"abcd");
    let data = with_data(AMD64, &d).dir(IMPORTS, 0x1000, 40).build();
    let pe = PeFile::parse(&data).unwrap();
    let err = pe.imports().unwrap().next().unwrap().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::UnterminatedString);

    // A PE32+ name entry with reserved high bits set, then a lookup table without terminator.
    let mut d = Blob::new();
    d.u32(0x00, 0x1100).u32(0x0C, 0x1180).u32(0x10, 0x1100);
    d.u64(0x100, 0x0000_0001_0000_1190);
    d.cstr(0x180, "x.dll");
    let data = with_data(AMD64, &d).dir(IMPORTS, 0x1000, 40).build();
    let pe = PeFile::parse(&data).unwrap();
    let descriptor = pe.imports().unwrap().next().unwrap().unwrap();
    let mut entries = descriptor.entries().unwrap();
    assert_eq!(
        entries.next().unwrap().unwrap_err().kind(),
        ErrorKind::InvalidValue(0x0000_0001_0000_1190)
    );
    assert!(entries.next().is_none());

    let mut d = Blob::new();
    d.u32(0x00, 0x11F8).u32(0x0C, 0x1180).u32(0x10, 0x11F8);
    d.cstr(0x180, "x.dll");
    d.u64(0x1F8, 1 << 63 | 1);
    let data = with_data(AMD64, &d).dir(IMPORTS, 0x1000, 40).build();
    let pe = PeFile::parse(&data).unwrap();
    let descriptor = pe.imports().unwrap().next().unwrap().unwrap();
    let results: Vec<_> = descriptor.entries().unwrap().collect();
    assert_eq!(results.len(), 2);
    assert_eq!(results[1].unwrap_err().kind(), ErrorKind::Truncated);

    // A directory address outside every section.
    let data = with_data(AMD64, &Blob::new())
        .dir(IMPORTS, 0x9000, 20)
        .build();
    let pe = PeFile::parse(&data).unwrap();
    assert_eq!(
        pe.imports().unwrap_err().kind(),
        ErrorKind::UnmappedRva(0x9000)
    );
}
