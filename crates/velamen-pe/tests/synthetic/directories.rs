use velamen_pe::{
    BaseRelocation, DirectoryIndex, ErrorKind, GuardFunction, PeFile, RelocationKind, Structure,
    guard_flags,
};
use velamen_testkit::pe::{AMD64, Blob, I386, Image, Section, with_data};

const RELOCS: usize = DirectoryIndex::BaseReloc as usize;
const TLS: usize = DirectoryIndex::Tls as usize;
const LOAD_CONFIG: usize = DirectoryIndex::LoadConfig as usize;

fn relocations(d: &Blob, size: u32) -> Vec<Result<BaseRelocation, ErrorKind>> {
    let data = with_data(AMD64, d).dir(RELOCS, 0x1000, size).build();
    let pe = PeFile::parse(&data).unwrap();
    pe.base_relocations()
        .unwrap()
        .map(|r| r.map_err(|e| e.kind()))
        .collect()
}

const fn reloc(rva: u32, kind: RelocationKind, high_adj_low: Option<u16>) -> BaseRelocation {
    BaseRelocation {
        rva,
        kind,
        high_adj_low,
    }
}

#[test]
fn reads_base_relocations() {
    let mut d = Blob::new();
    d.u32(0, 0x2000).u32(4, 16);
    d.u16(8, 0xA010).u16(10, 0x4020).u16(12, 0x1234).u16(14, 0);
    // An empty block is allowed.
    d.u32(16, 0x2800).u32(20, 8);
    d.u32(24, 0x3000).u32(28, 12).u16(32, 0x3FFF).u16(34, 0);
    assert_eq!(
        relocations(&d, 36),
        [
            Ok(reloc(0x2010, RelocationKind::DIR64, None)),
            Ok(reloc(0x2020, RelocationKind::HIGHADJ, Some(0x1234))),
            Ok(reloc(0x2000, RelocationKind::ABSOLUTE, None)),
            Ok(reloc(0x3FFF, RelocationKind::HIGHLOW, None)),
            Ok(reloc(0x3000, RelocationKind::ABSOLUTE, None)),
        ]
    );
    assert_eq!(relocations(&Blob::new(), 0), []);
}

#[test]
fn a_fixup_inside_the_relocation_table_is_malformed() {
    // The table is at RVA 0x1000; each case's one block holds one DIR64 fixup and padding,
    // which rewrites nothing.
    let fixup = |page: u32, offset: u16| {
        let mut d = Blob::new();
        d.u32(0, page).u32(4, 12).u16(8, 0xA000 | offset).u16(10, 0);
        relocations(&d, 12)
    };
    assert_eq!(
        fixup(0x1000, 0xC),
        [
            Ok(reloc(0x100C, RelocationKind::DIR64, None)),
            Ok(reloc(0x1000, RelocationKind::ABSOLUTE, None)),
        ]
    );
    for (page, offset, rva) in [(0x1000, 0x4, 0x1004), (0, 0xFF9, 0xFF9)] {
        assert_eq!(
            fixup(page, offset),
            [Err(ErrorKind::InsideOwnTable(rva))],
            "{rva:#x}"
        );
    }
}

#[test]
fn reports_malformed_relocation_blocks() {
    for (size, kind) in [
        (4, ErrorKind::InvalidSize(4)),
        (9, ErrorKind::InvalidSize(9)),
        (0x100, ErrorKind::Truncated),
    ] {
        let mut d = Blob::new();
        d.u32(0, 0x2000).u32(4, size).u16(8, 0xA000).u16(10, 0xA008);
        let results = relocations(&d, 12);
        assert_eq!(results, [Err(kind)], "block size {size}");
    }
    // HIGHADJ without its parameter.
    let mut d = Blob::new();
    d.u32(0, 0x2000).u32(4, 10).u16(8, 0x4000);
    assert_eq!(relocations(&d, 10), [Err(ErrorKind::Truncated)]);
    // A page RVA near 4 GiB overflows.
    let mut d = Blob::new();
    d.u32(0, u32::MAX).u32(4, 10).u16(8, 0xA001);
    assert_eq!(relocations(&d, 10), [Err(ErrorKind::Overflow)]);
    // The directory size runs past the section.
    let data = with_data(AMD64, &d).dir(RELOCS, 0x1000, 0x1000).build();
    let pe = PeFile::parse(&data).unwrap();
    assert_eq!(
        pe.base_relocations().unwrap_err().kind(),
        ErrorKind::Truncated
    );
}

#[test]
fn reads_tls_callbacks() {
    for machine in [AMD64, I386] {
        let plus = machine != I386;
        let width = if plus { 8 } else { 4 };
        let base = Image::new(machine).image_base();
        let mut d = Blob::new();
        d.addr(0, base + 0x1100, plus)
            .addr(width, base + 0x1108, plus)
            .addr(2 * width, base + 0x1200, plus)
            .addr(3 * width, base + 0x1300, plus)
            .u32(4 * width, 0x10)
            .u32(4 * width + 4, 0x0030_0000);
        d.addr(0x300, base + 0x5000, plus)
            .addr(0x300 + width, base + 0x6000, plus)
            .addr(0x300 + 2 * width, 0, plus);
        let data = with_data(machine, &d).dir(TLS, 0x1000, 40).build();
        let pe = PeFile::parse(&data).unwrap();
        let tls = pe.tls().unwrap().unwrap();
        assert_eq!(
            (tls.start_address_of_raw_data, tls.end_address_of_raw_data),
            (base + 0x1100, base + 0x1108)
        );
        assert_eq!(tls.address_of_index, base + 0x1200);
        assert_eq!(tls.size_of_zero_fill, 0x10);
        assert_eq!(tls.characteristics, 0x0030_0000);
        let callbacks: Vec<_> = tls.callbacks().unwrap().map(Result::unwrap).collect();
        assert_eq!(callbacks, [base + 0x5000, base + 0x6000]);
    }
}

#[test]
fn zero_filled_tls_slots_end_the_callbacks() {
    let base = Image::new(AMD64).image_base();
    // `.data` has 0x200 bytes of file data and 0x1000 in memory.
    let tls = |callbacks: u32, slot: Option<usize>| {
        let mut d = Blob::new();
        d.bytes(0x1F8, &[0; 8]).u64(24, base + u64::from(callbacks));
        if let Some(slot) = slot {
            d.u64(slot, base + 0x5000);
        }
        Image::new(AMD64)
            .with_section(Section::new(".data", 0x1000, d.0).virtual_size(0x1000))
            .dir(TLS, 0x1000, 40)
            .build()
    };
    let callbacks = |data: &[u8]| -> Vec<_> {
        let pe = PeFile::parse(data).unwrap();
        let tls = pe.tls().unwrap().unwrap();
        tls.callbacks().unwrap().map(Result::unwrap).collect()
    };
    assert_eq!(callbacks(&tls(0x1400, None)), Vec::<u64>::new());
    assert_eq!(callbacks(&tls(0x11F8, Some(0x1F8))), [base + 0x5000]);
}

#[test]
fn tls_slots_past_the_virtual_size_read_as_the_loader_maps_them() {
    let base = Image::new(AMD64).image_base();
    // `.data` has 0x40 bytes in memory and 0x200 of file data, which the loader still maps.
    let tls = |callbacks: u32| {
        let mut d = Blob::new();
        d.u64(24, base + u64::from(callbacks))
            .u64(0x38, base + 0x5000)
            .u64(0x40, base + 0x6000)
            .bytes(0x48, &[0; 0x1B8]);
        Image::new(AMD64)
            .with_section(Section::new(".data", 0x1000, d.0).virtual_size(0x40))
            .dir(TLS, 0x1000, 40)
            .build()
    };
    let callbacks = |data: &[u8]| -> Vec<_> {
        let pe = PeFile::parse(data).unwrap();
        let tls = pe.tls().unwrap().unwrap();
        tls.callbacks().unwrap().map(Result::unwrap).collect()
    };
    assert_eq!(callbacks(&tls(0x1038)), [base + 0x5000, base + 0x6000]);
    // Past the file data, up to the section alignment, the loader maps zeros.
    assert_eq!(callbacks(&tls(0x1200)), Vec::<u64>::new());
    let data = tls(0x2000);
    let pe = PeFile::parse(&data).unwrap();
    let err = pe.tls().unwrap().unwrap().callbacks().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::UnmappedRva(0x2000));
}

#[test]
fn tls_slots_past_the_page_of_the_virtual_size_are_not_mapped() {
    let base = Image::new(AMD64).image_base();
    // With a section alignment of two pages, `.data` maps one page and reserves the next.
    let tls = |callback: u64| {
        let mut d = Blob::new();
        d.u64(24, base + 0x2FF8).u64(0xFF8, callback);
        Image::new(AMD64)
            .section_alignment(0x2000)
            .with_section(Section::new(".data", 0x2000, d.0).virtual_size(0x1000))
            .dir(TLS, 0x2000, 40)
            .build()
    };
    let data = tls(base + 0x5000);
    let pe = PeFile::parse(&data).unwrap();
    let results: Vec<_> = pe.tls().unwrap().unwrap().callbacks().unwrap().collect();
    assert_eq!(results.len(), 2);
    assert_eq!(results[0], Ok(base + 0x5000));
    assert_eq!(
        results[1].unwrap_err().kind(),
        ErrorKind::UnmappedRva(0x3000)
    );
    assert_eq!(
        pe.loaded_from(0x3000, 8, Structure::TlsDirectory)
            .unwrap_err()
            .kind(),
        ErrorKind::UnmappedRva(0x3000)
    );
}

#[test]
fn reports_malformed_tls() {
    let base = Image::new(AMD64).image_base();
    let tls = |patch: &dyn Fn(&mut Blob)| {
        let mut d = Blob::new();
        d.u64(0, base + 0x1100)
            .u64(8, base + 0x1100)
            .u64(24, base + 0x11F8);
        // A callback array at the end of the file data and of the section, which the loader
        // ends with the zeros it maps up to the section alignment.
        d.u64(0x1F8, base + 0x5000);
        patch(&mut d);
        with_data(AMD64, &d).dir(TLS, 0x1000, 40).build()
    };

    let data = tls(&|_| {});
    let pe = PeFile::parse(&data).unwrap();
    let results: Vec<_> = pe.tls().unwrap().unwrap().callbacks().unwrap().collect();
    assert_eq!(results, [Ok(base + 0x5000)]);

    // A slot half in the file data.
    let data = tls(&|d| {
        d.u64(24, base + 0x11F4).u64(0x1F4, base + 0x5000);
    });
    let pe = PeFile::parse(&data).unwrap();
    let results: Vec<_> = pe.tls().unwrap().unwrap().callbacks().unwrap().collect();
    assert_eq!(results.len(), 2);
    assert_eq!(results[0], Ok(base + 0x5000));
    assert_eq!(results[1].unwrap_err().kind(), ErrorKind::Truncated);

    let data = tls(&|d| {
        d.u64(24, 0x10);
    });
    let pe = PeFile::parse(&data).unwrap();
    let err = pe.tls().unwrap().unwrap().callbacks().unwrap_err();
    assert_eq!(
        (err.structure(), err.kind()),
        (Structure::TlsDirectory, ErrorKind::InvalidVa(0x10))
    );

    // The directory itself is cut off by the end of the section's file data.
    let data = with_data(AMD64, &Blob(vec![0; 0x200]))
        .dir(TLS, 0x11F0, 40)
        .build();
    let pe = PeFile::parse(&data).unwrap();
    assert_eq!(pe.tls().unwrap_err().kind(), ErrorKind::Truncated);
}

#[test]
fn reads_control_flow_guard_fields() {
    let base = Image::new(AMD64).image_base();
    let flags = guard_flags::CF_INSTRUMENTED
        | guard_flags::CF_FUNCTION_TABLE_PRESENT
        | (1 << guard_flags::CF_FUNCTION_TABLE_SIZE_SHIFT);
    let mut d = Blob::new();
    d.u32(0, 0x140)
        .u64(128, base + 0x1400)
        .u64(136, 2)
        .u32(144, flags);
    d.u32(0x400, 0x2000).bytes(0x404, &[1]);
    d.u32(0x405, 0x2100).bytes(0x409, &[0]);
    d.bytes(0x500, &[0; 0x400]);
    let data = with_data(AMD64, &d).dir(LOAD_CONFIG, 0x1000, 0x40).build();
    let pe = PeFile::parse(&data).unwrap();
    let config = pe.load_config().unwrap().unwrap();
    assert_eq!(config.size(), 0x140);
    assert_eq!(config.guard_cf_function_table(), Some(base + 0x1400));
    assert_eq!(config.guard_cf_function_count(), Some(2));
    assert_eq!(config.guard_flags(), Some(flags));
    let functions: Vec<_> = config.guard_cf_functions().unwrap().collect();
    assert_eq!(
        functions,
        [
            GuardFunction {
                rva: 0x2000,
                flags: 1
            },
            GuardFunction {
                rva: 0x2100,
                flags: 0
            },
        ]
    );

    // A count that runs past the file is reported.
    let mut big = d.clone();
    big.u64(136, 0x1000_0000);
    let data = with_data(AMD64, &big)
        .dir(LOAD_CONFIG, 0x1000, 0x40)
        .build();
    let pe = PeFile::parse(&data).unwrap();
    let err = pe
        .load_config()
        .unwrap()
        .unwrap()
        .guard_cf_functions()
        .unwrap_err();
    assert_eq!(
        (err.structure(), err.kind()),
        (Structure::GuardFunctionTable, ErrorKind::Truncated)
    );

    // An older, shorter structure has none of the guard fields.
    d.u32(0, 0x40);
    let data = with_data(AMD64, &d).dir(LOAD_CONFIG, 0x1000, 0x40).build();
    let pe = PeFile::parse(&data).unwrap();
    let config = pe.load_config().unwrap().unwrap();
    assert_eq!(config.guard_cf_function_table(), None);
    assert_eq!(config.guard_flags(), None);
    assert_eq!(config.guard_cf_functions().unwrap().len(), 0);
}

#[test]
fn only_sections_with_some_access_are_mapped_readable_from_the_start() {
    let base = Image::new(AMD64).image_base();
    // A callback in the last slot of `.data` and the next slot in `.next`, whose access is
    // `characteristics`.
    let tls = |characteristics: u32| {
        let mut d = Blob::new();
        d.u64(24, base + 0x1FF8).u64(0xFF8, base + 0x5000);
        Image::new(AMD64)
            .with_section(Section::new(".data", 0x1000, d.0))
            .with_section(
                Section::new(".next", 0x2000, vec![0; 0x10]).characteristics(characteristics),
            )
            .dir(TLS, 0x1000, 40)
            .build()
    };
    // Read, write (copy-on-write), execute-only, which x64 reads, and no access.
    for (characteristics, readable) in [
        (0x4000_0040, true),
        (0x8000_0040, true),
        (0x2000_0020, true),
        (0x0000_0040, false),
    ] {
        let data = tls(characteristics);
        let pe = PeFile::parse(&data).unwrap();
        assert_eq!(
            pe.maps_readable(0x2000, 8),
            readable,
            "{characteristics:#x}"
        );
        // The loader reads the slot only after the callback before it, which may have made it
        // readable.
        let callbacks: Vec<_> = pe.tls().unwrap().unwrap().callbacks().unwrap().collect();
        assert_eq!(callbacks, [Ok(base + 0x5000)], "{characteristics:#x}");
    }
    let data = tls(0x4000_0040);
    let pe = PeFile::parse(&data).unwrap();
    // The headers, but neither unmapped bytes nor a range that leaves the section.
    assert!(pe.maps_readable(0, 8));
    assert!(!pe.maps_readable(0x3000, 8));
    assert!(!pe.maps_readable(0x2FFC, 8));
}
