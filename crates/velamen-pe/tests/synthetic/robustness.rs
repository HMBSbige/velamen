use velamen_pe::ResourceLanguage::Exact;
use velamen_pe::{
    DirectoryIndex, NativeHeader, PeFile, PeHeaders, ResourceDirectory, ResourceKey, resource_type,
};
use velamen_testkit::pe::resources::lay_out;
use velamen_testkit::pe::{AMD64, ARM64, Blob, I386, Image, with_data};

use crate::{arch, exports, imports, managed, resources};

/// Bounds iteration over corrupted tables that legitimately hold many entries.
const LIMIT: usize = 4096;

fn samples() -> Vec<Vec<u8>> {
    let mut relocs = Blob::new();
    relocs
        .u32(0, 0x2000)
        .u32(4, 16)
        .u16(8, 0xA010)
        .u16(10, 0x4020);
    let mut tls = Blob::new();
    let base = Image::new(AMD64).image_base();
    tls.u64(0, base + 0x1100)
        .u64(8, base + 0x1108)
        .u64(24, base + 0x1300)
        .u64(0x300, base + 0x5000);
    let mut signed = Blob::new();
    signed
        .u32(0, 16)
        .u16(4, 0x200)
        .u16(6, 2)
        .bytes(8, b"payload!");

    vec![
        imports::image(AMD64).build(),
        imports::image(I386).build(),
        exports::parse(&exports::sorted()),
        arch::build(ARM64, true, arch::Dvrt::V1(6)),
        arch::build(I386, true, arch::Dvrt::V2(6)),
        arch::build(AMD64, true, arch::Dvrt::Legacy(6)),
        resources::build(&resources::tree()),
        resources::build_laid(&lay_out(&resources::library(), resources::SECTION_RVA)),
        with_data(ARM64, &managed::blob(5, Some((16, managed::RTR))))
            .dir(DirectoryIndex::ClrRuntime as usize, 0x1000, 72)
            .build(),
        with_data(AMD64, &relocs)
            .dir(DirectoryIndex::BaseReloc as usize, 0x1000, 16)
            .dir(DirectoryIndex::Tls as usize, 0x1000, 40)
            .build(),
        with_data(AMD64, &tls)
            .dir(DirectoryIndex::Tls as usize, 0x1000, 40)
            .build(),
        with_data(ARM64, &relocs)
            .dir(DirectoryIndex::BaseReloc as usize, 0x1000, 16)
            .overlay(&signed.0)
            .dir(DirectoryIndex::Security as usize, 0x600, 16)
            .build(),
    ]
}

fn walk_resources(directory: &ResourceDirectory<'_>, pe: &PeFile<'_>) {
    for entry in directory.entries().take(LIMIT).flatten() {
        if let Some(sub) = entry.directory() {
            walk_resources(sub, pe);
        }
        if let Some(data) = entry.data() {
            let _ = pe.resource_bytes(data);
        }
    }
}

fn touch_by_reading(data: &[u8], pe: Option<&PeFile<'_>>) {
    let mut reads = Vec::new();
    let mut nt = Vec::new();
    let read = resources::reading(data, &mut reads);
    let headers = PeHeaders::read_from(data.len() as u64, &mut nt, read).unwrap();
    assert_eq!(
        headers.as_ref().ok().map(PeHeaders::header_offsets),
        pe.map(|pe| pe.header_offsets())
    );
    let Ok(headers) = headers else {
        return;
    };
    let mytype: Vec<u16> = "MYTYPE".encode_utf16().collect();
    let language = Exact(0x409);
    for (kind, name) in [
        (ResourceKey::Name(&mytype), ResourceKey::Id(1)),
        (ResourceKey::Id(resource_type::VERSION), ResourceKey::Id(1)),
        (ResourceKey::Id(resource_type::RCDATA), ResourceKey::Id(201)),
    ] {
        let mut reads = Vec::new();
        let read = resources::reading(data, &mut reads);
        if let Ok(Some(found)) = headers.find_resource_in(kind, name, language, read) {
            let _ = headers.resource_range(&found);
        }
    }
    for id in [0, 97, 101, 111] {
        let mut reads = Vec::new();
        let _ = headers.find_string_in(id, language, resources::reading(data, &mut reads));
    }
}

fn touch(data: &[u8]) -> bool {
    let Ok(pe) = PeFile::parse(data) else {
        touch_by_reading(data, None);
        return false;
    };
    let _ = pe.validate_layout();
    let _ = pe.overlay();
    let _ = pe.architecture();
    for section in pe.sections() {
        let _ = pe.rva_to_offset(section.virtual_address);
    }
    if let Ok(imports) = pe.imports() {
        for descriptor in imports.take(LIMIT).flatten() {
            if let Ok(entries) = descriptor.entries() {
                entries.take(LIMIT).for_each(drop);
            }
        }
    }
    if let Ok(imports) = pe.delay_imports() {
        for descriptor in imports.take(LIMIT).flatten() {
            if let Ok(entries) = descriptor.entries() {
                entries.take(LIMIT).for_each(drop);
            }
        }
    }
    if let Ok(Some(exports)) = pe.exports() {
        exports.names().take(LIMIT).for_each(drop);
        let _ = exports.by_name(b"Beta");
        let _ = exports.by_ordinal(12);
    }
    if let Ok(relocs) = pe.base_relocations() {
        relocs.take(LIMIT).for_each(drop);
    }
    if let Ok(Some(tls)) = pe.tls()
        && let Ok(callbacks) = tls.callbacks()
    {
        callbacks.take(LIMIT).for_each(drop);
    }
    if let Ok(Some(config)) = pe.load_config() {
        let _ = config.guard_flags();
        if let Ok(functions) = config.guard_cf_functions() {
            functions.take(LIMIT).for_each(drop);
        }
    }
    if let Ok(Some(root)) = pe.resources() {
        walk_resources(&root, &pe);
    }
    touch_by_reading(data, Some(&pe));
    if let Ok(Some(cli)) = pe.cli_header() {
        let _: Result<NativeHeader, _> = pe.native_header(&cli);
    }
    let _ = pe.certificate_range();
    true
}

/// `SplitMix64`, so failures reproduce without a dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
    }
}

#[test]
fn samples_are_well_formed() {
    for (i, sample) in samples().iter().enumerate() {
        let pe = PeFile::parse(sample).unwrap();
        assert_eq!(pe.validate_layout(), Ok(()), "sample {i}");
    }
}

#[test]
fn truncated_images_do_not_panic() {
    for sample in samples() {
        let headers_end = PeFile::parse(&sample)
            .unwrap()
            .header_offsets()
            .section_table_end;
        for len in 0..sample.len() {
            assert_eq!(touch(&sample[..len]), len >= headers_end, "length {len}");
        }
    }
}

#[test]
fn corrupted_images_do_not_panic() {
    const EXTREMES: [u32; 6] = [0, 1, 0x7FFF_FFFF, 0x8000_0000, 0xFFFF_FFF0, u32::MAX];
    const ROUNDS: usize = 1500;
    let mut rng = Rng(0x5EED);
    for sample in samples() {
        let mut parsed = 0;
        for _ in 0..ROUNDS {
            let mut data = sample.clone();
            for _ in 0..=rng.below(4) {
                let at = rng.below(data.len() - 4);
                if rng.below(2) == 0 {
                    data[at] = rng.next().to_le_bytes()[0];
                } else {
                    let value = EXTREMES[rng.below(EXTREMES.len())];
                    data[at..at + 4].copy_from_slice(&value.to_le_bytes());
                }
            }
            parsed += usize::from(touch(&data));
        }
        // Most corruptions must reach the directory parsers, or the test proves little.
        assert!(parsed > ROUNDS / 2, "only {parsed} of {ROUNDS} parsed");
    }
}
