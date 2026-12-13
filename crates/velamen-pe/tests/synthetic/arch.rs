use velamen_pe::{Architecture, DirectoryIndex, ErrorKind, Machine, PeFile, Structure};
use velamen_testkit::pe::{AMD64, ARM64, Blob, I386, Image, n32, with_data};

const LOAD_CONFIG: usize = DirectoryIndex::LoadConfig as usize;
const CHPE_RVA: u32 = 0x1400;
const DVRT_OFFSET: u32 = 0x600;

#[derive(Clone, Copy)]
pub(crate) enum Dvrt {
    None,
    /// Version 1 table with one entry of this symbol, found through section and offset.
    V1(u64),
    /// Version 2 table with one entry of this symbol.
    V2(u64),
    /// Version 1 table found through the legacy VA field.
    Legacy(u64),
}

struct Offsets {
    chpe: usize,
    dvrt_va: usize,
    dvrt_offset: usize,
    dvrt_section: usize,
    size: u32,
}

fn offsets(plus: bool) -> Offsets {
    if plus {
        Offsets {
            chpe: 200,
            dvrt_va: 192,
            dvrt_offset: 224,
            dvrt_section: 228,
            size: 0x140,
        }
    } else {
        Offsets {
            chpe: 124,
            dvrt_va: 120,
            dvrt_offset: 136,
            dvrt_section: 140,
            size: 0xC0,
        }
    }
}

/// A load configuration at RVA 0x1000 with optional CHPE metadata and dynamic relocations.
fn blob(machine: u16, chpe: bool, dvrt: Dvrt) -> Blob {
    let plus = machine != I386;
    let base = Image::new(machine).image_base();
    let o = offsets(plus);
    let mut d = Blob::new();
    d.u32(0, o.size);
    if chpe {
        d.addr(o.chpe, base + u64::from(CHPE_RVA), plus);
        d.u32(0x400, 2).u32(0x404, 0x1480).u32(0x408, 0);
    }
    let at = DVRT_OFFSET as usize;
    let width = if plus { 8 } else { 4 };
    match dvrt {
        Dvrt::None => {}
        Dvrt::V1(symbol) | Dvrt::Legacy(symbol) => {
            d.u32(at, 1).u32(at + 4, n32(width + 4 + 12));
            d.addr(at + 8, symbol, plus)
                .u32(at + 8 + width, 12)
                .u32(at + 12 + width, 0x1000)
                .u32(at + 16 + width, 12);
            if let Dvrt::Legacy(_) = dvrt {
                d.addr(o.dvrt_va, base + 0x1000 + u64::from(DVRT_OFFSET), plus);
            } else {
                d.u32(o.dvrt_offset, DVRT_OFFSET).u16(o.dvrt_section, 1);
            }
        }
        Dvrt::V2(symbol) => {
            let header = 16 + width;
            d.u32(at, 2).u32(at + 4, n32(header));
            d.u32(at + 8, n32(header))
                .u32(at + 12, 0)
                .addr(at + 16, symbol, plus);
            d.u32(o.dvrt_offset, DVRT_OFFSET).u16(o.dvrt_section, 1);
        }
    }
    d.bytes(0x700, &[0; 0x100]);
    d
}

pub(crate) fn build(machine: u16, chpe: bool, dvrt: Dvrt) -> Vec<u8> {
    with_data(machine, &blob(machine, chpe, dvrt))
        .dir(LOAD_CONFIG, 0x1000, 0x40)
        .build()
}

fn architecture(data: &[u8]) -> Architecture {
    PeFile::parse(data).unwrap().architecture().unwrap()
}

#[test]
fn plain_images_follow_the_machine_field() {
    for (machine, expected) in [
        (AMD64, Architecture::X64),
        (ARM64, Architecture::Arm64),
        (I386, Architecture::X86),
    ] {
        let data = Image::new(machine)
            .section(".text", 0x1000, vec![0; 4])
            .build();
        assert_eq!(architecture(&data), expected);
        // A load configuration without hybrid metadata changes nothing.
        let data = build(machine, false, Dvrt::None);
        assert_eq!(architecture(&data), expected);
        assert!(!expected.is_hybrid());
    }
    // Dynamic relocations of other kinds are not hybrid markers.
    let data = build(ARM64, false, Dvrt::V1(3));
    assert_eq!(architecture(&data), Architecture::Arm64);
}

#[test]
fn recognizes_arm64ec() {
    let data = build(AMD64, true, Dvrt::None);
    assert_eq!(architecture(&data), Architecture::Arm64Ec);
    assert!(Architecture::Arm64Ec.is_hybrid());
}

#[test]
fn recognizes_arm64x_by_either_marker() {
    for (chpe, dvrt) in [
        (true, Dvrt::V1(6)),
        (false, Dvrt::V1(6)),
        (false, Dvrt::V2(6)),
        (false, Dvrt::Legacy(6)),
        (true, Dvrt::None),
    ] {
        assert_eq!(
            architecture(&build(ARM64, chpe, dvrt)),
            Architecture::Arm64X
        );
    }
}

#[test]
fn recognizes_chpe_x86_and_explicit_machines() {
    let data = build(I386, true, Dvrt::None);
    assert_eq!(architecture(&data), Architecture::ChpeX86);
    let data = build(I386, false, Dvrt::V1(6));
    assert_eq!(architecture(&data), Architecture::ChpeX86);

    for (machine, expected) in [
        (Machine::ARM64EC, Architecture::Arm64Ec),
        (Machine::ARM64X, Architecture::Arm64X),
        (Machine::CHPE_X86, Architecture::ChpeX86),
        (Machine(0x1234), Architecture::Other(Machine(0x1234))),
    ] {
        let data = Image::new(machine.0)
            .section(".text", 0x1000, vec![0; 4])
            .build();
        assert_eq!(architecture(&data), expected);
    }
}

#[test]
fn malformed_hybrid_metadata_is_an_error() {
    let error = |machine: u16, patch: &dyn Fn(&mut Blob)| {
        let mut d = blob(machine, true, Dvrt::V1(6));
        patch(&mut d);
        let data = with_data(machine, &d)
            .dir(LOAD_CONFIG, 0x1000, 0x40)
            .build();
        let e = PeFile::parse(&data).unwrap().architecture().unwrap_err();
        (e.structure(), e.kind())
    };
    let o = offsets(true);
    let base = Image::new(ARM64).image_base();
    let dvrt = DVRT_OFFSET as usize;

    assert_eq!(
        error(ARM64, &|d| {
            d.u32(0, 0x1_0000);
        }),
        (Structure::LoadConfig, ErrorKind::Truncated)
    );
    assert_eq!(
        error(ARM64, &|d| {
            d.u32(0, 2);
        }),
        (Structure::LoadConfig, ErrorKind::InvalidSize(2))
    );
    assert_eq!(
        error(ARM64, &|d| {
            d.u64(o.chpe, 0x1000);
        }),
        (Structure::ChpeMetadata, ErrorKind::InvalidVa(0x1000))
    );
    assert_eq!(
        error(ARM64, &|d| {
            d.u64(o.chpe, base + 0x9000);
        }),
        (Structure::ChpeMetadata, ErrorKind::UnmappedRva(0x9000))
    );
    assert_eq!(
        error(ARM64, &|d| {
            d.u32(dvrt, 3);
        }),
        (
            Structure::DynamicRelocations,
            ErrorKind::UnsupportedVersion(3)
        )
    );
    assert_eq!(
        error(ARM64, &|d| {
            d.u16(o.dvrt_section, 5);
        }),
        (
            Structure::DynamicRelocations,
            ErrorKind::InvalidSectionIndex(5)
        )
    );
    assert_eq!(
        error(ARM64, &|d| {
            d.u32(dvrt + 4, 0x10_0000);
        }),
        (Structure::DynamicRelocations, ErrorKind::Truncated)
    );
    // The entry claims more fixup bytes than the table holds; the symbol is never trusted.
    assert_eq!(
        error(ARM64, &|d| {
            d.u32(dvrt + 16, 0x1000);
        }),
        (Structure::DynamicRelocations, ErrorKind::Truncated)
    );
}

#[test]
fn rejects_short_version_2_entry_headers() {
    let mut d = blob(ARM64, false, Dvrt::V2(6));
    d.u32(DVRT_OFFSET as usize + 8, 8);
    let data = with_data(ARM64, &d).dir(LOAD_CONFIG, 0x1000, 0x40).build();
    let e = PeFile::parse(&data).unwrap().architecture().unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidSize(8));
}
