use velamen_pe::{
    CliFlags, DirectoryIndex, ErrorKind, Machine, NativeHeader, PeFile, ReadyToRun,
    ReadyToRunTarget, Structure, TargetOs,
};
use velamen_testkit::pe::{AMD64, ARM64, Blob, I386, with_data};

const CLR: usize = DirectoryIndex::ClrRuntime as usize;

/// A CLI header at RVA 0x1000 and, if `native` is set, a `ManagedNativeHeader` of that size at
/// 0x1200 starting with `signature`.
pub(crate) fn blob(flags: u32, native: Option<(u32, u32)>) -> Blob {
    let mut d = Blob::new();
    d.u32(0, 72).u16(4, 2).u16(6, 5);
    d.u32(8, 0x1100)
        .u32(12, 0x40)
        .u32(16, flags)
        .u32(20, 0x0600_0001);
    if let Some((size, signature)) = native {
        d.u32(64, 0x1200).u32(68, size);
        d.u32(0x200, signature);
    }
    d.bytes(0x300, &[0; 0x100]);
    d
}

fn native(machine: u16, d: &Blob) -> NativeHeader {
    let data = with_data(machine, d).dir(CLR, 0x1000, 72).build();
    let pe = PeFile::parse(&data).unwrap();
    let cli = pe.cli_header().unwrap().unwrap();
    pe.native_header(&cli).unwrap()
}

pub(crate) const RTR: u32 = 0x0052_5452;

#[test]
fn reads_il_only_assemblies() {
    let d = blob(CliFlags::IL_ONLY.0, None);
    let data = with_data(I386, &d).dir(CLR, 0x1000, 72).build();
    let pe = PeFile::parse(&data).unwrap();
    let cli = pe.cli_header().unwrap().unwrap();
    assert_eq!(cli.cb, 72);
    assert_eq!(cli.runtime_version, (2, 5));
    assert_eq!(cli.metadata.virtual_address, 0x1100);
    assert!(cli.flags.contains(CliFlags::IL_ONLY));
    assert!(!cli.flags.contains(CliFlags::IL_LIBRARY));
    assert_eq!(cli.entry_point, 0x0600_0001);
    assert_eq!(pe.native_header(&cli).unwrap(), NativeHeader::None);

    let data = with_data(AMD64, &Blob(vec![0; 8])).build();
    assert_eq!(PeFile::parse(&data).unwrap().cli_header().unwrap(), None);
}

#[test]
fn recognizes_ready_to_run() {
    let flags = CliFlags::IL_ONLY.0 | CliFlags::IL_LIBRARY.0;
    let d = blob(flags, Some((16, RTR)));
    for (machine, os, target) in [
        (ARM64, TargetOs::Windows, Machine::ARM64),
        (AMD64, TargetOs::Windows, Machine::AMD64),
        (AMD64 ^ 0x7B79, TargetOs::Linux, Machine::AMD64),
        (ARM64 ^ 0x4644, TargetOs::Apple, Machine::ARM64),
    ] {
        assert_eq!(
            native(machine, &d),
            NativeHeader::ReadyToRun(ReadyToRun {
                target: Some(ReadyToRunTarget {
                    os,
                    machine: target
                }),
            }),
            "machine {machine:#x}"
        );
    }
    let NativeHeader::ReadyToRun(r2r) = native(0x1234, &d) else {
        panic!("signature decides R2R");
    };
    assert_eq!(r2r.target, None);
}

#[test]
fn other_native_headers_are_not_ready_to_run() {
    // A legacy native image header, and a header smaller than READYTORUN_HEADER.
    for (size, signature) in [(16, 0x1234), (12, RTR)] {
        let d = blob(0, Some((size, signature)));
        assert_eq!(native(AMD64, &d), NativeHeader::Unrecognized);
    }
}

#[test]
fn reports_malformed_cli_headers() {
    let mut d = blob(1, None);
    d.u32(0, 64);
    let data = with_data(AMD64, &d).dir(CLR, 0x1000, 72).build();
    let e = PeFile::parse(&data).unwrap().cli_header().unwrap_err();
    assert_eq!(
        (e.structure(), e.kind()),
        (Structure::CliHeader, ErrorKind::InvalidSize(64))
    );

    let mut d = blob(1, Some((16, RTR)));
    d.u32(64, 0x9000);
    let data = with_data(AMD64, &d).dir(CLR, 0x1000, 72).build();
    let pe = PeFile::parse(&data).unwrap();
    let cli = pe.cli_header().unwrap().unwrap();
    let e = pe.native_header(&cli).unwrap_err();
    assert_eq!(
        (e.structure(), e.kind()),
        (Structure::ReadyToRunHeader, ErrorKind::UnmappedRva(0x9000))
    );
}
