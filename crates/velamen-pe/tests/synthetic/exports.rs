use velamen_pe::{DirectoryIndex, ErrorKind, ExportTarget, ForwardedSymbol, PeFile, Structure};
use velamen_testkit::pe::{AMD64, Blob, n32, with_data};

const EXPORTS: usize = DirectoryIndex::Export as usize;

/// Ordinals 10..=13: 10 and 13 are code, 11 is unused and 12 forwards to `NTDLL.RtlFoo`. Up to
/// four names, each with its address table index.
fn blob(names: &[(&str, u16)]) -> Blob {
    let mut d = Blob::new();
    d.u32(0x04, 0xDEAD_BEEF)
        .u16(0x08, 1)
        .u16(0x0A, 2)
        .u32(0x0C, 0x1200)
        .u32(0x10, 10)
        .u32(0x14, 4)
        .u32(0x18, n32(names.len()))
        .u32(0x1C, 0x1100)
        .u32(0x20, 0x1140)
        .u32(0x24, 0x1160);
    d.u32(0x100, 0x5000)
        .u32(0x104, 0)
        .u32(0x108, 0x1300)
        .u32(0x10C, 0x6000);
    for (i, &(name, index)) in names.iter().enumerate() {
        let at = 0x220 + i * 0x10;
        d.u32(0x140 + i * 4, 0x1000 + n32(at))
            .u16(0x160 + i * 2, index)
            .cstr(at, name);
    }
    d.cstr(0x200, "test.dll").cstr(0x300, "NTDLL.RtlFoo");
    d
}

pub(crate) fn sorted() -> Blob {
    blob(&[("Alpha", 3), ("Beta", 0), ("Fwd", 2)])
}

pub(crate) fn parse(d: &Blob) -> Vec<u8> {
    with_data(AMD64, d).dir(EXPORTS, 0x1000, 0x400).build()
}

#[test]
fn looks_up_by_name_and_ordinal() {
    let data = parse(&sorted());
    let pe = PeFile::parse(&data).unwrap();
    let exports = pe.exports().unwrap().unwrap();
    assert_eq!(exports.name, Some(c"test.dll"));
    assert_eq!(exports.ordinal_base, 10);
    assert_eq!(exports.version, (1, 2));
    assert_eq!(exports.time_date_stamp, 0xDEAD_BEEF);
    assert_eq!(exports.names().len(), 3);

    let beta = exports.by_name(b"Beta").unwrap().unwrap();
    assert_eq!(
        (beta.name, beta.ordinal, beta.target),
        (c"Beta", 10, ExportTarget::Rva(0x5000))
    );
    let alpha = exports.by_name(b"Alpha").unwrap().unwrap();
    assert_eq!(
        (alpha.ordinal, alpha.target),
        (13, ExportTarget::Rva(0x6000))
    );
    let ExportTarget::Forwarder(forwarder) = exports.by_name(b"Fwd").unwrap().unwrap().target
    else {
        panic!("Fwd is a forwarder");
    };
    assert_eq!(forwarder.raw, c"NTDLL.RtlFoo");
    assert_eq!(forwarder.module, b"NTDLL");
    assert_eq!(forwarder.symbol, ForwardedSymbol::Name(b"RtlFoo"));
    for missing in [&b"Gamma"[..], b"", b"alpha", b"Bet"] {
        assert_eq!(exports.by_name(missing).unwrap(), None);
    }

    assert_eq!(
        exports.by_ordinal(10).unwrap(),
        Some(ExportTarget::Rva(0x5000))
    );
    assert_eq!(exports.by_ordinal(11).unwrap(), None);
    assert!(matches!(
        exports.by_ordinal(12).unwrap(),
        Some(ExportTarget::Forwarder(_))
    ));
    assert_eq!(
        exports.by_ordinal(13).unwrap(),
        Some(ExportTarget::Rva(0x6000))
    );
    for outside in [0, 9, 14, u32::MAX] {
        assert_eq!(exports.by_ordinal(outside).unwrap(), None);
    }

    let names: Vec<_> = exports.names().map(|n| n.unwrap().name).collect();
    assert_eq!(names, [c"Alpha", c"Beta", c"Fwd"]);
}

#[test]
fn name_lookup_matches_the_loader_on_unsorted_tables() {
    let found = |names: &[(&'static str, u16)]| {
        let data = parse(&blob(names));
        let pe = PeFile::parse(&data).unwrap();
        let exports = pe.exports().unwrap().unwrap();
        assert_eq!(exports.names().count(), names.len());
        let mut found: Vec<_> = names
            .iter()
            .filter(|(name, _)| exports.by_name(name.as_bytes()).unwrap().is_some())
            .map(|&(name, _)| name)
            .collect();
        found.sort_unstable();
        found
    };
    // Binary search cannot find a name stored out of order, just as the loader cannot.
    assert_eq!(found(&[("Fwd", 2), ("Beta", 0), ("Alpha", 3)]), ["Beta"]);
    // The loader probes the lower middle of an even number of names.
    assert_eq!(
        found(&[("Beta", 0), ("Fwd", 2), ("Alpha", 3), ("Delta", 0)]),
        ["Beta", "Fwd"]
    );
}

/// Static imports into names stored at the slots of their indexes, with the slot each bound to
/// on build 26300, or `None` where the load failed.
#[test]
fn imports_bind_where_the_loader_bound_them() {
    /// A name, a hint and the slot.
    type Import = (&'static str, u16, Option<u32>);
    let measured: [(&[&str], &[Import]); 2] = [
        (
            &["Alpha", "Bravo", "Bravo", "Charlie"],
            &[
                ("Bravo", 1, Some(1)),
                ("Bravo", 2, Some(2)),
                ("Bravo", 0, Some(2)),
                ("Bravo", 3, Some(1)),
                ("Bravo", 4, Some(1)),
                ("Charlie", 0, Some(3)),
                ("Cat", 0, None),
            ],
        ),
        (
            &["Alpha", "Charlie", "Bravo", "Bravo"],
            &[
                ("Alpha", 1, Some(0)),
                ("Charlie", 0, None),
                ("Charlie", 4, Some(1)),
                ("Bravo", 0, Some(2)),
                ("Bravo", 1, None),
                ("Bravo", 4, None),
                ("Bravo", u16::MAX, None),
            ],
        ),
    ];
    for (table, imports) in measured {
        let named: Vec<(&str, u16)> = table.iter().copied().zip(0..).collect();
        let mut d = blob(&named);
        // Every slot in use, so each name leads to an export.
        d.u32(0x104, 0x5100);
        let data = parse(&d);
        let pe = PeFile::parse(&data).unwrap();
        let exports = pe.exports().unwrap().unwrap();
        for &(name, hint, slot) in imports {
            let bound = exports.by_import(hint, name.as_bytes()).unwrap();
            assert_eq!(
                bound.map(|export| export.ordinal - 10),
                slot,
                "{name} with hint {hint} into {table:?}"
            );
        }
    }
}

#[test]
fn reports_malformed_exports() {
    let error = |patch: &dyn Fn(&mut Blob)| {
        let mut d = sorted();
        patch(&mut d);
        let data = parse(&d);
        let pe = PeFile::parse(&data).unwrap();
        let exports = match pe.exports() {
            Ok(exports) => exports.unwrap(),
            Err(e) => return (e.structure(), e.kind()),
        };
        let e = exports.by_name(b"Beta").unwrap_err();
        (e.structure(), e.kind())
    };

    // An inflated function count makes the address table run past the file.
    assert_eq!(
        error(&|d| {
            d.u32(0x14, 0x4000_0000);
        }),
        (Structure::Exports, ErrorKind::Truncated)
    );
    assert_eq!(
        error(&|d| {
            d.u32(0x18, u32::MAX);
        })
        .1,
        if usize::BITS == 32 {
            ErrorKind::Overflow
        } else {
            ErrorKind::Truncated
        }
    );
    // The name ordinal indexes past the address table or an unused slot.
    assert_eq!(
        error(&|d| {
            d.u16(0x162, 9);
        }),
        (Structure::Exports, ErrorKind::IndexOutOfRange(9))
    );
    assert_eq!(
        error(&|d| {
            d.u16(0x162, 1);
        }),
        (Structure::Exports, ErrorKind::IndexOutOfRange(1))
    );
    // A forwarder string without a dot.
    assert_eq!(
        error(&|d| {
            d.u16(0x162, 2).cstr(0x300, "NODOT");
        }),
        (Structure::Exports, ErrorKind::InvalidValue(0x1300))
    );
    // A name RVA outside the image.
    assert_eq!(
        error(&|d| {
            d.u32(0x144, 0x9000);
        }),
        (Structure::Exports, ErrorKind::UnmappedRva(0x9000))
    );
}
