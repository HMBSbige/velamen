use std::io::Cursor;
use std::ops::Range;

use velamen_format::{ContentError, FormatError, HEADER_LEN, Lookup, Package};
use velamen_pe::write::checksum;
use velamen_testkit::pe::sign;
use velamen_testkit::utf16;

use super::fixture::{CHECK_SUM, ENTRY_POINT, Fixture, Recorder, exe, image_end};
use super::{Mismatch, ProductFailure};
use crate::dotnet::bundle::fixture::synthetic;
use crate::dotnet::bundle::{BUNDLE_SIGNATURE, find_marker};
use crate::source::PIECE_LEN;

/// A file spanning many pieces, with a partial last one.
const NOISE: u64 = (4 << 20) + 12_345;

fn mismatch(fixture: &Fixture, product: Vec<u8>) -> Mismatch {
    match fixture.check(&mut Cursor::new(product)) {
        Err(ProductFailure::Mismatch(mismatch)) => mismatch,
        other => panic!("expected a mismatch, got {other:?}"),
    }
}

fn data_range(fixture: &Fixture, product: &[u8], path: &str) -> Range<usize> {
    let start = usize::try_from(fixture.plan.descriptor().package_offset).unwrap();
    let package = Package::parse(&product[start..]).unwrap();
    let Lookup::Entry(entry) = package.index().find(&utf16(path)) else {
        panic!("{path} is missing");
    };
    let range = entry.data_range().unwrap();
    start + usize::try_from(range.start).unwrap()..start + usize::try_from(range.end).unwrap()
}

#[test]
fn reads_the_product_back_once_in_bounded_pieces() {
    for check_sum in [0, 0x1234] {
        let mut fixture = Fixture::new(exe(check_sum, b"overlay"), b"runtime code", NOISE);
        let mut file = Recorder::new(Cursor::new(Vec::new()));
        fixture.write(&mut file).unwrap();
        let len = fixture.plan.product_len();
        // The package header for the index digest; for a checksum, the whole file once.
        let written = file.take();
        let summed = if check_sum == 0 { 0 } else { len };
        assert_eq!(written.bytes, HEADER_LEN as u64 + summed);
        assert!(written.largest <= PIECE_LEN, "{written:?}");

        fixture.check(&mut file).unwrap();
        // One pass over the file, and the headers, the descriptor and the index.
        let checked = file.take();
        assert!(checked.largest <= PIECE_LEN, "{checked:?}");
        assert!(
            (len..len + 0x1000).contains(&checked.bytes),
            "{checked:?} for {len} bytes"
        );

        let product = file.inner.into_inner();
        assert_eq!(product.len() as u64, len);
        let stored = u32::from_le_bytes(*product[CHECK_SUM..].first_chunk().unwrap());
        let expected = if check_sum == 0 {
            0
        } else {
            checksum(&product, CHECK_SUM)
        };
        assert_eq!(stored, expected);
    }
}

#[test]
fn every_part_is_checked_as_read_back() {
    let mut fixture = Fixture::new(exe(0, &[0x55; 0x123]), b"runtime code", NOISE);
    let product = fixture.product();
    fixture.check(&mut Cursor::new(product.clone())).unwrap();
    let vlmn = fixture.plan.sections()[0];
    let section = usize::try_from(vlmn.pointer_to_raw_data).unwrap()
        ..usize::try_from(vlmn.pointer_to_raw_data + vlmn.size_of_raw_data).unwrap();
    let package = usize::try_from(fixture.plan.descriptor().package_offset).unwrap();
    let noise = data_range(&fixture, &product, r"data\large.bin");
    let text = data_range(&fixture, &product, r"data\设置.json");
    assert!(fixture.plan.kept_len() < section.start);
    let original: fn(&Mismatch) -> bool = |m| matches!(m, Mismatch::Original(_));
    let padding: fn(&Mismatch) -> bool = |m| matches!(m, Mismatch::Padding(_));
    let digest: fn(&Mismatch) -> bool =
        |m| matches!(m, Mismatch::Content(ContentError::DigestMismatch { .. }));
    let zero: fn(&Mismatch) -> bool =
        |m| matches!(m, Mismatch::Content(ContentError::NonZeroPadding { .. }));
    let cases = [
        (image_end() + 7, original),
        (CHECK_SUM, original),
        (ENTRY_POINT, |m| {
            *m == Mismatch::Planned("AddressOfEntryPoint")
        }),
        (fixture.plan.kept_len(), padding),
        (section.start + 48, |m| {
            *m == Mismatch::Planned("the descriptor")
        }),
        (section.start + 80 + 3, |m| {
            *m == Mismatch::Planned("the runtime code")
        }),
        (section.start + 80 + 12, padding),
        (section.end, padding),
        (package + HEADER_LEN + 1, |m| {
            *m == Mismatch::Index(FormatError::IndexDigestMismatch)
        }),
        (noise.start, digest),
        (noise.end - 1, digest),
        (noise.end, zero),
        (text.end, zero),
        (product.len() - 1, zero),
    ];
    for (offset, expected) in cases {
        let mut changed = product.clone();
        changed[offset] ^= 0x01;
        let found = mismatch(&fixture, changed);
        assert!(expected(&found), "byte {offset:#x}: {found:?}");
    }
    let planned = product.len() as u64;
    let mut short = product.clone();
    short.pop();
    assert_eq!(
        mismatch(&fixture, short),
        Mismatch::Length {
            len: planned - 1,
            planned
        }
    );
    let mut long = product;
    long.push(0);
    assert_eq!(
        mismatch(&fixture, long),
        Mismatch::Length {
            len: planned + 1,
            planned
        }
    );
}

#[test]
fn a_recomputed_checksum_covers_the_whole_file() {
    let mut fixture = Fixture::new(exe(0x1234, b"overlay"), b"", NOISE);
    let product = fixture.product();
    fixture.check(&mut Cursor::new(product.clone())).unwrap();
    let noise = data_range(&fixture, &product, r"data\large.bin");
    for offset in [CHECK_SUM, CHECK_SUM + 3, noise.start + 0x1_2345] {
        let mut changed = product.clone();
        changed[offset] ^= 0x80;
        assert_eq!(mismatch(&fixture, changed), Mismatch::CheckSum);
    }
}

fn bundled(overlay: usize) -> Vec<u8> {
    let files: &[(&str, u8, &[u8])] = &[
        ("app.dll", 1, b"MZ managed"),
        ("app.runtimeconfig.json", 4, b"{}"),
    ];
    synthetic(&exe(0, &vec![0x5A; overlay]), (6, 0), 0, files)
}

#[test]
fn a_bundle_is_read_from_the_product() {
    // The second marker ends one byte into the second piece read.
    let straddling = PIECE_LEN - (8 + BUNDLE_SIGNATURE.len() - 1) - image_end();
    for overlay in [0, straddling] {
        let mut fixture = Fixture::new(bundled(overlay), b"", 0x1000);
        let product = fixture.product();
        fixture.check(&mut Cursor::new(product.clone())).unwrap();
        let marker = find_marker(&product).unwrap();
        assert_eq!(Some(marker), find_marker(&fixture.entry));
        assert_eq!(marker.position, image_end() + overlay);
        // The manifest and the bundled bytes are original bytes, checked first.
        let header = usize::try_from(marker.header_offset).unwrap();
        for offset in [
            marker.position,
            marker.position + 8,
            header + 9,
            image_end() + overlay + 48,
        ] {
            let mut changed = product.clone();
            changed[offset] ^= 0x01;
            let found = mismatch(&fixture, changed);
            assert!(matches!(found, Mismatch::Original(_)), "{found:?}");
        }
    }
}

#[test]
fn a_bundle_must_not_reach_into_the_removed_signature() {
    // The marker found in the certificate table is gone from the product.
    let mut entry = exe(0, b"overlay");
    let mut payload = (image_end() as u64).to_le_bytes().to_vec();
    payload.extend_from_slice(&BUNDLE_SIGNATURE);
    sign(&mut entry, &payload);
    let mut fixture = Fixture::new(entry, b"", 0x1000);
    assert!(fixture.plan.certificate_removed());
    let product = fixture.product();
    assert_eq!(mismatch(&fixture, product), Mismatch::BundleMarker);

    // A header and manifest in the certificate table are gone too.
    let bundle = bundled(0);
    let marker = find_marker(&bundle).unwrap();
    let header = usize::try_from(marker.header_offset).unwrap();
    let mut entry = bundle[..header].to_vec();
    let moved = sign(&mut entry, &bundle[header..]);
    entry[marker.position..marker.position + 8].copy_from_slice(&(moved as u64).to_le_bytes());
    let mut fixture = Fixture::new(entry, b"", 0x1000);
    let product = fixture.product();
    assert_eq!(mismatch(&fixture, product), Mismatch::BundleManifest);

    // So are an entry's bytes that run into the table.
    let mut entry = bundled(0);
    let record = entry.len() - (8 * 3 + 1 + 1 + "app.runtimeconfig.json".len());
    sign(&mut entry, b"PKCS7 signature stand-in");
    let offset = u64::from_le_bytes(*entry[record..].first_chunk().unwrap());
    let size = entry.len() as u64 - offset;
    entry[record + 8..record + 16].copy_from_slice(&size.to_le_bytes());
    let mut fixture = Fixture::new(entry, b"", 0x1000);
    let product = fixture.product();
    assert_eq!(
        mismatch(&fixture, product),
        Mismatch::BundleEntry("app.runtimeconfig.json".into())
    );
}
