//! Locating synthetic products in memory and range by range, with the same verdict.

#[cfg(test)]
mod fixture;

use velamen_format::{DESCRIPTOR_LEN, Descriptor, MAX_FILE_LEN, descriptor_flags};
use velamen_product::{DESCRIPTOR_SECTION, ProductError, locate, locate_in};
use velamen_testkit::pe::{NT_HEADERS, OPTIONAL_HEADER};

use crate::fixture::{
    ADDED_RAW, ADDED_RVA, ADDED_SECTION, CODE, CODE_RAW, CODE_SECTION, DATA_SECTION, ENTRY_POINT,
    Failure, ORIGINAL_ENTRY, PACKAGE, SECTION_TABLE, SECTION_TABLE_END, SECURITY_DIRECTORY,
    changed, damages, descriptor, locate_file, product, put, range, u32_bytes, with_data_section,
};

#[test]
fn a_product_is_located_from_its_headers_and_descriptor() {
    let bytes = product();
    let located = locate(&bytes).unwrap();
    assert_eq!(located.section.name, DESCRIPTOR_SECTION);
    assert_eq!(located.descriptor, descriptor());
    assert_eq!(located.package, &bytes[PACKAGE]);
    assert_eq!(located.runtime_code, CODE);

    let (mut nt, mut reads) = (Vec::new(), Vec::new());
    let headers = locate_file(&bytes, &mut nt, &mut reads).unwrap();
    assert_eq!(headers.section, located.section);
    assert_eq!(headers.placement.descriptor, descriptor());
    assert_eq!(headers.placement.package, range(&PACKAGE));
    let code = ADDED_RAW.start + DESCRIPTOR_LEN;
    assert_eq!(
        headers.placement.runtime_code,
        range(&(code..code + CODE.len()))
    );
    let expected = [
        0..64,
        NT_HEADERS..OPTIONAL_HEADER,
        OPTIONAL_HEADER..SECTION_TABLE,
        SECTION_TABLE..SECTION_TABLE_END,
        ADDED_RAW.start..ADDED_RAW.start + DESCRIPTOR_LEN,
    ]
    .map(|read| range(&read));
    assert_eq!(reads, expected);
    assert_eq!(headers.entry_image_end(), CODE_RAW.end as u64);
    assert_eq!(headers.entry_end(), ADDED_RAW.start as u64);

    // A certificate table right after the package is where signing puts it.
    let mut signed = bytes;
    let table = signed.len();
    signed.extend_from_slice(b"\x10\0\0\0\x00\x02\x02\0PKCS #7.");
    let directory = [u32_bytes(table), u32_bytes(16)].concat();
    put(&mut signed, SECURITY_DIRECTORY, &directory);
    assert_eq!(locate(&signed).unwrap().package, &signed[PACKAGE]);
    let headers = locate_file(&signed, &mut nt, &mut Vec::new()).unwrap();
    assert_eq!(headers.placement.package, range(&PACKAGE));
}

#[test]
fn a_layout_only_product_starts_at_the_original_entry_point() {
    // As the packer writes it with --layout-only: no runtime code, a data section.
    let bare = Descriptor {
        flags: 0,
        runtime_rva: 0,
        runtime_len: 0,
        ..descriptor()
    };
    let mut layout_only = changed(ENTRY_POINT, &ORIGINAL_ENTRY.to_le_bytes());
    put(
        &mut layout_only,
        ADDED_SECTION + 8,
        &u32_bytes(DESCRIPTOR_LEN),
    );
    put(
        &mut layout_only,
        ADDED_SECTION + 36,
        &DATA_SECTION.to_le_bytes(),
    );
    put(&mut layout_only, ADDED_RAW.start, &bare.encode());
    let unflagged = Descriptor {
        flags: 0,
        ..descriptor()
    };
    let mut with_code = changed(ENTRY_POINT, &ORIGINAL_ENTRY.to_le_bytes());
    put(&mut with_code, ADDED_RAW.start, &unflagged.encode());
    for (bytes, expected) in [(&layout_only, bare), (&with_code, unflagged)] {
        assert_eq!(locate(bytes).unwrap().descriptor, expected);
        let mut nt = Vec::new();
        let headers = locate_file(bytes, &mut nt, &mut Vec::new()).unwrap();
        assert_eq!(headers.placement.descriptor, expected);
    }

    for mut bytes in [layout_only, with_code] {
        put(
            &mut bytes,
            ENTRY_POINT,
            &(ORIGINAL_ENTRY + 0x10).to_le_bytes(),
        );
        assert_eq!(
            locate(&bytes).unwrap_err(),
            ProductError::EntryPointMismatch
        );
        let mut nt = Vec::new();
        assert_eq!(
            locate_file(&bytes, &mut nt, &mut Vec::new()).unwrap_err(),
            ProductError::EntryPointMismatch
        );
    }
}

#[test]
fn a_tls_entry_product_starts_at_the_original_entry_point() {
    let mut bytes = changed(ENTRY_POINT, &ORIGINAL_ENTRY.to_le_bytes());
    put(
        &mut bytes,
        ADDED_RAW.start + 15,
        &[descriptor_flags::TLS_ENTRY],
    );
    let expected = Descriptor {
        flags: descriptor_flags::TLS_ENTRY,
        ..descriptor()
    };
    assert_eq!(locate(&bytes).unwrap().descriptor, expected);
    let mut nt = Vec::new();
    let headers = locate_file(&bytes, &mut nt, &mut Vec::new()).unwrap();
    assert_eq!(headers.placement.descriptor, expected);

    // The callback the preloader continues to lies in the entry's image.
    let mut chained = bytes.clone();
    put(
        &mut chained,
        ADDED_RAW.start + 28,
        &(ADDED_RVA - 1).to_le_bytes(),
    );
    assert_eq!(
        locate(&chained).unwrap().descriptor.tls_callback,
        ADDED_RVA - 1
    );
    put(&mut chained, ADDED_RAW.start + 28, &ADDED_RVA.to_le_bytes());
    assert_eq!(
        locate(&chained).unwrap_err(),
        ProductError::TlsCallbackOutsideImage
    );

    put(
        &mut bytes,
        ENTRY_POINT,
        &(ORIGINAL_ENTRY + 0x10).to_le_bytes(),
    );
    assert_eq!(
        locate(&bytes).unwrap_err(),
        ProductError::EntryPointMismatch
    );

    // The runtime code a TLS callback runs must be executable and read-only.
    let mut writable = changed(ENTRY_POINT, &ORIGINAL_ENTRY.to_le_bytes());
    put(
        &mut writable,
        ADDED_RAW.start + 15,
        &[descriptor_flags::TLS_ENTRY],
    );
    put(
        &mut writable,
        ADDED_SECTION + 36,
        &(CODE_SECTION | 0x8000_0000).to_le_bytes(),
    );
    assert_eq!(
        locate(&writable).unwrap_err(),
        ProductError::RuntimeNotExecutable
    );
}

#[test]
fn the_entrys_sections_may_lie_in_any_order_before_the_added_one() {
    // The data section's raw data before the code section's, which ends right where the
    // added section's starts; a data section without raw data; an original entry point
    // right before the added section.
    let mut out_of_order = with_data_section(&CODE_RAW);
    put(
        &mut out_of_order,
        SECTION_TABLE + 20,
        &u32_bytes(ADDED_RAW.start - CODE_RAW.len()),
    );
    let products = [
        out_of_order,
        with_data_section(&(0..0)),
        changed(ADDED_RAW.start + 16, &(ADDED_RVA - 1).to_le_bytes()),
    ];
    for bytes in products {
        assert_eq!(locate(&bytes).unwrap().package, &bytes[PACKAGE]);
        let mut nt = Vec::new();
        let headers = locate_file(&bytes, &mut nt, &mut Vec::new()).unwrap();
        assert_eq!(headers.placement.package, range(&PACKAGE));
        assert_eq!(headers.entry_end(), ADDED_RAW.start as u64);
    }
}

#[test]
fn every_damage_gets_its_error_in_memory_and_from_the_file_alike() {
    for (what, bytes, expected) in damages() {
        let in_memory = locate(&bytes).map(|_| ()).expect_err(what);
        assert!(expected.holds(in_memory), "{what}: {in_memory:?}");
        let mut nt = Vec::new();
        let mut reads = Vec::new();
        let from_file = locate_file(&bytes, &mut nt, &mut reads).unwrap_err();
        assert_eq!(from_file, in_memory, "{what}");
        let last = reads.last().unwrap();
        assert!(
            last.end <= (ADDED_RAW.start + DESCRIPTOR_LEN) as u64,
            "{what}: {reads:?}"
        );
    }
}

#[test]
fn a_file_at_the_size_limit_is_refused_unread() {
    for len in [MAX_FILE_LEN, u64::MAX] {
        let mut nt = vec![1, 2, 3];
        let result = locate_in(len, &mut nt, |_, _| -> Result<(), Failure> {
            panic!("a file of {len} bytes was read")
        });
        assert!(matches!(result, Ok(Err(ProductError::TooLarge))));
        assert_eq!(nt, Vec::<u8>::new());
    }
}

#[test]
fn a_failed_read_ends_locating() {
    let bytes = product();
    // Five reads locate the product.
    for failing in 1..=5 {
        let mut calls = 0;
        let mut nt = Vec::new();
        let result = locate_in(bytes.len() as u64, &mut nt, |offset, buf| {
            calls += 1;
            if calls == failing {
                return Err(Failure::Read(calls));
            }
            let start = usize::try_from(offset).unwrap();
            buf.copy_from_slice(&bytes[start..start + buf.len()]);
            Ok(())
        });
        assert!(matches!(result, Err(Failure::Read(call)) if call == failing));
        assert_eq!(calls, failing);
    }
}
