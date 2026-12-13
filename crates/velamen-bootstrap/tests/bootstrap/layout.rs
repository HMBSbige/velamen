use std::fs;

use crate::common;

const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
const DIRECTORY_IMPORT: usize = 1;
const DIRECTORY_BASE_RELOC: usize = 5;
const DIRECTORY_TLS: usize = 9;

struct Section {
    name: String,
    characteristics: u32,
}

#[test]
fn the_bootstrap_dll_is_a_read_only_code_blob() {
    let artifacts = common::test_artifacts();
    let bytes = fs::read(&artifacts.bootstrap).expect("read the bootstrap dll");
    assert_eq!(
        directory(&bytes, DIRECTORY_IMPORT).0,
        0,
        "the outer layer must not depend on the CRT or any import library"
    );
    let sections = sections(&bytes);
    for section in &sections {
        assert_eq!(
            section.characteristics & IMAGE_SCN_MEM_WRITE,
            0,
            "section {} is writable ({:#x})",
            section.name,
            section.characteristics
        );
        assert_ne!(
            section.name, ".tls",
            "the bootstrap must not use static TLS"
        );
    }
    assert!(
        sections.iter().any(|section| section.name == ".text"),
        "the bootstrap must have code: {:?}",
        names(&sections)
    );
    assert!(
        sections.iter().any(|section| section.name == ".rdata"),
        "the bootstrap must have read-only data: {:?}",
        names(&sections)
    );
    assert_eq!(
        directory(&bytes, DIRECTORY_TLS).0,
        0,
        "the bootstrap must not declare a TLS directory"
    );
    assert_eq!(
        directory(&bytes, DIRECTORY_BASE_RELOC).1,
        0,
        "the bootstrap code must not need base relocations"
    );
}

fn names(sections: &[Section]) -> Vec<&str> {
    sections
        .iter()
        .map(|section| section.name.as_str())
        .collect()
}

fn sections(bytes: &[u8]) -> Vec<Section> {
    let nt = common::nt_offset(bytes);
    let count = usize::from(common::u16_at(bytes, nt + 6));
    let optional_size = usize::from(common::u16_at(bytes, nt + 20));
    let table = nt + 24 + optional_size;
    (0..count)
        .map(|index| {
            let offset = table + index * 40;
            let name = bytes[offset..offset + 8]
                .iter()
                .copied()
                .take_while(|byte| *byte != 0)
                .map(char::from)
                .collect();
            Section {
                name,
                characteristics: common::u32_at(bytes, offset + 36),
            }
        })
        .collect()
}

fn directory(bytes: &[u8], index: usize) -> (u32, u32) {
    let offset = common::nt_offset(bytes) + 24 + 112 + index * 8;
    (
        common::u32_at(bytes, offset),
        common::u32_at(bytes, offset + 4),
    )
}
