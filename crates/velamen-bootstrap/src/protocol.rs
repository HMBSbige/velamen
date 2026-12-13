//! The placeholder, its directory and the hooked syscall stub, shared with the runtime's own
//! module loader.

use crate::nt::{
    IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_SHARED, IMAGE_SCN_MEM_WRITE,
    PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_NOACCESS,
    PAGE_READONLY, PAGE_READWRITE, PAGE_SIZE, PAGE_WRITECOPY,
};

/// `LoaderFlags` value that identifies a placeholder.
pub const MARKER: u32 = 0x4E4D_4C56;
/// Name of the placeholder's only section.
pub const SECTION_NAME: [u8; 8] = *b".vlmnplh";
/// Characteristics of the placeholder's only section: readable, writable, executable and
/// initialized data.
pub const SECTION_CHARACTERISTICS: u32 = 0xE000_0040;
/// `e_lfanew` of a placeholder, but for one of an image aligned below a page, whose headers are
/// as small as they can be.
pub const PE_HEADER_OFFSET: usize = 0x100;
/// The smallest `SizeOfHeaders` of a placeholder, with the same exception.
pub const MIN_HEADERS: u32 = 0x400;
/// Raw size of the placeholder's only section.
pub const SECTION_RAW_SIZE: u32 = 0x200;
/// Offset and size, in the section, of the import descriptors: one for
/// `ntdll!ZwOpenFile` and the terminator.
pub const IMPORTS: (u32, u32) = (0x20, 0x28);
/// Offset and size, in the section, of the relocation block, which has no fixup and names the
/// page the section starts in.
pub const RELOCATIONS: (u32, u32) = (0x10, 0x0C);
/// Offset of [`NONCE_MAGIC`] in the section; the nonce follows it.
pub const NONCE_OFFSET: u32 = 0x80;
/// Magic that precedes the nonce; its bytes spell `VLMNPLHD`.
pub const NONCE_MAGIC: u64 = u64::from_le_bytes(*b"VLMNPLHD");
/// Prefix of a private placeholder directory, `%TEMP%\velamen-<pid>-<nonce in hex>`.
pub const DIRECTORY_PREFIX: &str = "velamen-";

/// Length of the `NtMapViewOfSection` syscall stub a hook copies.
pub const PROLOGUE_LEN: usize = 24;

#[expect(clippy::cast_possible_truncation, reason = "a page is 4 KiB")]
const PAGE: u32 = PAGE_SIZE as u32;

/// The raw placeholder section at `section_rva` with `nonce`. Its imports and relocations keep
/// a placeholder that no hook fills a well-formed module, unless the image ends before them.
#[must_use]
pub fn section(section_rva: u32, nonce: u64) -> [u8; SECTION_RAW_SIZE as usize] {
    const LOOKUP: u32 = 0x48;
    const ADDRESSES: u32 = 0x58;
    const MODULE: u32 = 0x60;
    const SYMBOL: u32 = 0x70;
    let rva = |offset: u32| section_rva.saturating_add(offset);
    let mut raw = [0; SECTION_RAW_SIZE as usize];
    // Every offset is a constant inside the array, which the tests check.
    let mut put = |offset: u32, bytes: &[u8]| {
        let start = offset as usize;
        if let Some(slot) = raw.get_mut(start..start + bytes.len()) {
            slot.copy_from_slice(bytes);
        }
    };
    // mov rax, 1; ret
    put(0, &[0x48, 0xC7, 0xC0, 1, 0, 0, 0, 0xC3]);
    // Windows does not relocate an image one of whose blocks names a page that reaches past the
    // image (measured on build 26300); a section aligned below a page may start inside its last
    // page.
    put(RELOCATIONS.0, &(section_rva & !(PAGE - 1)).to_le_bytes());
    put(RELOCATIONS.0 + 4, &RELOCATIONS.1.to_le_bytes());
    put(IMPORTS.0, &rva(LOOKUP).to_le_bytes());
    put(IMPORTS.0 + 12, &rva(MODULE).to_le_bytes());
    put(IMPORTS.0 + 16, &rva(ADDRESSES).to_le_bytes());
    put(LOOKUP, &u64::from(rva(SYMBOL)).to_le_bytes());
    put(ADDRESSES, &u64::from(rva(SYMBOL)).to_le_bytes());
    put(MODULE, b"ntdll.dll\0");
    put(SYMBOL + 2, b"ZwOpenFile\0");
    put(NONCE_OFFSET, &NONCE_MAGIC.to_le_bytes());
    put(NONCE_OFFSET + 8, &nonce.to_le_bytes());
    raw
}

/// The protection Windows gives the pages of an image section with `characteristics` when it
/// maps an image file (measured on build 26300): only the execute, read, write and shared bits
/// count, and a writable section is copy-on-write unless it is shared.
#[must_use]
pub fn section_protection(characteristics: u32) -> u32 {
    let has = |flag: u32| characteristics & flag != 0;
    match (
        has(IMAGE_SCN_MEM_WRITE),
        has(IMAGE_SCN_MEM_EXECUTE),
        has(IMAGE_SCN_MEM_READ),
    ) {
        (true, true, _) if has(IMAGE_SCN_MEM_SHARED) => PAGE_EXECUTE_READWRITE,
        (true, true, _) => PAGE_EXECUTE_WRITECOPY,
        (true, false, _) if has(IMAGE_SCN_MEM_SHARED) => PAGE_READWRITE,
        (true, false, _) => PAGE_WRITECOPY,
        (false, true, true) => PAGE_EXECUTE_READ,
        (false, true, false) => PAGE_EXECUTE,
        (false, false, true) => PAGE_READONLY,
        (false, false, false) => PAGE_NOACCESS,
    }
}

/// Whether `bytes` is the accepted `NtMapViewOfSection` syscall stub.
///
/// The shape is `mov r10, rcx; mov eax, ssn; test byte ptr [0x7ffe0308], 1; jne +3;
/// syscall; ret; int 2e; ret`, with any system service number.
#[must_use]
pub fn is_supported_prologue(bytes: &[u8]) -> bool {
    const TAIL: [u8; 16] = [
        0xF6, 0x04, 0x25, 0x08, 0x03, 0xFE, 0x7F, 0x01, 0x75, 0x03, 0x0F, 0x05, 0xC3, 0xCD, 0x2E,
        0xC3,
    ];
    bytes.starts_with(&[0x4C, 0x8B, 0xD1, 0xB8])
        && bytes.get(8..PROLOGUE_LEN) == Some(TAIL.as_slice())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KNOWN: [u8; PROLOGUE_LEN] = [
        0x4C, 0x8B, 0xD1, 0xB8, 0x55, 0x00, 0x00, 0x00, 0xF6, 0x04, 0x25, 0x08, 0x03, 0xFE, 0x7F,
        0x01, 0x75, 0x03, 0x0F, 0x05, 0xC3, 0xCD, 0x2E, 0xC3,
    ];

    #[test]
    fn the_accepted_shape_accepts_any_service_number() {
        assert!(is_supported_prologue(&KNOWN));
        let mut other = KNOWN;
        other[4] = 0x12;
        other[5] = 0x34;
        assert!(is_supported_prologue(&other));
    }

    #[test]
    fn changed_or_short_shapes_are_rejected() {
        let mut changed = KNOWN;
        changed[0] = 0x90;
        assert!(!is_supported_prologue(&changed));
        let mut tail = KNOWN;
        tail[20] = 0x90;
        assert!(!is_supported_prologue(&tail));
        assert!(!is_supported_prologue(&KNOWN[..23]));
        assert!(!is_supported_prologue(b""));
    }

    #[test]
    fn sections_get_the_protection_of_a_mapped_image_file() {
        for (characteristics, protection) in [
            (0x0000_0040, PAGE_NOACCESS),
            (0x1000_0040, PAGE_NOACCESS),
            (0x2000_0020, PAGE_EXECUTE),
            (0x3000_0020, PAGE_EXECUTE),
            (0x4000_0040, PAGE_READONLY),
            (0x4200_0040, PAGE_READONLY),
            (0x6000_0020, PAGE_EXECUTE_READ),
            (0x8000_0040, PAGE_WRITECOPY),
            (0x9000_0040, PAGE_READWRITE),
            (0xA000_0040, PAGE_EXECUTE_WRITECOPY),
            (0xB000_0040, PAGE_EXECUTE_READWRITE),
            (0xC000_0080, PAGE_WRITECOPY),
            (0xC800_0040, PAGE_WRITECOPY),
            (0xD000_0040, PAGE_READWRITE),
            (0xE000_0040, PAGE_EXECUTE_WRITECOPY),
            (0xF000_0040, PAGE_EXECUTE_READWRITE),
        ] {
            assert_eq!(
                section_protection(characteristics),
                protection,
                "{characteristics:#010x}"
            );
        }
    }

    #[test]
    fn the_section_holds_every_part_at_its_offset() {
        let raw = section(0x1000, 0x0123_4567_89AB_CDEF);
        let u32_at =
            |offset: usize| u32::from_le_bytes(raw[offset..offset + 4].try_into().unwrap());
        assert_eq!(&raw[..8], &[0x48, 0xC7, 0xC0, 1, 0, 0, 0, 0xC3]);
        assert_eq!([u32_at(0x10), u32_at(0x14)], [0x1000, RELOCATIONS.1]);
        assert_eq!(
            [u32_at(0x20), u32_at(0x2C), u32_at(0x30)],
            [0x1048, 0x1060, 0x1058]
        );
        assert_eq!([u32_at(0x48), u32_at(0x58)], [0x1070, 0x1070]);
        assert_eq!(&raw[0x60..0x6A], b"ntdll.dll\0");
        assert_eq!(&raw[0x72..0x7D], b"ZwOpenFile\0");
        assert_eq!(&raw[0x80..0x88], &NONCE_MAGIC.to_le_bytes());
        assert_eq!(&raw[0x88..0x90], &0x0123_4567_89AB_CDEF_u64.to_le_bytes());
        assert!(raw[0x90..].iter().all(|&byte| byte == 0));
    }

    #[test]
    fn the_relocation_block_names_the_page_the_section_starts_in() {
        let raw = section(0x1400, 1);
        let u32_at =
            |offset: usize| u32::from_le_bytes(raw[offset..offset + 4].try_into().unwrap());
        assert_eq!([u32_at(0x10), u32_at(0x20)], [0x1000, 0x1448]);
    }
}
