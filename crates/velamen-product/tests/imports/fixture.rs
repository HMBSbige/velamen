use std::collections::TryReserveError;
use std::ops::Range;

use velamen_format::{DESCRIPTOR_LEN, Descriptor};
use velamen_pe::PeFile;
use velamen_product::{
    EntryImage, ImportRedirectError, Inconsistency, PieceKind, PlanError, ProductPlan, RuntimeCode,
    locate_in, plan_product,
};
use velamen_testkit::pe::{AMD64, Blob, Image, Section};

pub(crate) const IMAGE_BASE: u64 = 0x1_4000_0000;
pub(crate) const PACKAGE_IAT: [u32; 2] = [0x20A0, 0x20A8];
pub(crate) const SECRET_HINT: u16 = 9;
/// The end of the entry's image, where the added sections start.
pub(crate) const IMAGE_END: u32 = 0x4000;
pub(crate) const PRELOADER: u32 = 0x20;
/// The runtime code: an entry at its start and a preloader at [`PRELOADER`].
pub(crate) const CODE: [u8; 0x40] = [0xC3; 0x40];

const OPT_IMPORT: usize = 1;
const OPT_BASERELOC: usize = 5;
const OPT_TLS: usize = 9;
const OPT_LOAD_CONFIG: usize = 10;
/// `CODE | EXECUTE | READ`.
const TEXT: u32 = 0x6000_0020;
/// `INITIALIZED_DATA | READ | WRITE`.
const DATA: u32 = 0xC000_0040;

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Options {
    pub(crate) tls: bool,
    pub(crate) guarded: bool,
    pub(crate) stride_five: bool,
}

pub(crate) fn runtime(preloader: bool) -> RuntimeCode<'static> {
    RuntimeCode {
        code: &CODE,
        entry: Some(0),
        preloader: preloader.then_some(PRELOADER),
    }
}

/// Writes the product as the packer does, with zeros for the package.
pub(crate) fn product(
    entry: &[u8],
    modules: &[&str],
    runtime: RuntimeCode<'static>,
) -> Result<(ProductPlan<'static>, Vec<u8>), PlanError> {
    let image = EntryImage::new(PeFile::parse(entry).unwrap()).unwrap();
    let plan = plan_product(&image, runtime, modules, 0x100)?;
    let mut out = Vec::new();
    for piece in plan.pieces(entry) {
        assert_eq!(piece.offset, out.len() as u64);
        match piece.kind {
            PieceKind::Entry(bytes) | PieceKind::Planned { bytes, .. } => {
                out.extend_from_slice(bytes);
            }
            PieceKind::Zeros(len) => out.resize(out.len() + usize::try_from(len).unwrap(), 0),
            PieceKind::CheckSum => out.extend_from_slice(&[0; 4]),
        }
    }
    out.resize(usize::try_from(plan.product_len()).unwrap(), 0);
    Ok((plan, out))
}

pub(crate) fn redirect(
    entry: &[u8],
    modules: &[&str],
) -> Result<(ProductPlan<'static>, Vec<u8>), PlanError> {
    product(entry, modules, runtime(true))
}

pub(crate) const PACKAGE_MODULES: &[&str] = &["util"];

pub(crate) fn redirect_error(entry: &[u8]) -> ImportRedirectError {
    match redirect(entry, PACKAGE_MODULES) {
        Err(PlanError::ImportRedirect(error)) => error,
        other => panic!("expected an import redirection error, got {other:?}"),
    }
}

pub(crate) fn inconsistencies(product: &[u8]) -> Vec<Inconsistency> {
    checked_reads(product).0
}

pub(crate) fn checked_reads(product: &[u8]) -> (Vec<Inconsistency>, Vec<Range<u64>>) {
    let read = |offset: u64, buf: &mut [u8]| {
        let start = usize::try_from(offset).unwrap();
        buf.copy_from_slice(&product[start..start + buf.len()]);
        Ok::<_, TryReserveError>(())
    };
    let mut nt = Vec::new();
    let headers = locate_in(product.len() as u64, &mut nt, read)
        .unwrap()
        .unwrap();
    let mut reads = Vec::new();
    let found = headers
        .inconsistencies(|offset, buf| {
            reads.push(offset..offset + buf.len() as u64);
            read(offset, buf)
        })
        .unwrap();
    (found, reads)
}

pub(crate) fn change_descriptor(
    plan: &ProductPlan<'_>,
    product: &mut [u8],
    change: impl FnOnce(&mut Descriptor),
) {
    let mut descriptor = *plan.descriptor();
    change(&mut descriptor);
    let at = usize::try_from(plan.descriptor_offset()).unwrap();
    product[at..at + DESCRIPTOR_LEN].copy_from_slice(&descriptor.encode());
}

pub(crate) fn u64_at(pe: &PeFile<'_>, rva: u32) -> u64 {
    u64::from_le_bytes(*pe.read_rva(rva, 8).unwrap().first_chunk().unwrap())
}

pub(crate) fn rva(va: u64) -> u32 {
    u32::try_from(va - IMAGE_BASE).unwrap()
}

/// The entry: `.text`, `.data` with the imports, TLS and load configuration, and `.reloc`,
/// with three free section header slots.
pub(crate) fn image(options: Options) -> Vec<u8> {
    image_with(options, |image| image)
}

pub(crate) fn image_with(options: Options, change: impl FnOnce(Image) -> Image) -> Vec<u8> {
    let mut image = Image::new(AMD64)
        .base(IMAGE_BASE)
        .entry_point(0x1000)
        .size_of_code(0x200)
        .dll_characteristics(if options.guarded { 0xC160 } else { 0x8160 })
        .with_section(
            Section::new(".text", 0x1000, vec![0xC3; 0x200])
                .raw(0x400, 0x200)
                .characteristics(TEXT),
        )
        .with_section(
            Section::new(".data", 0x2000, data(options).0)
                .raw(0x600, 0x800)
                .characteristics(DATA),
        )
        .with_section(
            Section::new(".reloc", 0x3000, relocations().0)
                .virtual_size(0x100)
                .raw(0xE00, 0x200),
        )
        .dir(OPT_IMPORT, 0x2000, 60)
        .dir(OPT_BASERELOC, 0x3000, 36);
    if options.tls {
        image = image.dir(OPT_TLS, 0x2200, 40);
    }
    if options.guarded {
        image = image.dir(OPT_LOAD_CONFIG, 0x2300, 0x100);
    }
    change(image).build()
}

/// `.data` at RVA 0x2000: the import directory of `KERNEL32.dll` and `util.dll`, their
/// lookup tables, IATs and names, and the TLS directory and load configuration.
fn data(options: Options) -> Blob {
    let mut d = Blob::new();
    d.bytes(0, &[0; 0x800]);
    d.u32(0x00, 0x2040).u32(0x0C, 0x2100).u32(0x10, 0x2060);
    d.u32(0x14, 0x2080).u32(0x20, 0x2110).u32(0x24, 0x20A0);
    d.u64(0x40, 0x2120).u64(0x60, 0x2120);
    for table in [0x80, 0xA0] {
        d.u64(table, 0x2130).u64(table + 8, 1 << 63 | 5);
    }
    d.cstr(0x100, "KERNEL32.dll").cstr(0x110, "util.dll");
    d.cstr(0x122, "CreateFileW")
        .u16(0x130, SECRET_HINT)
        .cstr(0x132, "Secret");

    if options.tls {
        d.u64(0x200, IMAGE_BASE + 0x2300)
            .u64(0x208, IMAGE_BASE + 0x2310)
            .u64(0x210, IMAGE_BASE + 0x2320)
            .u64(0x218, IMAGE_BASE + 0x2240)
            .u64(0x240, IMAGE_BASE + 0x1010);
    }

    if options.guarded {
        let flags = if options.stride_five { 1 << 28 } else { 0 };
        d.u32(0x300, 0x100)
            .u64(0x380, IMAGE_BASE + 0x2400)
            .u64(0x388, 3)
            .u32(0x390, flags);
        let stride = if options.stride_five { 5 } else { 4 };
        for (index, rva) in [0x1010u32, 0x1020, 0x1030].into_iter().enumerate() {
            d.u32(0x400 + index * stride, rva);
        }
    }
    d
}

/// `.reloc`: one odd page, one with an ABS pad.
fn relocations() -> Blob {
    let mut d = Blob::new();
    d.u32(0x00, 0x1000).u32(0x04, 16);
    for (index, word) in [0xA010u16, 0xA018, 0xA020, 0].into_iter().enumerate() {
        d.u16(0x08 + index * 2, word);
    }
    d.u32(0x10, 0x2000).u32(0x14, 20);
    for (index, word) in [0xA200u16, 0xA208, 0xA210, 0xA218, 0xA240, 0]
        .into_iter()
        .enumerate()
    {
        d.u16(0x18 + index * 2, word);
    }
    d
}
