use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};

use velamen_format::{HEADER_LEN, Header, Layout};
use velamen_pe::write::Checksum;
use velamen_product::{PieceKind, ProductPlan};

use super::{Mismatch, ProductFailure};
use crate::source::Source;

fn write_zeros(out: &mut impl Write, len: u64) -> io::Result<()> {
    io::copy(&mut io::repeat(0).take(len), out).map(drop)
}

/// Also fills in the descriptor's index digest and the checksum from what `file` reads back.
pub(crate) fn write_product<F, R>(
    file: &mut F,
    entry: &[u8],
    plan: &mut ProductPlan<'_>,
    layout: &Layout,
    open: impl FnMut(usize) -> io::Result<R>,
) -> Result<(), ProductFailure>
where
    F: Read + Write + Seek,
    R: Read,
{
    let mut out = BufWriter::new(&mut *file);
    for piece in plan.pieces(entry) {
        match piece.kind {
            PieceKind::Entry(bytes) | PieceKind::Planned { bytes, .. } => out.write_all(bytes)?,
            PieceKind::Zeros(len) => write_zeros(&mut out, len)?,
            // The checksum covers the file with this field taken as zero.
            PieceKind::CheckSum => out.write_all(&[0; 4])?,
        }
    }
    layout
        .write(&mut out, open)
        .map_err(ProductFailure::Package)?;
    out.flush()?;
    drop(out);

    let len = file.seek(SeekFrom::End(0))?;
    let package_offset = plan.descriptor().package_offset;
    let mut header = [0; HEADER_LEN];
    Source::new(&mut *file, len).read_at(package_offset, &mut header)?;
    let header = Header::parse(&header).map_err(Mismatch::Header)?;
    plan.set_index_digest(header.index_digest());
    file.seek(SeekFrom::Start(plan.descriptor_offset()))?;
    file.write_all(&plan.descriptor().encode())?;
    if let Some(offset) = plan.check_sum_offset() {
        let mut checksum = Checksum::new(offset);
        Source::new(&mut *file, len).for_each_piece(0..len, |piece| checksum.update(piece))?;
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(&checksum.finish().to_le_bytes())?;
    }
    file.flush()?;
    Ok(())
}
