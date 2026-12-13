use super::BUNDLE_SIGNATURE;

/// Builds an apphost-like file with a bundle: `(path, type, data)` entries.
pub(crate) fn synthetic(
    prefix: &[u8],
    version: (u32, u32),
    flags: u64,
    files: &[(&str, u8, &[u8])],
) -> Vec<u8> {
    let mut out = prefix.to_vec();
    let marker = out.len();
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&BUNDLE_SIGNATURE);
    let mut offsets = Vec::new();
    for (_, _, data) in files {
        out.resize(out.len().next_multiple_of(16), 0);
        offsets.push(out.len() as u64);
        out.extend_from_slice(data);
    }
    let header = out.len() as u64;
    out[marker..marker + 8].copy_from_slice(&header.to_le_bytes());
    out.extend_from_slice(&version.0.to_le_bytes());
    out.extend_from_slice(&version.1.to_le_bytes());
    out.extend_from_slice(&i32::try_from(files.len()).unwrap().to_le_bytes());
    push_path(&mut out, "BUNDLEID");
    let location = |kind: u8| {
        files
            .iter()
            .zip(&offsets)
            .find(|((_, t, _), _)| *t == kind)
            .map_or((0, 0), |((_, _, d), &o)| (o, d.len() as u64))
    };
    for kind in [3, 4] {
        let (offset, size) = location(kind);
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
    }
    out.extend_from_slice(&flags.to_le_bytes());
    for ((path, kind, data), offset) in files.iter().zip(&offsets) {
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&(data.len() as u64).to_le_bytes());
        if version.0 >= 6 {
            out.extend_from_slice(&0_u64.to_le_bytes());
        }
        out.push(*kind);
        push_path(&mut out, path);
    }
    out
}

fn push_path(out: &mut Vec<u8>, path: &str) {
    let len = u16::try_from(path.len()).unwrap();
    let [low, high] = ((len & 0x7F) | ((len << 1) & 0x7F00)).to_le_bytes();
    if len < 0x80 {
        out.push(low);
    } else {
        out.extend_from_slice(&[low | 0x80, high]);
    }
    out.extend_from_slice(path.as_bytes());
}
