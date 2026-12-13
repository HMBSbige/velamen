use std::fs;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use velamen_pack::{Arch, PackMode, Runtimes, encode_runtime_image};
use velamen_pe::{DirectoryIndex, PeFile};
use velamen_testkit::pe::{Blob, GuardCf, Pe, Section};

/// Returns the deployment root and the product.
fn deployment(dir: &Path, entry: Vec<u8>, mode: &PackMode<'_>) -> (PathBuf, Vec<u8>) {
    let app = dir.join("app");
    fs::create_dir_all(app.join("data")).unwrap();
    fs::write(app.join("Driver.exe"), entry).unwrap();
    let plugin = Pe::dll().exports(&["plugin_version"]);
    fs::write(app.join("plugin.dll"), plugin.build()).unwrap();
    fs::write(app.join("data").join("数据.txt"), "数据").unwrap();
    let manifest = dir.join("velamen.toml");
    let toml = "entry = \"app/Driver.exe\"\nfiles = [\".\"]\n";
    fs::write(&manifest, toml).unwrap();
    let product = dir.join("product").join("Driver.exe");
    velamen_pack::pack(&manifest, &product, mode, None).unwrap();
    (app, fs::read(product).unwrap())
}

pub(super) fn packed(dir: &Path) -> (PathBuf, Vec<u8>) {
    deployment(dir, Pe::exe().build(), &PackMode::LayoutOnly)
}

/// The entry sets `GUARD_CF` and carries a CFG function table, so the product rewrites
/// `GuardCFFunctionTable` and `GuardCFFunctionCount` in place.
pub(super) fn guarded(dir: &Path) -> (PathBuf, Vec<u8>) {
    let image = encode_runtime_image(Arch::X64, Some(0x10), None, &[0xCC; 0x20]).unwrap();
    deployment(
        dir,
        Pe::exe()
            .guard_cf(GuardCf::Table {
                entries: vec![0x1000, 0x1010],
                extra: 0,
            })
            .build(),
        &PackMode::Runtime(Runtimes {
            x64: Some(&image),
            arm64: None,
        }),
    )
}

/// The entry has a TLS callback at `callback`, so the product's preloader takes its slot, in a
/// section of `virtual_size` bytes, which may end before the slot. Returns the deployment root,
/// the product and the slot's file offset in the entry.
pub(super) fn with_tls(dir: &Path, callback: u32, virtual_size: u32) -> (PathBuf, Vec<u8>, usize) {
    let exe = Pe::exe();
    let built = exe.build();
    let pe = PeFile::parse(&built).unwrap();
    let base = pe.optional_header().image_base;
    // A section after the others with the TLS directory, its index and the callback array.
    let rva = pe.optional_header().size_of_image;
    let mut tls = Blob::new();
    tls.u64(0x10, base + u64::from(rva + 0x30))
        .u64(0x18, base + u64::from(rva + 0x40))
        .u64(0x40, base + u64::from(callback))
        .u64(0x48, 0);
    let image = exe
        .image()
        .with_section(Section::new(".tls", rva, tls.0).virtual_size(virtual_size))
        .dir(DirectoryIndex::Tls as usize, rva, 40);
    let slot = image.raw_offsets().last().unwrap() + 0x40;
    let runtime = encode_runtime_image(Arch::X64, Some(0x10), Some(0x18), &[0xCC; 0x20]).unwrap();
    let (app, product) = deployment(
        dir,
        image.build(),
        &PackMode::Runtime(Runtimes {
            x64: Some(&runtime),
            arm64: None,
        }),
    );
    (app, product, slot as usize)
}

/// `len` bytes, `prefix` and then zeros, recording what is asked of it.
#[derive(Debug)]
pub(super) struct Virtual {
    prefix: Vec<u8>,
    len: u64,
    position: u64,
    pub(super) read: u64,
    pub(super) longest: usize,
    /// Reads and seeks.
    pub(super) calls: usize,
}

impl Virtual {
    pub(super) fn new(prefix: Vec<u8>, len: u64) -> Self {
        Self {
            prefix,
            len,
            position: 0,
            read: 0,
            longest: 0,
            calls: 0,
        }
    }
}

impl Read for Virtual {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.calls += 1;
        self.longest = self.longest.max(buf.len());
        let rest = self.len.saturating_sub(self.position);
        let len = usize::try_from(rest).map_or(buf.len(), |rest| rest.min(buf.len()));
        let buf = &mut buf[..len];
        buf.fill(0);
        let start = usize::try_from(self.position).unwrap();
        if let Some(prefix) = self.prefix.get(start..) {
            let len = prefix.len().min(buf.len());
            buf[..len].copy_from_slice(&prefix[..len]);
        }
        self.position += buf.len() as u64;
        self.read += buf.len() as u64;
        Ok(buf.len())
    }
}

impl Seek for Virtual {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.calls += 1;
        self.position = match position {
            SeekFrom::Start(offset) => Some(offset),
            SeekFrom::End(delta) => self.len.checked_add_signed(delta),
            SeekFrom::Current(delta) => self.position.checked_add_signed(delta),
        }
        .ok_or(io::ErrorKind::InvalidInput)?;
        Ok(self.position)
    }
}
