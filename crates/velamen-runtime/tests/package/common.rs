use std::fs::File;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};

use velamen_format::{Index, Lookup};
use velamen_path::{VirtualRoot, full_path};
use velamen_runtime::{Backing, PackageFile, PackageReader, Region, open_backing};
use velamen_testkit::package::{Item, Product, dir, file, words};
use velamen_testkit::{CurrentDirs, utf16};
use velamen_vfs::{FileObject, OpenRequest, Opened, Resolution, Verdict, Vfs, creation, share};
use windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION;

use crate::volume::VOLUME;

pub(crate) const SENTINEL: u8 = 0xEE;

pub(crate) fn sharing_violation<T>(result: io::Result<T>) -> bool {
    result.is_err_and(|error| error.raw_os_error() == Some(ERROR_SHARING_VIOLATION.cast_signed()))
}

/// Neighbouring files of every shape: one filling its 64 KiB slot exactly, one spanning several
/// slots, an empty one and one shorter than a word.
pub(crate) fn sample() -> Vec<Item> {
    vec![
        file("appsettings.json", br#"{"Theme":"Dark"}"#),
        dir("data"),
        words(r"data\big.bin", 200_000, 0xB1),
        file(r"data\empty.txt", b""),
        words(r"data\exact.bin", 0x1_0000, 0xE7),
        file(r"data\主题.json", "{\"名称\":\"深色\"}".as_bytes()),
        dir(r"data\sub"),
        file("ten.bin", &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]),
        file("z.bin", b"last"),
    ]
}

pub(crate) fn load(product: &Product) -> PackageFile<File> {
    PackageFile::load(
        open_backing(&product.path).unwrap(),
        Region::Recorded(product.descriptor),
    )
    .unwrap()
}

/// Through a handle that, unlike `open_backing`'s, shares write access, so the file can change
/// under the reader.
pub(crate) fn load_shared(product: &Product) -> PackageFile<File> {
    PackageFile::load(
        File::open(&product.path).unwrap(),
        Region::Recorded(product.descriptor),
    )
    .unwrap()
}

#[derive(Debug)]
pub(crate) struct Counting {
    file: File,
    bytes: AtomicU64,
    largest_request: AtomicU64,
}

impl Counting {
    pub(crate) fn new(file: File) -> Self {
        Self {
            file,
            bytes: AtomicU64::new(0),
            largest_request: AtomicU64::new(0),
        }
    }

    pub(crate) fn bytes(&self) -> u64 {
        self.bytes.load(Ordering::Relaxed)
    }

    pub(crate) fn largest_request(&self) -> u64 {
        self.largest_request.load(Ordering::Relaxed)
    }
}

impl Backing for Counting {
    fn size(&self) -> io::Result<u64> {
        self.file.size()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.largest_request
            .fetch_max(buf.len() as u64, Ordering::Relaxed);
        let read = self.file.read_at(offset, buf)?;
        self.bytes.fetch_add(read as u64, Ordering::Relaxed);
        Ok(read)
    }
}

#[derive(Debug)]
pub(crate) struct Flaky {
    file: File,
    chunk: usize,
    calls: AtomicU64,
    fail_next: AtomicU64,
    fail_every: AtomicU64,
    failures: AtomicU64,
}

impl Flaky {
    pub(crate) fn new(file: File, chunk: usize) -> Self {
        Self {
            file,
            chunk,
            calls: AtomicU64::new(0),
            fail_next: AtomicU64::new(0),
            fail_every: AtomicU64::new(0),
            failures: AtomicU64::new(0),
        }
    }

    pub(crate) fn fail_next(&self, count: u64) {
        self.fail_next.store(count, Ordering::Relaxed);
    }

    pub(crate) fn fail_every(&self, period: u64) {
        self.calls.store(0, Ordering::Relaxed);
        self.fail_every.store(period, Ordering::Relaxed);
    }

    pub(crate) fn failures(&self) -> u64 {
        self.failures.load(Ordering::Relaxed)
    }

    fn should_fail(&self) -> bool {
        let call = self.calls.fetch_add(1, Ordering::Relaxed) + 1;
        let period = self.fail_every.load(Ordering::Relaxed);
        let planned = self
            .fail_next
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                left.checked_sub(1)
            })
            .is_ok();
        planned || (period != 0 && call.is_multiple_of(period))
    }
}

pub(crate) const INJECTED: io::ErrorKind = io::ErrorKind::TimedOut;

impl Backing for Flaky {
    fn size(&self) -> io::Result<u64> {
        self.file.size()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if self.should_fail() {
            self.failures.fetch_add(1, Ordering::Relaxed);
            return Err(INJECTED.into());
        }
        let len = buf.len().min(self.chunk);
        self.file.read_at(offset, &mut buf[..len])
    }
}

pub(crate) fn id_of(index: &Index<'_>, path: &str) -> u32 {
    match index.find(&utf16(path)) {
        Lookup::Entry(entry) => entry.id(),
        _ => panic!("{path} is not in the package"),
    }
}

pub(crate) fn read_at<B: Backing>(
    reader: &PackageReader<'_, B>,
    id: u32,
    offset: u64,
    capacity: usize,
) -> Vec<u8> {
    let mut buf = vec![SENTINEL; capacity];
    let read = reader.read_at(id, offset, &mut buf).unwrap();
    assert!(
        buf[read..].iter().all(|&byte| byte == SENTINEL),
        "read {read} bytes but wrote more"
    );
    buf.truncate(read);
    buf
}

const ROOT: &str = r"D:\Tools";

pub(crate) fn vfs(index: Index<'_>) -> Vfs<'_> {
    let root = full_path(&utf16(ROOT), &CurrentDirs::process(ROOT)).unwrap();
    // The view is never placed on a disk.
    Vfs::new(index, VirtualRoot::new(root).unwrap(), VOLUME, |_, _| None)
}

pub(crate) fn open<'v>(vfs: &'v Vfs<'_>, path: &str, desired_access: u32) -> FileObject<'v> {
    let request = OpenRequest::from_create_file(
        desired_access,
        share::READ | share::DELETE,
        creation::OPEN_EXISTING,
        0,
    )
    .unwrap();
    let Resolution::Decided(Verdict::Package(target)) =
        vfs.resolve(&utf16(path), &CurrentDirs::process(ROOT))
    else {
        panic!("{path} is not in the package");
    };
    match vfs.open(target, &request).unwrap() {
        Opened::File(file) => file,
        _ => panic!("{path} is not a file"),
    }
}

pub(crate) struct XorShift(pub(crate) u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    pub(crate) fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

pub(crate) fn to_usize(value: u64) -> usize {
    usize::try_from(value).unwrap()
}
