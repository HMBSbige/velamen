//! `GetBinaryType` of a package file. kernel32 opens the file for execution, creates an image
//! section of it and classifies what the memory manager answers. A package file has no file
//! object to create an image section from, so the memory manager's header checks are made here
//! and the answer classified as kernel32 classifies it.
//!
//! Both were measured on Windows 11 build 26300 (x64) with crafted files on NTFS. The memory
//! manager needs the `IMAGE_NT_HEADERS64` bytes after the MZ header in the file, and reads the
//! optional header's fields at their offsets there whatever its magic and size say. Of the
//! other headers it tells only 16-bit Windows NE images apart; OS/2 NE, LE and LX images are
//! damaged MZ headers to it, which kernel32 reports as MS-DOS programs.

use velamen_path::full_path;
use velamen_status::Win32Error;
use velamen_vfs::{OpenRequest, Opened, Target, Verdict, access, options, share};
use windows_sys::Wdk::Storage::FileSystem::FILE_OPEN;
use windows_sys::Wdk::System::SystemServices::PAGE_SIZE;
use windows_sys::Win32::System::Diagnostics::Debug::{
    IMAGE_FILE_DLL, IMAGE_FILE_EXECUTABLE_IMAGE, IMAGE_NT_HEADERS64, IMAGE_NT_OPTIONAL_HDR32_MAGIC,
    IMAGE_NT_OPTIONAL_HDR64_MAGIC, IMAGE_SECTION_HEADER, IMAGE_SUBSYSTEM_POSIX_CUI,
};
use windows_sys::Win32::System::SystemInformation::{
    IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_ARMNT,
    IMAGE_FILE_MACHINE_I386,
};
use windows_sys::Win32::System::WindowsProgramming::{
    SCS_32BIT_BINARY, SCS_64BIT_BINARY, SCS_DOS_BINARY, SCS_PIF_BINARY, SCS_POSIX_BINARY,
    SCS_WOW_BINARY,
};

use super::{FileError, FileService, WindowsDirectories};
use crate::win::outcome::Outcome;
use crate::win::sys;

/// The machine of the process's main image, which kernel32 reports as `SCS_64BIT_BINARY`:
/// a product's, built for the runtime's architecture.
const PROCESS_MACHINE: u16 = if cfg!(target_arch = "aarch64") {
    IMAGE_FILE_MACHINE_ARM64
} else {
    IMAGE_FILE_MACHINE_AMD64
};
const NT_HEADERS_LEN: usize = size_of::<IMAGE_NT_HEADERS64>();
const SECTION_HEADER_LEN: usize = size_of::<IMAGE_SECTION_HEADER>();
const MAX_SECTIONS: usize = 96;
const MAX_IMAGE_SIZE: u32 = 0x7700_0000;
const IMAGE_BASE_ALIGNMENT: u64 = 0x1_0000;

/// What creating an image section of a file answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ImageSection {
    Image {
        machine: u16,
        characteristics: u16,
        subsystem: u16,
    },
    /// `STATUS_INVALID_FILE_FOR_SECTION`: the file is empty.
    Empty,
    /// `STATUS_INVALID_IMAGE_NOT_MZ`.
    NotMz,
    /// `STATUS_INVALID_IMAGE_PROTECT`: an MZ header without a PE image or a 16-bit Windows one
    /// after it.
    Protect,
    /// `STATUS_INVALID_IMAGE_WIN_16`: a 16-bit Windows NE image.
    Windows16,
    /// `STATUS_INVALID_IMAGE_FORMAT`.
    Invalid,
}

impl FileService {
    /// `GetBinaryTypeW` of `path`: the `SCS_*` type, or the error.
    #[must_use]
    pub(crate) fn binary_type(&self, path: &[u16]) -> Outcome<u32, Win32Error> {
        let Ok(full) = full_path(path, &WindowsDirectories::new()) else {
            return Outcome::PassThrough;
        };
        let target = match self.decide(self.vfs.resolve_full(&full)) {
            // The virtual root is a real directory.
            Verdict::PassThrough | Verdict::Package(Target::Root(_)) => {
                return Outcome::PassThrough;
            }
            Verdict::Fail(error) => return Outcome::Fail(open_failure(error)),
            Verdict::Package(target) => target,
        };
        let opened = OpenRequest::new(
            access::SYNCHRONIZE | access::FILE_EXECUTE,
            share::READ | share::DELETE,
            FILE_OPEN,
            options::SYNCHRONOUS_IO_NONALERT | options::NON_DIRECTORY_FILE,
        )
        .and_then(|request| self.vfs.open(target, &request));
        let file = match opened {
            Ok(Opened::File(file)) => file,
            Ok(_) => return Outcome::Fail(open_failure(velamen_vfs::Error::FileIsADirectory)),
            Err(error) => return Outcome::Fail(open_failure(error)),
        };
        let id = file.entry().id();
        let section = sys::scoped(|| {
            image_section(file.size(), |offset, buffer| {
                match self.reader.read_at(id, offset, buffer) {
                    Ok(read) if read == buffer.len() => Ok(()),
                    Ok(_) => Err(FileError::Truncated),
                    Err(error) => Err(FileError::from(error)),
                }
            })
        });
        section
            .map_err(|error| error.win32())
            .and_then(|section| classify(section, full.as_units()))
            .into()
    }
}

/// What kernel32 reports for a failed open: the open's status as a Win32 error.
fn open_failure(error: velamen_vfs::Error) -> Win32Error {
    FileError::Status(error.nt_status()).win32()
}

/// The memory manager's answer for a file of `len` bytes that `read` reads; each range it
/// reads lies inside the file.
fn image_section(
    len: u64,
    mut read: impl FnMut(u64, &mut [u8]) -> Result<(), FileError>,
) -> Result<ImageSection, FileError> {
    if len == 0 {
        return Ok(ImageSection::Empty);
    }
    let mut dos = [0; 0x40];
    let dos_len = usize::try_from(len).map_or(dos.len(), |len| len.min(dos.len()));
    read(0, dos.get_mut(..dos_len).unwrap_or_default())?;
    if dos.get(..2) != Some(b"MZ") {
        return Ok(ImageSection::NotMz);
    }
    let nt_offset = u32_at(&dos, 0x3C);
    if !nt_offset.is_multiple_of(4) || u64::from(nt_offset) + NT_HEADERS_LEN as u64 > len {
        return Ok(ImageSection::Protect);
    }
    let mut nt = [0; NT_HEADERS_LEN];
    read(nt_offset.into(), &mut nt)?;
    if nt.get(..4) != Some(b"PE\0\0") {
        // `ne_exetyp` names Windows, or no system and `ne_expver` Windows 2 or 3.
        let (system, version) = (nt.get(0x36).copied(), u16_at(&nt, 0x3E) >> 8);
        let windows = system == Some(2) || (system == Some(0) && matches!(version, 2 | 3));
        return Ok(if nt.get(..2) == Some(b"NE") && windows {
            ImageSection::Windows16
        } else {
            ImageSection::Protect
        });
    }
    let machine = u16_at(&nt, 4);
    let section_count = usize::from(u16_at(&nt, 6));
    let optional_size = u16_at(&nt, 20);
    let characteristics = u16_at(&nt, 22);
    if machine == 0 && optional_size == 0 {
        return Ok(ImageSection::Protect);
    }
    let Some(headers) = ImageHeaders::check(&nt, machine, characteristics) else {
        return Ok(ImageSection::Invalid);
    };
    let table_offset = u64::from(nt_offset) + 24 + u64::from(optional_size);
    let table_len = section_count * SECTION_HEADER_LEN;
    if section_count > MAX_SECTIONS || table_offset + table_len as u64 > len {
        return Ok(ImageSection::Invalid);
    }
    let mut table = Vec::new();
    table
        .try_reserve_exact(table_len)
        .map_err(|_| FileError::OutOfMemory)?;
    table.resize(table_len, 0);
    read(table_offset, &mut table)?;
    if !headers.lays_out(&table, len) {
        return Ok(ImageSection::Invalid);
    }
    Ok(ImageSection::Image {
        machine,
        characteristics,
        subsystem: headers.subsystem,
    })
}

/// The optional header fields the memory manager checks.
struct ImageHeaders {
    section_alignment: u32,
    size_of_image: u32,
    size_of_headers: u32,
    subsystem: u16,
}

impl ImageHeaders {
    /// `None` for headers the memory manager refuses as an invalid image.
    fn check(nt: &[u8], machine: u16, characteristics: u16) -> Option<Self> {
        if characteristics & IMAGE_FILE_EXECUTABLE_IMAGE == 0 {
            return None;
        }
        let optional = nt.get(24..)?;
        let image_base = match (machine, u16_at(optional, 0)) {
            (IMAGE_FILE_MACHINE_I386 | IMAGE_FILE_MACHINE_ARMNT, IMAGE_NT_OPTIONAL_HDR32_MAGIC) => {
                u64::from(u32_at(optional, 28))
            }
            (
                IMAGE_FILE_MACHINE_AMD64 | IMAGE_FILE_MACHINE_ARM64,
                IMAGE_NT_OPTIONAL_HDR64_MAGIC,
            ) => u64::from(u32_at(optional, 24)) | (u64::from(u32_at(optional, 28)) << 32),
            _ => return None,
        };
        let section_alignment = u32_at(optional, 32);
        let file_alignment = u32_at(optional, 36);
        let size_of_image = u32_at(optional, 56);
        let valid = image_base.is_multiple_of(IMAGE_BASE_ALIGNMENT)
            && file_alignment.is_power_of_two()
            && (file_alignment.is_multiple_of(512) || file_alignment == section_alignment)
            && section_alignment.is_power_of_two()
            && section_alignment >= file_alignment
            && (1..=MAX_IMAGE_SIZE).contains(&size_of_image);
        valid.then(|| Self {
            section_alignment,
            size_of_image,
            size_of_headers: u32_at(optional, 60),
            subsystem: u16_at(optional, 68),
        })
    }

    /// Whether the sections follow the headers and each other without gaps, their raw data lies
    /// in the file of `len` bytes, and the image covers them. An image without sections is one
    /// only below a page alignment, where the headers are not all of it.
    fn lays_out(&self, table: &[u8], len: u64) -> bool {
        let align = |value: u32| u64::from(value).next_multiple_of(self.section_alignment.into());
        let mut next = align(self.size_of_headers);
        if table.is_empty() {
            return self.section_alignment < PAGE_SIZE && u64::from(self.size_of_image) > next;
        }
        for header in table.as_chunks::<SECTION_HEADER_LEN>().0 {
            let (virtual_size, address) = (u32_at(header, 8), u32_at(header, 12));
            let (raw_size, raw_offset) = (u32_at(header, 16), u32_at(header, 20));
            let extent = if virtual_size == 0 {
                raw_size
            } else {
                virtual_size
            };
            if u64::from(address) != next
                || extent == 0
                || (raw_size != 0 && u64::from(raw_offset) + u64::from(raw_size) > len)
            {
                return false;
            }
            next = u64::from(address) + align(extent);
        }
        align(self.size_of_image) >= next
    }
}

/// kernel32's classification of the memory manager's answer; the extension of the file's
/// `path` names an MS-DOS program or a PIF that has no MZ header.
fn classify(section: ImageSection, path: &[u16]) -> Result<u32, Win32Error> {
    match section {
        ImageSection::Protect => Ok(SCS_DOS_BINARY),
        ImageSection::Windows16 => Ok(SCS_WOW_BINARY),
        ImageSection::NotMz => match path.last_chunk().copied() {
            Some(extension) if is_extension(extension, *b".pif") => Ok(SCS_PIF_BINARY),
            Some(extension)
                if is_extension(extension, *b".com") || is_extension(extension, *b".exe") =>
            {
                Ok(SCS_DOS_BINARY)
            }
            _ => Err(Win32Error::BAD_EXE_FORMAT),
        },
        ImageSection::Empty | ImageSection::Invalid => Err(Win32Error::BAD_EXE_FORMAT),
        ImageSection::Image {
            machine,
            characteristics,
            subsystem,
        } => {
            let posix = subsystem == IMAGE_SUBSYSTEM_POSIX_CUI;
            if characteristics & IMAGE_FILE_DLL != 0 {
                Err(Win32Error::BAD_EXE_FORMAT)
            } else if posix && (machine == PROCESS_MACHINE || machine == IMAGE_FILE_MACHINE_I386) {
                Ok(SCS_POSIX_BINARY)
            } else if machine == PROCESS_MACHINE {
                Ok(SCS_64BIT_BINARY)
            } else if machine == IMAGE_FILE_MACHINE_I386 {
                Ok(SCS_32BIT_BINARY)
            } else {
                Err(Win32Error::BAD_EXE_FORMAT)
            }
        }
    }
}

/// Whether `units` spell `extension`, a lowercase ASCII one, in any case.
fn is_extension(units: [u16; 4], extension: [u8; 4]) -> bool {
    units.into_iter().zip(extension).all(|(unit, expected)| {
        u8::try_from(unit).is_ok_and(|unit| unit.to_ascii_lowercase() == expected)
    })
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    bytes
        .get(at..at + 2)
        .and_then(|field| field.try_into().ok())
        .map_or(0, u16::from_le_bytes)
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    bytes
        .get(at..at + 4)
        .and_then(|field| field.try_into().ok())
        .map_or(0, u32::from_le_bytes)
}
