//! Real handles the runtime did not open: the process opened them before the hooks, ntdll keeps
//! one for the current directory and makes names below it relative to it, and a relative name
//! leads from a directory outside the product into it, as .NET's recursive enumeration opens
//! each subdirectory relative to its parent. A native name relative to such a handle is placed
//! by the name the file system gives the handle, so the package answers inside the virtual root
//! while Windows keeps the caller's handle and name for everything else.
//!
//! Querying a handle's name costs a request (measured: 1.5 µs for the opened name, 3.5 µs for
//! the normalized one, next to 7.5 µs for a relative open and close) and waits for a
//! synchronous request another thread has in progress on the same file object, such as a
//! directory change notification (measured), so only a name whose first component the package
//! or the root's path has, or that may be a short name of one, is placed, by the opened name
//! unless that holds a short name. A relative open of any other name costs a hash lookup
//! (measured: no difference to 12 µs), and one that the opened name places outside the root
//! 1.5 µs. Short names are told by the `~` of those Windows makes: one set without it
//! (`SetFileShortNameW`) looks like the name of a directory only the disk has, and placing by
//! the normalized name would cost relative opens there a second query.

use std::collections::HashSet;

use velamen_path::units::{BACKSLASH, COLON};
use velamen_path::{FullPath, MAX_COMPONENT_UNITS, eq_ignore_case, full_path, upcase};
use windows_sys::Wdk::Storage::FileSystem::{
    FileFsVolumeInformation, FileNameInformation, FileNormalizedNameInformation,
};
use windows_sys::Win32::Foundation::{HANDLE, STATUS_BUFFER_OVERFLOW};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

use super::names::query_name;
use super::{FileService, WindowsDirectories, on_directory};
use crate::win::sys::files::NtQueryVolumeInformationFile;

/// The virtual root as the file system names it.
pub(super) struct DiskRoot {
    /// The root's normalized name below its volume.
    name: Vec<u16>,
    volume: Volume,
    /// The upcased names of the package's entries and of the root's components: a relative
    /// name that starts with none of them reaches nothing of the package.
    names: HashSet<Box<[u16]>>,
}

/// What tells one volume from another: its serial number and creation time
/// (`FILE_FS_VOLUME_INFORMATION`).
#[derive(Clone, Copy, PartialEq, Eq)]
struct Volume {
    serial: u32,
    created: i64,
}

impl Volume {
    fn of(handle: HANDLE) -> Option<Self> {
        // The fixed part, and room for a label that would otherwise overflow.
        let mut buffer = [0u64; 16];
        let mut block = IO_STATUS_BLOCK::default();
        // SAFETY: the handle is open, and the buffer is writable for its size.
        let status = unsafe {
            NtQueryVolumeInformationFile::call(
                handle,
                &raw mut block,
                buffer.as_mut_ptr().cast(),
                u32::try_from(size_of_val(&buffer)).unwrap_or(u32::MAX),
                FileFsVolumeInformation,
            )
        };
        if status < 0 && status != STATUS_BUFFER_OVERFLOW {
            return None;
        }
        let [created, serial, ..] = buffer;
        Some(Self {
            created: created.cast_signed(),
            serial: u32::try_from(serial & u64::from(u32::MAX)).unwrap_or(0),
        })
    }
}

/// `~`, which the short names Windows makes hold.
const TILDE: u16 = 0x7E;

/// The normalized name of `handle` below its volume, or the opened one where the file system
/// has no normalized names.
fn disk_name(handle: HANDLE) -> Option<Vec<u16>> {
    query_name(handle, FileNormalizedNameInformation)
        .or_else(|_| query_name(handle, FileNameInformation))
        .ok()
}

fn upcased(name: impl Iterator<Item = u16>) -> Box<[u16]> {
    name.map(upcase).collect()
}

impl DiskRoot {
    fn query(service: &FileService) -> Option<Self> {
        let (name, volume) = on_directory(&service.root_name, 0, |root| {
            Some((disk_name(root)?, Volume::of(root)?))
        })
        .ok()??;
        let mut names: HashSet<Box<[u16]>> = service
            .reader
            .index()
            .entries()
            .map(|entry| upcased(entry.name().units()))
            .collect();
        names.extend(
            name.split(|&unit| unit == BACKSLASH)
                .filter(|component| !component.is_empty())
                .map(|component| upcased(component.iter().copied())),
        );
        Some(Self {
            name,
            volume,
            names,
        })
    }

    /// Whether a relative name that starts with `component` may reach the package: by a name
    /// of its own or of the root's, or by an 8.3 name the disk has for one.
    fn may_lead_in(&self, component: &[u16]) -> bool {
        if component.contains(&TILDE) {
            return true;
        }
        let mut buffer = [0u16; MAX_COMPONENT_UNITS];
        let Some(upcased) = buffer.get_mut(..component.len()) else {
            return false;
        };
        for (slot, &unit) in upcased.iter_mut().zip(component) {
            *slot = upcase(unit);
        }
        self.names.contains(&*upcased)
    }

    /// The rest of `path`, a name below a volume, after the root: empty for the root itself,
    /// starting with a separator below it.
    fn below<'p>(&self, path: &'p [u16]) -> Option<&'p [u16]> {
        let root = self.name.strip_suffix(&[BACKSLASH]).unwrap_or(&self.name);
        let (prefix, rest) = path.split_at_checked(root.len())?;
        (eq_ignore_case(prefix, root) && rest.first().is_none_or(|&unit| unit == BACKSLASH))
            .then_some(rest)
    }
}

impl FileService {
    /// The full path that `name`, relative to the real handle `handle` the table does not
    /// know, designates when that lies in the virtual root; `beside` places it in the
    /// directory of `handle` instead, as a rename to a bare name does. `None` leaves the
    /// request to Windows.
    pub(super) fn place_real(
        &self,
        handle: HANDLE,
        name: &[u16],
        beside: bool,
    ) -> Option<FullPath> {
        let first = name.split(|&unit| unit == BACKSLASH).next()?;
        let first = first.split(|&unit| unit == COLON).next()?;
        if first.is_empty() {
            return None;
        }
        let root = self
            .disk_root
            .get_or_init(|| DiskRoot::query(self))
            .as_ref()?;
        if !root.may_lead_in(first) {
            return None;
        }
        let named = |own: &[u16]| {
            let directory = if beside {
                own.get(..own.iter().rposition(|&unit| unit == BACKSLASH)?)?
            } else {
                own.strip_suffix(&[BACKSLASH]).unwrap_or(own)
            };
            Some([directory, &[BACKSLASH], name].concat())
        };
        let opened = query_name(handle, FileNameInformation).ok()?;
        // The root and the package know their names by the long ones.
        let spelled_short = root.below(&opened).unwrap_or(&opened).contains(&TILDE);
        let path = if spelled_short {
            disk_name(handle).as_deref().and_then(named)?
        } else {
            named(&opened)?
        };
        self.in_root(root, &path, handle)
    }

    /// The full path in the virtual root of the real file `handle` the table does not know,
    /// by the name the file system gives it; `None` for one outside the root.
    pub(crate) fn real_path(&self, handle: HANDLE) -> Option<FullPath> {
        let root = self
            .disk_root
            .get_or_init(|| DiskRoot::query(self))
            .as_ref()?;
        self.in_root(root, &disk_name(handle)?, handle)
    }

    /// The full path of `path`, a name below the volume of `handle`, when it lies in the root.
    fn in_root(&self, root: &DiskRoot, path: &[u16], handle: HANDLE) -> Option<FullPath> {
        let rest = root.below(path)?;
        if Volume::of(handle)? != root.volume {
            return None;
        }
        let directory = self.vfs.root().directory().to_extended_length();
        let directory = directory.strip_suffix(&[BACKSLASH]).unwrap_or(&directory);
        full_path(&[directory, rest].concat(), &WindowsDirectories::new()).ok()
    }
}
