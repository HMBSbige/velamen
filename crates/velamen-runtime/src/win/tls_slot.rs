//! The TLS preloader takes the first slot of the entry's TLS callback array. In the directory
//! deployment the loader reads the array after the entry's imports have initialized, and their
//! `DllMain` may edit it; here the package modules initialize while the loader calls the
//! preloader. So the runtime gives the slot back what it held before any of them initializes,
//! and the preloader then continues to what the slot holds, as the loader would call it. The
//! array is the one the TLS directory named then: the loader keeps it whatever a module later
//! writes to the directory.
//!
//! The loader goes on from the second slot after the preloader, where it stops at an empty first
//! slot in the directory deployment. While the first slot is empty, the runtime's
//! [`pass_over`] stands in for the next slot that is not, which puts back what that slot held as
//! the loader calls it, until the loader reaches an empty slot. Windows reads the slots under an
//! exception handler: a slot it cannot read ends its walk as an empty one does. Where the runtime
//! cannot put a slot back, or the loader would read on past the image, the loader would go on
//! to callbacks the directory deployment never calls, so the process ends as a startup failure
//! instead.

use std::ffi::c_void;
use std::io;
use std::mem::offset_of;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use velamen_format::{Descriptor, descriptor_flags};
use velamen_pe::DirectoryIndex;
use windows_sys::Win32::System::Memory::{
    IsBadReadPtr, MEM_COMMIT, MEMORY_BASIC_INFORMATION, PAGE_GUARD, PAGE_NOACCESS, VirtualQuery,
};
use windows_sys::Win32::System::SystemServices::IMAGE_TLS_DIRECTORY64;

use crate::startup_failure::{StartupFailure, Subsystem, report_startup_failure};
use crate::win::entry_image::{SLOT_LEN, mapped_headers, write_slot};

const CALLBACKS_FIELD: usize = offset_of!(IMAGE_TLS_DIRECTORY64, AddressOfCallBacks);

/// The slot [`pass_over`] stands in for and what it held.
#[derive(Debug, Clone, Copy)]
struct Parked {
    slot: usize,
    held: usize,
    /// The end of the image, where the array ends at the latest.
    end: usize,
    /// Where a failure to give a slot back is reported.
    subsystem: Subsystem,
}

static PARKED: Mutex<Option<Parked>> = Mutex::new(None);

/// The entry's TLS callback array the loader reads, as its TLS directory named it before any
/// package module initialized.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CallbackArray {
    first: usize,
    /// The end of the image, where the array ends at the latest.
    end: usize,
}

/// The TLS callback array the TLS directory of the image at `base` names; `None` for a product
/// the preloader does not start.
///
/// # Safety
///
/// `base` must be the base of an image the loader has mapped for this process, and
/// `descriptor` its product descriptor.
unsafe fn callback_array(
    base: *const u8,
    descriptor: &Descriptor,
) -> io::Result<Option<CallbackArray>> {
    if descriptor.flags & descriptor_flags::TLS_ENTRY == 0 {
        return Ok(None);
    }
    // SAFETY: the caller guarantees a loaded image base.
    let headers = unsafe { mapped_headers(base) }.map_err(io::Error::other)?;
    let Some(directory) = headers
        .directory(DirectoryIndex::Tls)
        .filter(|_| headers.is_pe32_plus())
    else {
        return Ok(None);
    };
    let size_of_image = headers.optional_header().size_of_image as usize;
    let inside = |rva: usize| {
        rva.checked_add(SLOT_LEN)
            .is_some_and(|end| end <= size_of_image)
    };
    let outside = || io::Error::other("the TLS callback array lies outside the image");
    let field = (directory.virtual_address as usize)
        .checked_add(CALLBACKS_FIELD)
        .filter(|&rva| inside(rva))
        .ok_or_else(outside)?;
    // SAFETY: the field lies inside the mapped image, where the loader read the directory.
    let callbacks = unsafe { base.wrapping_add(field).cast::<usize>().read_unaligned() };
    let first = callbacks
        .checked_sub(base.addr())
        .filter(|&rva| inside(rva))
        .map(|rva| base.addr() + rva)
        .ok_or_else(outside)?;
    Ok(Some(CallbackArray {
        first,
        end: base.addr() + size_of_image,
    }))
}

/// # Safety
///
/// `slot` must lie inside an image the loader has mapped for this process.
unsafe fn read_slot(slot: *const u8) -> usize {
    // SAFETY: the caller guarantees a mapped slot; the array need not be aligned.
    unsafe { slot.cast::<usize>().read_unaligned() }
}

/// Before any package module initializes: gives the first TLS callback slot of the entry at
/// `base` back what it held before the preloader took it, the descriptor's `tls_callback` or
/// zero, and returns the array. Leaves alone a slot that does not hold the runtime's code, and
/// a product the preloader does not start.
///
/// # Safety
///
/// `base` must be the base of an image the loader has mapped for this process, and
/// `descriptor` its product descriptor.
pub(crate) unsafe fn give_back(
    base: *const u8,
    descriptor: &Descriptor,
) -> io::Result<Option<CallbackArray>> {
    // SAFETY: the caller's guarantees.
    let Some(array) = (unsafe { callback_array(base, descriptor) })? else {
        return Ok(None);
    };
    let slot = array.first as *const u8;
    // SAFETY: `callback_array` found the slot inside the mapped image.
    let held = unsafe { read_slot(slot) };
    // `Descriptor::parse` keeps the code range from overflowing.
    let code = descriptor.runtime_rva as usize
        ..descriptor.runtime_rva as usize + descriptor.runtime_len as usize;
    if !held
        .checked_sub(base.addr())
        .is_some_and(|rva| code.contains(&rva))
    {
        return Ok(None);
    }
    let callback = match descriptor.tls_callback {
        0 => 0,
        rva => base.addr() + rva as usize,
    };
    // SAFETY: the slot lies inside the mapped image.
    unsafe { write_slot(slot, callback) }?;
    Ok(Some(array))
}

/// What the preloader continues to, where [`continue_from_first`] points it.
static CONTINUATION: AtomicUsize = AtomicUsize::new(0);

/// Once the package modules have initialized, reads the first slot of `array` as the loader
/// does there in the directory deployment, and points `kept`, where the preloader keeps the
/// slot's address, at the callback it found, zero where the slot is empty or the loader faults
/// reading it. Either ends the loader's walk, so [`pass_over`] then stands in for the second
/// slot until the loader reaches it. A failure it meets later is reported for `subsystem`.
///
/// # Safety
///
/// `array` must be what [`give_back`] returned in this process, and `kept` null or the
/// preloader's live address of the first slot.
pub(crate) unsafe fn continue_from_first(
    array: CallbackArray,
    subsystem: Subsystem,
    kept: *mut *const usize,
) -> io::Result<()> {
    let first = array.first as *const u8;
    // The loader reads the slot under an exception handler, as `IsBadReadPtr` does: a vectored
    // exception handler sees the same fault, and a guard page loses its guard alike.
    // SAFETY: `IsBadReadPtr` reads the range under its own exception handler.
    let faults = unsafe { IsBadReadPtr(first.cast(), SLOT_LEN) } != 0;
    let held = if faults {
        0
    } else {
        // SAFETY: the slot lies inside the mapped image and was just read.
        unsafe { read_slot(first) }
    };
    CONTINUATION.store(held, Ordering::Relaxed);
    if !kept.is_null() {
        // SAFETY: the caller guarantees the preloader's live address; the static outlives it.
        unsafe { kept.write(CONTINUATION.as_ptr().cast_const()) };
    }
    if held != 0 {
        return Ok(());
    }
    // SAFETY: the next slot follows the first in the mapped image.
    unsafe { park(array.first + SLOT_LEN, array.end, subsystem) }
}

/// Lets [`pass_over`] stand in for `slot`, the one the loader reads next, unless it is empty or
/// the loader cannot read it. Fails for a slot past `end` that the loader reads.
///
/// # Safety
///
/// `slot` must follow a slot in an image the loader has mapped for this process that ends at
/// `end`.
unsafe fn park(slot: usize, end: usize, subsystem: Subsystem) -> io::Result<()> {
    if !loader_reads(slot) {
        return Ok(());
    }
    if slot
        .checked_add(SLOT_LEN)
        .is_none_or(|slot_end| slot_end > end)
    {
        return Err(io::Error::other(
            "the loader would read a TLS callback slot past the image",
        ));
    }
    let at = slot as *const u8;
    // SAFETY: the slot lies inside the image, in pages the loader reads, which x64 reads even
    // where they are execute-only.
    let held = unsafe { read_slot(at) };
    if held == 0 {
        return Ok(());
    }
    *PARKED.lock().unwrap_or_else(PoisonError::into_inner) = Some(Parked {
        slot,
        held,
        end,
        subsystem,
    });
    // SAFETY: the slot lies inside the image.
    unsafe { write_slot(at, pass_over as *const () as usize) }
}

/// Whether the loader reads the 8 bytes at `slot` rather than fault: they lie in committed pages
/// that are neither no-access nor guard pages. Windows leaves a section's pages past its virtual
/// size, rounded to a page, reserved up to the section alignment.
fn loader_reads(slot: usize) -> bool {
    slot.checked_add(SLOT_LEN - 1).is_some_and(|last| {
        [slot, last].into_iter().all(|address| {
            let mut info = MEMORY_BASIC_INFORMATION::default();
            // SAFETY: `info` is writable for its size; any address may be queried.
            let written = unsafe {
                VirtualQuery(
                    address as *const c_void,
                    &raw mut info,
                    size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            written != 0
                && info.State == MEM_COMMIT
                && info.Protect & (PAGE_NOACCESS | PAGE_GUARD) == 0
        })
    })
}

/// The TLS callback the loader calls in place of a slot after an empty first one: it puts back
/// what the slot held and stands in for the next one, so the loader stops where it would have
/// at the empty first slot.
extern "system" fn pass_over(_module: *mut c_void, _reason: u32, _reserved: *mut c_void) {
    let parked = PARKED.lock().unwrap_or_else(PoisonError::into_inner).take();
    let Some(parked) = parked else {
        return;
    };
    // SAFETY: `park` checked the slot against the end of the image.
    let passed = unsafe { write_slot(parked.slot as *const u8, parked.held) }
        // SAFETY: the next slot follows the parked one in the same image.
        .and_then(|()| unsafe { park(parked.slot + SLOT_LEN, parked.end, parked.subsystem) });
    if let Err(error) = passed {
        report_startup_failure(
            StartupFailure::RuntimeStart,
            parked.subsystem,
            format_args!("giving a TLS callback slot back failed: {error}"),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::ptr;
    use std::slice;
    use std::sync::MutexGuard;

    use velamen_testkit::pe::{AMD64, Image, Section};
    use windows_sys::Win32::System::Memory::{
        MEM_DECOMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE, PAGE_READONLY, PAGE_READWRITE,
        VirtualAlloc, VirtualFree, VirtualProtect,
    };

    const DATA_RVA: u32 = 0x1000;
    const CODE_RVA: u32 = 0x2000;
    const SIZE: usize = 0x3000;
    const DIRECTORY: usize = 0x1000;
    const ARRAY: usize = 0x1040;
    const CALLBACK: u32 = 0x1800;
    const PRELOADER: u32 = 0x2010;

    #[derive(Clone, Copy)]
    enum Slot {
        Empty,
        /// The VA of this RVA.
        At(u32),
        Raw(u64),
    }

    /// Headers, a read-only data section with the TLS directory and its array, and the runtime
    /// code.
    struct Mapped {
        base: *mut u8,
    }

    impl Mapped {
        fn new(slots: [Slot; 3]) -> Self {
            // SAFETY: the test owns the returned range until `Drop` releases it.
            let base = unsafe {
                VirtualAlloc(ptr::null(), SIZE, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)
            }
            .cast::<u8>();
            assert!(!base.is_null(), "VirtualAlloc failed");
            let mut mapped = Self { base };
            let headers = Image::new(AMD64)
                .with_section(
                    Section::new(".rdata", DATA_RVA, Vec::new())
                        .virtual_size(0x1000)
                        .raw(0, 0x1000),
                )
                .with_section(
                    Section::new(".vlmn", CODE_RVA, Vec::new())
                        .virtual_size(0x1000)
                        .raw(0, 0x1000)
                        .characteristics(0x6000_0020),
                )
                .dir(DirectoryIndex::Tls as usize, DATA_RVA, 40);
            let len = headers.section_table_end();
            let va = mapped.va(0);
            let bytes = mapped.bytes_mut();
            bytes[..len].copy_from_slice(&headers.build()[..len]);
            let field = DIRECTORY + CALLBACKS_FIELD;
            bytes[field..field + 8].copy_from_slice(&(va + ARRAY as u64).to_le_bytes());
            for (index, slot) in slots.into_iter().enumerate() {
                let value = match slot {
                    Slot::Empty => 0,
                    Slot::At(rva) => va + u64::from(rva),
                    Slot::Raw(value) => value,
                };
                let at = ARRAY + 8 * index;
                bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
            }
            let mut old = 0;
            // SAFETY: the data section is part of this committed allocation.
            let protected = unsafe {
                VirtualProtect(
                    base.wrapping_add(DATA_RVA as usize).cast(),
                    0x1000,
                    PAGE_READONLY,
                    &raw mut old,
                )
            };
            assert_ne!(protected, 0, "VirtualProtect failed");
            mapped
        }

        fn bytes(&self) -> &[u8] {
            // SAFETY: the range is committed and readable for its whole length.
            unsafe { slice::from_raw_parts(self.base, SIZE) }
        }

        fn bytes_mut(&mut self) -> &mut [u8] {
            // SAFETY: the range is committed and, before `new` protects the data, writable.
            unsafe { slice::from_raw_parts_mut(self.base, SIZE) }
        }

        fn slots(&self) -> [u64; 3] {
            let slot = |at: usize| u64::from_le_bytes(*self.bytes()[at..].first_chunk().unwrap());
            [slot(ARRAY), slot(ARRAY + 8), slot(ARRAY + 16)]
        }

        fn va(&self, rva: u32) -> u64 {
            (self.base.addr() + rva as usize) as u64
        }

        fn descriptor(flags: u8, tls_callback: u32) -> Descriptor {
            Descriptor {
                machine: AMD64,
                flags,
                original_entry_point: 0x1000,
                runtime_rva: CODE_RVA,
                runtime_len: 0x100,
                tls_callback,
                package_offset: 0x1_0000,
                package_len: 0x1_0000,
                index_digest: [0; 32],
            }
        }

        fn give_back(&self, flags: u8, tls_callback: u32) -> Option<CallbackArray> {
            let descriptor = Self::descriptor(flags, tls_callback);
            // SAFETY: the allocation holds the headers of a mapped image and its sections.
            unsafe { give_back(self.base, &descriptor) }.unwrap()
        }

        /// The array the directory names now.
        fn array(&self) -> CallbackArray {
            let descriptor = Self::descriptor(descriptor_flags::TLS_ENTRY, 0);
            // SAFETY: the allocation holds the headers of a mapped image and its sections.
            unsafe { callback_array(self.base, &descriptor) }
                .unwrap()
                .unwrap()
        }

        /// What the preloader continues to.
        fn continue_from_first(array: CallbackArray) -> usize {
            let mut kept: *const usize = ptr::null();
            // SAFETY: the array lies in a mapped image of the test, and `kept` outlives the call.
            unsafe { continue_from_first(array, Subsystem::Console, &raw mut kept) }.unwrap();
            // SAFETY: the runtime pointed `kept` at what the preloader continues to.
            unsafe { kept.read() }
        }

        /// Points the TLS directory at the slots at `at`, as a package module may.
        fn move_array(&self, at: usize) {
            let field = self.base.wrapping_add(DIRECTORY + CALLBACKS_FIELD);
            // SAFETY: the field lies in this allocation.
            unsafe { write_slot(field, self.base.addr() + at) }.unwrap();
        }

        /// Leaves the page at `rva` reserved, as Windows does past a section's virtual size.
        fn decommit(&self, rva: u32) {
            // SAFETY: the page lies in the allocation, which the test no longer reads there.
            let decommitted = unsafe {
                VirtualFree(
                    self.base.wrapping_add(rva as usize).cast(),
                    0x1000,
                    MEM_DECOMMIT,
                )
            };
            assert_ne!(decommitted, 0, "VirtualFree failed");
        }

        fn protect(&self, rva: u32, protection: u32) {
            let mut old = 0;
            // SAFETY: the page is committed in this allocation.
            let protected = unsafe {
                VirtualProtect(
                    self.base.wrapping_add(rva as usize).cast(),
                    0x1000,
                    protection,
                    &raw mut old,
                )
            };
            assert_ne!(protected, 0, "VirtualProtect failed");
        }

        fn protection(&self, rva: u32) -> u32 {
            let mut info = MEMORY_BASIC_INFORMATION::default();
            // SAFETY: `info` is writable and the address is in this allocation.
            let written = unsafe {
                VirtualQuery(
                    self.base.wrapping_add(rva as usize).cast(),
                    &raw mut info,
                    size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            assert_ne!(written, 0, "VirtualQuery failed");
            info.Protect
        }
    }

    impl Drop for Mapped {
        fn drop(&mut self) {
            // SAFETY: the range came from the `VirtualAlloc` in `new` and is released once.
            unsafe { VirtualFree(self.base.cast(), 0, MEM_RELEASE) };
        }
    }

    /// The parked slot is process-wide.
    fn parked_lock() -> MutexGuard<'static, ()> {
        static LOCK: Mutex<()> = Mutex::new(());
        LOCK.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The loader's call of the callback in a slot it reaches.
    fn reach() {
        pass_over(ptr::null_mut(), 1, ptr::null_mut());
    }

    #[test]
    fn the_slot_gets_back_the_callback_it_held() {
        let mapped = Mapped::new([Slot::At(PRELOADER), Slot::Raw(7), Slot::Empty]);
        mapped.give_back(descriptor_flags::TLS_ENTRY, CALLBACK);
        assert_eq!(mapped.slots(), [mapped.va(CALLBACK), 7, 0]);
        assert_eq!(mapped.protection(DATA_RVA), PAGE_READONLY);
    }

    #[test]
    fn an_empty_slot_gets_back_its_zero() {
        let mapped = Mapped::new([Slot::At(PRELOADER), Slot::Empty, Slot::Empty]);
        mapped.give_back(
            descriptor_flags::TLS_ENTRY | descriptor_flags::EMPTY_TLS_SLOT,
            0,
        );
        assert_eq!(mapped.slots(), [0, 0, 0]);
    }

    #[test]
    fn a_slot_without_the_preloader_is_left_alone() {
        let mapped = Mapped::new([Slot::At(CALLBACK), Slot::Empty, Slot::Empty]);
        mapped.give_back(descriptor_flags::TLS_ENTRY, 0x1900);
        assert_eq!(mapped.slots(), [mapped.va(CALLBACK), 0, 0]);
        let mapped = Mapped::new([Slot::At(PRELOADER), Slot::Empty, Slot::Empty]);
        mapped.give_back(0, 0);
        assert_eq!(mapped.slots(), [mapped.va(PRELOADER), 0, 0]);
    }

    #[test]
    fn the_slots_after_an_empty_first_are_passed_over() {
        let _lock = parked_lock();
        let mapped = Mapped::new([Slot::Empty, Slot::At(CALLBACK), Slot::Raw(7)]);
        Mapped::continue_from_first(mapped.array());
        let stand_in = (pass_over as *const ()).addr() as u64;
        assert_eq!(mapped.slots(), [0, stand_in, 7]);
        reach();
        assert_eq!(mapped.slots(), [0, mapped.va(CALLBACK), stand_in]);
        reach();
        assert_eq!(mapped.slots(), [0, mapped.va(CALLBACK), 7]);
        assert_eq!(mapped.protection(DATA_RVA), PAGE_READONLY);
        // Nothing is left to stand in for.
        reach();
        assert_eq!(mapped.slots(), [0, mapped.va(CALLBACK), 7]);
    }

    #[test]
    fn the_array_is_the_one_the_directory_named_before_the_modules_initialized() {
        let _lock = parked_lock();
        let mapped = Mapped::new([Slot::At(PRELOADER), Slot::Raw(7), Slot::Empty]);
        let array = mapped
            .give_back(
                descriptor_flags::TLS_ENTRY | descriptor_flags::EMPTY_TLS_SLOT,
                0,
            )
            .unwrap();
        // A module names an array the loader does not read; the loader's stays the one to
        // stand in for.
        mapped.move_array(ARRAY + 0x40);
        Mapped::continue_from_first(array);
        let stand_in = (pass_over as *const ()).addr() as u64;
        assert_eq!(mapped.slots(), [0, stand_in, 0]);
        reach();
        assert_eq!(mapped.slots(), [0, 7, 0]);
    }

    const CHILD: &str = "VELAMEN_TLS_SLOT_CHILD";

    /// The child process of [`a_slot_it_cannot_give_back_ends_the_process`].
    #[test]
    #[ignore = "the entry of a child process"]
    fn child() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        let mapped = Mapped::new([Slot::Empty, Slot::At(CALLBACK), Slot::Raw(7)]);
        Mapped::continue_from_first(mapped.array());
        // The page of the slot is gone, so it cannot get back what it held.
        mapped.decommit(DATA_RVA);
        reach();
        println!("the loader went on");
    }

    #[test]
    fn a_slot_it_cannot_give_back_ends_the_process() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "win::tls_slot::tests::child",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(220), "{output:?}");
        assert!(!String::from_utf8_lossy(&output.stdout).contains("the loader went on"));
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("giving a TLS callback slot back failed"),
            "{output:?}"
        );
    }

    #[test]
    fn a_slot_the_loader_cannot_read_ends_the_walk() {
        let _lock = parked_lock();
        let mut mapped = Mapped::new([Slot::Empty; 3]);
        // The next slot, at the start of the code page, holds a callback.
        let code = CODE_RVA as usize;
        mapped.bytes_mut()[code..code + 8].copy_from_slice(&7_u64.to_le_bytes());
        mapped.move_array(code - SLOT_LEN);
        let stop = |array| {
            // SAFETY: the array lies in a mapped image of the test.
            unsafe { continue_from_first(array, Subsystem::Console, ptr::null_mut()) }
        };
        let next =
            |mapped: &Mapped| u64::from_le_bytes(*mapped.bytes()[code..].first_chunk().unwrap());
        // The loader reads an execute-only page, so the runtime stands in for the slot there.
        mapped.protect(CODE_RVA, PAGE_EXECUTE);
        stop(mapped.array()).unwrap();
        assert_eq!(next(&mapped), (pass_over as *const ()).addr() as u64);
        reach();
        assert_eq!(next(&mapped), 7);
        // In a no-access or guard page, or a reserved one, the loader faults and ends its walk,
        // as at the empty first slot; the runtime leaves the slot and the guard alone.
        for protection in [PAGE_NOACCESS, PAGE_READONLY | PAGE_GUARD] {
            mapped.protect(CODE_RVA, protection);
            stop(mapped.array()).unwrap();
            assert_eq!(mapped.protection(CODE_RVA), protection);
        }
        mapped.protect(CODE_RVA, PAGE_READONLY);
        assert_eq!(next(&mapped), 7);
        mapped.decommit(CODE_RVA);
        stop(mapped.array()).unwrap();
        reach();
        assert_eq!(mapped.slots(), [0; 3]);
        // The runtime cannot stand in for a slot past the image the loader reads.
        let array = CallbackArray {
            first: mapped.base.addr() + DATA_RVA as usize,
            end: mapped.base.addr() + DATA_RVA as usize + SLOT_LEN,
        };
        assert!(stop(array).is_err());
    }

    #[test]
    fn the_first_slot_is_read_as_the_loader_reads_it() {
        let _lock = parked_lock();
        let mapped = Mapped::new([Slot::At(CALLBACK), Slot::Raw(7), Slot::Empty]);
        // Named while the directory, in the same page, is readable.
        let array = mapped.array();
        assert_eq!(
            Mapped::continue_from_first(array) as u64,
            mapped.va(CALLBACK)
        );
        // A package module made the array no-access: the loader faults on the first slot and
        // ends its walk, and would on the second.
        mapped.protect(DATA_RVA, PAGE_NOACCESS);
        assert_eq!(Mapped::continue_from_first(array), 0);
        assert_eq!(mapped.protection(DATA_RVA), PAGE_NOACCESS);
        // A guard page: the loader's read faults and removes the guard, after which it would
        // read the second slot, which the runtime stands in for.
        mapped.protect(DATA_RVA, PAGE_READONLY | PAGE_GUARD);
        assert_eq!(Mapped::continue_from_first(array), 0);
        assert_eq!(mapped.protection(DATA_RVA), PAGE_READONLY);
        let stand_in = (pass_over as *const ()).addr() as u64;
        assert_eq!(mapped.slots(), [mapped.va(CALLBACK), stand_in, 0]);
        reach();
        assert_eq!(mapped.slots(), [mapped.va(CALLBACK), 7, 0]);
    }

    #[test]
    fn the_loader_goes_on_after_a_first_slot_with_a_callback() {
        let _lock = parked_lock();
        let mapped = Mapped::new([Slot::At(CALLBACK), Slot::Raw(7), Slot::Empty]);
        Mapped::continue_from_first(mapped.array());
        assert_eq!(mapped.slots(), [mapped.va(CALLBACK), 7, 0]);
        let mapped = Mapped::new([Slot::Empty, Slot::Empty, Slot::Raw(7)]);
        Mapped::continue_from_first(mapped.array());
        assert_eq!(mapped.slots(), [0, 0, 7]);
    }
}
