use std::{ptr, slice};

use windows_sys::Win32::System::IO::{IO_STATUS_BLOCK, IO_STATUS_BLOCK_0};
use windows_sys::core::NTSTATUS;

/// Keeps the caller's pointer rather than a reference: an original the call is passed to
/// writes through the same pointer.
pub(crate) struct Out<T>(*mut T);

impl<T> Clone for Out<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for Out<T> {}

impl<T> Out<T> {
    /// # Safety
    ///
    /// `pointer` must be null or valid for reads and writes of a `T`, at any alignment,
    /// until the entry returns.
    pub(crate) unsafe fn new(pointer: *mut T) -> Self {
        Self(pointer)
    }

    pub(crate) fn is_null(self) -> bool {
        self.0.is_null()
    }

    pub(crate) fn as_ptr(self) -> *mut T {
        self.0
    }

    pub(crate) fn set(self, value: T) {
        if !self.0.is_null() {
            // SAFETY: `new`'s caller guarantees that a pointer that is not null is writable.
            unsafe { self.0.write_unaligned(value) };
        }
    }

    /// # Safety
    ///
    /// Unless the pointer is null, an original must have written a `T` through it.
    pub(crate) unsafe fn written(self) -> Option<T> {
        if self.0.is_null() {
            return None;
        }
        // SAFETY: `new`'s caller guarantees the pointer is readable, and this caller that it
        // holds a `T`.
        Some(unsafe { self.0.read_unaligned() })
    }
}

impl Out<IO_STATUS_BLOCK> {
    /// Writes the status block as the kernel does. A request that may name an event or APC
    /// completes through [`super::completion::Notify::deliver`], which also signals them.
    pub(crate) fn report(self, status: NTSTATUS, information: usize) {
        // The kernel copies a status block whose pointer-sized union it zeroed, so the bytes
        // beside `Status` read as zero, as `OVERLAPPED.Internal` shows (measured).
        let mut anonymous = IO_STATUS_BLOCK_0 {
            Pointer: ptr::null_mut(),
        };
        anonymous.Status = status;
        self.set(IO_STATUS_BLOCK {
            Anonymous: anonymous,
            Information: information,
        });
    }
}

/// # Safety
///
/// `pointer` must be null or valid for reads and writes of `len` elements until the entry
/// returns, and only the slice may access them while it is used.
pub(crate) unsafe fn buffer<'a, T>(pointer: *mut T, len: usize) -> Option<&'a mut [T]> {
    if pointer.is_null() {
        return None;
    }
    // SAFETY: the caller's guarantee.
    Some(unsafe { slice::from_raw_parts_mut(pointer, len) })
}

pub(crate) fn copy_terminated<T: Copy + Default>(text: &[T], buffer: &mut [T]) -> Option<usize> {
    let copied = text.len().min(buffer.len().checked_sub(1)?);
    let (head, tail) = buffer.split_at_mut_checked(copied)?;
    head.copy_from_slice(text.get(..copied)?);
    *tail.first_mut()? = T::default();
    Some(copied)
}
