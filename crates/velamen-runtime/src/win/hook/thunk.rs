//! Executable thunks for patched export tables.
//!
//! A thunk page lies within two gigabytes of a module base, preferably above it, so that a thunk
//! has a 32-bit RVA that can be written to that module's export address table.

use std::fmt;
use std::io;
use std::ptr::NonNull;

#[cfg(target_arch = "x86_64")]
use windows_sys::Win32::System::Memory::PAGE_READWRITE;

use super::memory;

/// Bytes in a thunk: 14 of code and target, padded to 16.
#[cfg(target_arch = "x86_64")]
const THUNK_LEN: usize = 16;

pub fn control_flow_guard_enabled() -> Result<bool, ThunkError> {
    memory::cfg_enabled().map_err(ThunkError::Memory)
}

/// One thunk at the start of a private executable page, which is released when the thunk is
/// dropped.
#[derive(Debug)]
pub(super) struct Thunk {
    page: NonNull<u8>,
}

impl Thunk {
    /// Allocates a page within two gigabytes of `anchor`, preferably above it, and writes a
    /// thunk forwarding to `target`, which is not null, into it.
    pub(super) fn new(anchor: *mut u8, target: *const ()) -> Result<Self, ThunkError> {
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = (anchor, target);
            Err(ThunkError::UnsupportedArchitecture)
        }
        #[cfg(target_arch = "x86_64")]
        {
            let page = memory::allocate_near(anchor as usize, memory::PAGE_LEN)
                .map_err(ThunkError::Memory)?;
            // Owns the page from here, so that a failed write releases it.
            let thunk = Self { page };
            thunk.write(target)?;
            Ok(thunk)
        }
    }

    #[cfg(target_arch = "x86_64")]
    fn write(&self, target: *const ()) -> Result<(), ThunkError> {
        let [t0, t1, t2, t3, t4, t5, t6, t7] = (target as usize).to_le_bytes();
        // `jmp qword ptr [rip + 0]`, directly followed by the target address.
        let bytes: [u8; THUNK_LEN] = [0xFF, 0x25, 0, 0, 0, 0, t0, t1, t2, t3, t4, t5, t6, t7, 0, 0];

        let address = self.page.as_ptr();
        memory::protect(address, THUNK_LEN, PAGE_READWRITE).map_err(ThunkError::Memory)?;
        // SAFETY: `address` is the start of our private page, writable for `THUNK_LEN` bytes.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), address, THUNK_LEN) };
        memory::protect(address, THUNK_LEN, memory::EXECUTABLE).map_err(ThunkError::Memory)?;
        memory::flush_instruction_cache(address.cast_const(), THUNK_LEN)
            .map_err(ThunkError::Memory)?;
        if memory::cfg_enabled().map_err(ThunkError::Memory)? {
            memory::mark_call_target(address, memory::PAGE_LEN)
                .map_err(ThunkError::ControlFlowGuard)?;
        }
        Ok(())
    }

    /// The thunk's entry point.
    #[must_use]
    pub(super) fn address(&self) -> *const () {
        self.page.as_ptr().cast()
    }

    /// `None` when the page is below `module_base` or beyond `u32` range from it.
    #[must_use]
    pub(super) fn rva_from(&self, module_base: *mut u8) -> Option<u32> {
        let address = self.address() as usize;
        let base = module_base as usize;
        u32::try_from(address.checked_sub(base)?).ok()
    }
}

impl Drop for Thunk {
    fn drop(&mut self) {
        if memory::cfg_enabled().unwrap_or(false) {
            memory::clear_call_target(self.page.as_ptr(), memory::PAGE_LEN);
        }
        memory::release(self.page);
    }
}

#[derive(Debug)]
pub enum ThunkError {
    Memory(io::Error),
    /// Windows refused to register the thunk as a control-flow guard call target.
    ControlFlowGuard(io::Error),
    UnsupportedArchitecture,
}

impl fmt::Display for ThunkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Memory(error) => write!(f, "creating a thunk page failed: {error}"),
            Self::ControlFlowGuard(error) => {
                write!(
                    f,
                    "registering a thunk with control-flow guard failed: {error}"
                )
            }
            Self::UnsupportedArchitecture => {
                f.write_str("thunks are not implemented for this architecture")
            }
        }
    }
}

impl std::error::Error for ThunkError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Memory(error) | Self::ControlFlowGuard(error) => Some(error),
            Self::UnsupportedArchitecture => None,
        }
    }
}
