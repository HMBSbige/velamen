//! A thread that ends the process by exiting has the loader release its implicit TLS, and clear
//! the TEB's pointer to its TLS array, before the loader runs `DLL_PROCESS_DETACH` on it, where
//! DLLs still call the hooks: bcryptprimitives closes its random number generator's handles
//! there. Every thread-local value of the runtime, and of the standard library linked into it,
//! is read through that pointer, so each way into the runtime first [`ensure`]s one for the
//! call. Nothing on such a call may register a thread-local destructor: the block goes with it.

use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::ptr;

/// `IMAGE_TLS_DIRECTORY64`.
#[repr(C)]
struct TlsDirectory {
    start_of_raw_data: usize,
    end_of_raw_data: usize,
    address_of_index: usize,
    address_of_callbacks: usize,
    size_of_zero_fill: u32,
    characteristics: u32,
}

unsafe extern "C" {
    /// This image's TLS directory, which the CRT defines and the loader relocates.
    static _tls_used: TlsDirectory;
}

/// Slots of a substitute array. Those of other modules stay null, so a thread-local read of
/// theirs faults as it does with no array at all rather than reading past this one.
const SLOTS: usize = 1024;

/// A TLS array of this thread's, whose slot for this image holds a fresh block, as the loader
/// gives a new thread. Dropping it clears the TEB's pointer again, as the loader left it for
/// what runs after the runtime returns.
#[must_use]
pub(crate) struct Substitute {
    /// Freed only after the pointer to it is cleared.
    array: Box<[usize]>,
    block: *mut u8,
    layout: Layout,
}

/// A [`Substitute`] for the outermost call into the runtime on a thread whose TLS the loader
/// has released; `None` on any other thread or call.
pub(crate) fn ensure() -> Option<Substitute> {
    if tls_array() != 0 {
        return None;
    }
    let substitute = Substitute::new()?;
    set_tls_array(substitute.array.as_ptr() as usize);
    Some(substitute)
}

impl Substitute {
    fn new() -> Option<Self> {
        // SAFETY: the CRT defines the directory in this image, and nothing writes it.
        let directory = unsafe { &_tls_used };
        // SAFETY: the loader wrote this image's TLS index there before the image ran.
        let index = unsafe { (directory.address_of_index as *const u32).read() } as usize;
        let template = directory
            .end_of_raw_data
            .checked_sub(directory.start_of_raw_data)?;
        let size = template.checked_add(directory.size_of_zero_fill as usize)?;
        // `IMAGE_SCN_ALIGN_*`, which the loader's heap block of 16 bytes covers at the least.
        let align = match (directory.characteristics >> 20) & 0xF {
            0 => 16,
            code => (1_usize << (code - 1)).max(16),
        };
        let layout = Layout::from_size_align(size.max(1), align).ok()?;
        // SAFETY: the layout is not zero-sized.
        let block = unsafe { alloc_zeroed(layout) };
        if block.is_null() {
            return None;
        }
        // SAFETY: the template lies in this image, and the block holds at least `template`
        // bytes.
        unsafe {
            ptr::copy_nonoverlapping(directory.start_of_raw_data as *const u8, block, template);
        }
        let mut array = vec![0_usize; SLOTS.max(index.checked_add(1)?)].into_boxed_slice();
        *array.get_mut(index)? = block as usize;
        Some(Self {
            array,
            block,
            layout,
        })
    }
}

impl Drop for Substitute {
    fn drop(&mut self) {
        set_tls_array(0);
        // SAFETY: `new` allocated the block with this layout, and nothing reads it any more.
        unsafe { dealloc(self.block, self.layout) };
    }
}

fn tls_array() -> usize {
    let array: usize;
    // SAFETY: on x64 `gs:[0x58]` is the TEB's TLS array pointer, which compiled TLS accesses
    // read; reading it has no other effect.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        std::arch::asm!(
            "mov {}, gs:[0x58]",
            out(reg) array,
            options(nostack, preserves_flags, readonly),
        );
    }
    // SAFETY: on ARM64 `x18` holds the TEB, whose TLS array pointer is at the same offset.
    #[cfg(target_arch = "aarch64")]
    unsafe {
        std::arch::asm!(
            "ldr {}, [x18, #0x58]",
            out(reg) array,
            options(nostack, preserves_flags, readonly),
        );
    }
    array
}

fn set_tls_array(array: usize) {
    // SAFETY: on x64 `gs:[0x58]` is the TEB's TLS array pointer, which only this thread reads,
    // and which the loader no longer owns once it has cleared it.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        std::arch::asm!(
            "mov gs:[0x58], {}",
            in(reg) array,
            options(nostack, preserves_flags),
        );
    }
    // SAFETY: as above, through `x18`, which holds the TEB on ARM64.
    #[cfg(target_arch = "aarch64")]
    unsafe {
        std::arch::asm!(
            "str {}, [x18, #0x58]",
            in(reg) array,
            options(nostack, preserves_flags),
        );
    }
}
