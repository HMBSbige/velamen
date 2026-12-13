//! A thread that ends the process by exiting has the loader release its implicit TLS, and clear
//! the TEB's TLS array pointer, before the loader runs `DLL_PROCESS_DETACH` on it; DLLs still
//! call hooked functions there. [`without_tls`] puts a thread in that state around one call.

use std::arch::asm;
use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};

use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{
    CreateThread, GetExitCodeThread, INFINITE, WaitForSingleObject,
};

/// # Safety
///
/// Nothing on this thread may read a thread-local value while the pointer is not its own.
unsafe fn exchange_tls_array(value: usize) -> usize {
    let previous;
    // SAFETY: `gs:[0x58]` is the TEB's TLS array pointer; the caller's guarantee covers it.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        asm!(
            "xchg {value}, gs:[0x58]",
            value = inout(reg) value => previous,
            options(nostack, preserves_flags),
        );
    }
    // SAFETY: `x18` holds the TEB, whose TLS array pointer is at the same offset.
    #[cfg(target_arch = "aarch64")]
    unsafe {
        asm!(
            "ldr {previous}, [x18, #0x58]",
            "str {value}, [x18, #0x58]",
            previous = out(reg) previous,
            value = in(reg) value,
            options(nostack, preserves_flags),
        );
    }
    previous
}

struct Job<'a, T> {
    body: fn(&T) -> u32,
    context: &'a T,
    /// Whether the TLS array pointer was still set when `body` returned, as the loader would not
    /// have left it for what runs next.
    left_set: AtomicBool,
}

/// Reads no thread-local value while the pointer is clear.
unsafe extern "system" fn run<T>(job: *mut c_void) -> u32 {
    // SAFETY: `without_tls` passes its job, which outlives the thread.
    let job = unsafe { &*job.cast::<Job<'_, T>>() };
    // SAFETY: the pointer is restored before anything here reads a thread-local value, and
    // `body` reads none.
    let saved = unsafe { exchange_tls_array(0) };
    let result = (job.body)(job.context);
    // SAFETY: restores the thread's own pointer.
    let left = unsafe { exchange_tls_array(saved) };
    job.left_set.store(left != 0, Ordering::Relaxed);
    result
}

/// Runs `body(context)` on a new thread without implicit TLS and returns its result. `body`
/// must read no thread-local value of its own: it cannot panic or print.
pub(crate) fn without_tls<T>(body: fn(&T) -> u32, context: &T) -> u32 {
    let job = Job {
        body,
        context,
        left_set: AtomicBool::new(false),
    };
    // SAFETY: the routine takes the job as its parameter, and the thread is waited for before
    // the job goes away.
    let thread = unsafe {
        CreateThread(
            ptr::null(),
            0,
            Some(run::<T>),
            (&raw const job).cast_mut().cast(),
            0,
            ptr::null_mut(),
        )
    };
    assert!(!thread.is_null(), "CreateThread failed");
    // SAFETY: `thread` is a thread handle this function owns.
    let waited = unsafe { WaitForSingleObject(thread, INFINITE) };
    assert_eq!(waited, WAIT_OBJECT_0);
    let mut code = 0;
    // SAFETY: the thread has ended, and `code` is writable.
    let read = unsafe { GetExitCodeThread(thread, &raw mut code) };
    // SAFETY: the handle is this function's own.
    unsafe { CloseHandle(thread) };
    assert_ne!(read, 0, "GetExitCodeThread failed");
    assert!(
        !job.left_set.load(Ordering::Relaxed),
        "a TLS array pointer was left set"
    );
    code
}
