//! Keeping Rust panics and Win32 last errors inside a hook entry.

use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};

use windows_sys::Win32::Foundation::{GetLastError, SetLastError};

/// A panic that [`catch`] contained at an ABI boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Panic;

/// Contains a panic in `body`, restoring the Win32 last error from entry. On success the last
/// error stays as `body` left it, so cleanup after a pass-through call must not change it.
pub fn catch<T>(body: impl FnOnce() -> T) -> Result<T, Panic> {
    let saved = last_error();
    if let Ok(value) = catch_unwind(AssertUnwindSafe(body)) {
        Ok(value)
    } else {
        set_last_error(saved);
        Err(Panic)
    }
}

#[must_use]
pub fn last_error() -> u32 {
    // SAFETY: GetLastError reads one thread-local value and has no preconditions.
    unsafe { GetLastError() }
}

pub fn set_last_error(code: u32) {
    // SAFETY: SetLastError writes one thread-local value and has no preconditions.
    unsafe { SetLastError(code) };
}

impl fmt::Display for Panic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a panic was contained at an ABI boundary")
    }
}

impl std::error::Error for Panic {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_successful_call_keeps_the_last_error_it_set() {
        set_last_error(1234);
        let result = catch(|| {
            set_last_error(5678);
            42
        });
        assert_eq!(result.ok(), Some(42));
        assert_eq!(last_error(), 5678);
    }

    #[test]
    fn a_panic_is_contained_and_restores_the_previous_last_error() {
        set_last_error(4321);
        let result = catch(|| {
            set_last_error(9999);
            panic!("failure inside a hook");
        });
        assert_eq!(result.err(), Some(Panic));
        assert_eq!(last_error(), 4321);
    }
}
