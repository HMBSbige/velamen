//! What the tests' bootstrap adds: the faults the test `FLAG_*` bits inject, and a callback the
//! tests run between the placeholder's write and its load, to change what its path leads to: the
//! address of an `extern "system" fn(*const u16)`, in decimal, in the `VELAMEN_TEST_ON_WRITE`
//! environment variable, called with the placeholder's path. The image has no writable section
//! to keep it in.

use crate::api::{self, function, lookup, wide_ascii};
use crate::args::{FLAG_FORCE_REBASE, FLAG_TEST_CFG_FAILURE, FLAG_TEST_SHORT_VIEW};
use crate::placeholder::PlaceholderPath;

type GetEnvironmentVariableWFn = unsafe extern "system" fn(*const u16, *mut u16, u32) -> u32;
type OnWrite = unsafe extern "system" fn(*const u16);

#[derive(Debug, Clone, Copy)]
pub(crate) struct Faults {
    force_rebase: bool,
    /// The bytes of a mapped view hidden from the fill.
    pub(crate) view_shortage: usize,
    pub(crate) cfg_failure: bool,
}

impl Faults {
    pub(crate) fn of(flags: u32) -> Self {
        Self {
            force_rebase: flags & FLAG_FORCE_REBASE != 0,
            view_shortage: if flags & FLAG_TEST_SHORT_VIEW != 0 {
                0x1000
            } else {
                0
            },
            cfg_failure: flags & FLAG_TEST_CFG_FAILURE != 0,
        }
    }

    /// The placeholder's base for an inner module that prefers `base`.
    pub(crate) fn image_base(self, base: u64) -> u64 {
        if self.force_rebase {
            base.wrapping_add(0x4000_0000) & !0xFFFF
        } else {
            base
        }
    }
}

pub(crate) fn written(path: &mut PlaceholderPath<'_>) {
    let Some(callback) = callback() else {
        return;
    };
    // SAFETY: the test sets the address of a function of this ABI in this process.
    let _ = path.with_plain(|placeholder| unsafe { callback(placeholder) });
}

fn callback() -> Option<OnWrite> {
    let core = api::core().ok()?;
    let kernel32 = api::module(&core, b"kernel32.dll")?;
    let get: GetEnvironmentVariableWFn =
        function(lookup(&core, kernel32, c"GetEnvironmentVariableW"))?;
    let mut variable = [0u16; 32];
    let variable = wide_ascii(&mut variable, b"VELAMEN_TEST_ON_WRITE")?;
    let mut value = [0u16; 32];
    // SAFETY: the name is NUL-terminated and `value` is writable for its length.
    let length = unsafe { get(variable.as_ptr(), value.as_mut_ptr(), 32) };
    let digits = value.get(..usize::try_from(length).ok()?)?;
    let mut address = 0usize;
    for &digit in digits {
        let digit = u8::try_from(digit).ok().filter(u8::is_ascii_digit)?;
        address = address
            .checked_mul(10)?
            .checked_add(usize::from(digit - b'0'))?;
    }
    // SAFETY: the test stores the address of a function of this ABI.
    (address != 0).then(|| unsafe { core::mem::transmute::<usize, OnWrite>(address) })
}
