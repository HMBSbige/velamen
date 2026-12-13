use crate::error::BootstrapError;

/// Loads the placeholder away from the inner module's preferred base, so the fill must apply
/// base relocations.
pub const FLAG_FORCE_REBASE: u32 = 1;

/// Reports a mapped view smaller than the image to the fill.
pub const FLAG_TEST_SHORT_VIEW: u32 = 1 << 31;

/// The tests' inner module returns a fixed value at once instead of checking the loader state;
/// the bootstrap only passes the flag on.
pub const FLAG_TEST_FIXED_RETURN: u32 = 1 << 30;

/// Makes the CFG restoration fail after the first page.
pub const FLAG_TEST_CFG_FAILURE: u32 = 1 << 29;

/// The flags a build honours: every `FLAG_*` with `test-hooks`, none in a product's bootstrap.
#[cfg(feature = "test-hooks")]
const HONOURED_FLAGS: u32 =
    FLAG_FORCE_REBASE | FLAG_TEST_SHORT_VIEW | FLAG_TEST_FIXED_RETURN | FLAG_TEST_CFG_FAILURE;
#[cfg(not(feature = "test-hooks"))]
const HONOURED_FLAGS: u32 = 0;

/// The inner module's `velamen_runtime_main`: it receives the bootstrap's argument block,
/// and the bootstrap returns its result.
pub type RuntimeMain = unsafe extern "system" fn(*const BootstrapArgs) -> u32;

/// The longest logical name, in UTF-16 units.
pub(crate) const MAX_LOGICAL_UNITS: usize = 512;

/// One bootstrap request. Strings are UTF-16 without a required terminator.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct BootstrapArgs {
    /// `size_of::<BootstrapArgs>()` as compiled by the caller.
    pub size: u32,
    /// `FLAG_*` bits, for the tests: a bootstrap built without the `test-hooks` feature rejects
    /// any.
    pub flags: u32,
    /// Base address of the loaded main image.
    pub main_image_base: usize,
    /// The inner module's PE bytes.
    pub inner_bytes: *const u8,
    /// Length of `inner_bytes`.
    pub inner_length: usize,
    /// Relative logical name of the inner module, with `\` separators.
    pub logical_name: *const u16,
    /// Length of `logical_name` in UTF-16 units.
    pub logical_name_len: usize,
    /// Written with the loaded module's base address when not null.
    pub inner_base_out: *mut usize,
    /// Written with the failing Win32 error, when one exists and this is not null.
    pub last_error_out: *mut u32,
    /// From the TLS preloader: where it keeps the address it reads the callback to continue to
    /// from, the first slot of the main image's TLS callback array, which the runtime may point
    /// elsewhere. Null from other callers.
    pub first_tls_slot: *mut *const usize,
}

impl BootstrapArgs {
    pub(crate) fn validate(&self) -> Result<(), BootstrapError> {
        if usize::try_from(self.size).ok() != Some(size_of::<Self>())
            || self.flags & !HONOURED_FLAGS != 0
            || self.main_image_base == 0
        {
            return Err(BootstrapError::InvalidArgs);
        }
        if self.inner_bytes.is_null() || self.inner_length == 0 || self.inner_length > 1 << 30 {
            return Err(BootstrapError::InvalidArgs);
        }
        if self.logical_name.is_null()
            || self.logical_name_len == 0
            || self.logical_name_len > MAX_LOGICAL_UNITS
        {
            return Err(BootstrapError::InvalidArgs);
        }
        Ok(())
    }
}

/// Rejects, rather than normalizes, a name that could leave the placeholder directory or that
/// Win32 path resolution would change, so that the placeholder's extended-length and plain
/// spellings name the same file.
pub(crate) fn validate_logical(units: &[u16]) -> Result<(), BootstrapError> {
    if units.len() > MAX_LOGICAL_UNITS || units.iter().copied().any(invalid_unit) {
        return Err(BootstrapError::InvalidLogicalName);
    }
    units
        .split(|&unit| unit == u16::from(b'\\'))
        .try_for_each(validate_component)
}

fn validate_component(component: &[u16]) -> Result<(), BootstrapError> {
    if component.is_empty() || component.len() > 255 {
        return Err(BootstrapError::InvalidLogicalName);
    }
    // A trailing dot also rejects `.` and `..`.
    if matches!(component.last(), Some(&unit) if unit == u16::from(b'.') || unit == u16::from(b' '))
    {
        return Err(BootstrapError::InvalidLogicalName);
    }
    Ok(())
}

fn invalid_unit(unit: u16) -> bool {
    matches!(
        unit,
        0x0000..=0x001F | 0x0022 | 0x002A | 0x002F | 0x003A | 0x003C | 0x003E | 0x003F | 0x007C
    )
}

#[cfg(all(test, not(feature = "test-hooks")))]
mod tests {
    use core::ptr;

    use super::*;

    #[test]
    fn a_product_bootstrap_rejects_every_flag() {
        let request = |flags| BootstrapArgs {
            size: u32::try_from(size_of::<BootstrapArgs>()).unwrap(),
            flags,
            main_image_base: 0x1_4000_0000,
            inner_bytes: ptr::dangling(),
            inner_length: 1,
            logical_name: ptr::dangling(),
            logical_name_len: 1,
            inner_base_out: ptr::null_mut(),
            last_error_out: ptr::null_mut(),
            first_tls_slot: ptr::null_mut(),
        };
        assert_eq!(request(0).validate(), Ok(()));
        for bit in 0..u32::BITS {
            let flag = 1 << bit;
            assert_eq!(
                request(flag).validate(),
                Err(BootstrapError::InvalidArgs),
                "{flag:#x}"
            );
        }
    }
}
