//! Module loading back end: Windows maps a placeholder file, the `NtMapViewOfSection` hook
//! writes the real image into the view before the loader reads its headers, and
//! [`PlaceholderSet::load`] restores the real image's CFG targets after the loader returns.

mod cfg;
mod fill;
mod foreign;
mod map;
pub(crate) mod placeholder;

pub use cfg::CfgError;
pub use fill::FillError;
pub use map::{MapError, install};
pub(crate) use placeholder::{Dependencies, placeholder_parent};
pub use placeholder::{LoadError, PlaceholderError, PlaceholderSet};

#[cfg(test)]
mod test_support {
    use std::path::PathBuf;
    use std::{env, fs, ptr};

    use windows_sys::Win32::System::Memory::{
        MEM_RELEASE, PAGE_PROTECTION_FLAGS, VirtualAlloc, VirtualFree,
    };

    use super::fill::RealImage;

    /// Memory of the test's own, released when dropped.
    pub(super) struct Allocation(pub(super) *mut u8);

    impl Allocation {
        pub(super) fn new(size: usize, state: u32, protect: PAGE_PROTECTION_FLAGS) -> Self {
            // SAFETY: the test owns the returned range until `Drop` releases it.
            let address = unsafe { VirtualAlloc(ptr::null(), size, state, protect) }.cast::<u8>();
            assert!(!address.is_null(), "VirtualAlloc failed");
            Self(address)
        }
    }

    impl Drop for Allocation {
        fn drop(&mut self) {
            // SAFETY: the range came from the `VirtualAlloc` in `new` and is released once.
            unsafe { VirtualFree(self.0.cast(), 0, MEM_RELEASE) };
        }
    }

    pub(super) fn kernel32() -> RealImage {
        let root = env::var_os("SystemRoot").expect("SystemRoot is not set");
        let data = fs::read(PathBuf::from(root).join(r"System32\kernel32.dll"))
            .expect("reading kernel32.dll failed");
        RealImage::new(data).expect("kernel32.dll is not a usable x64 image")
    }
}
