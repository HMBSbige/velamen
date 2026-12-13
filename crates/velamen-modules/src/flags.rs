//! Measured on Windows 11 build 26300: any bit above `0xFFFF`, `LOAD_LIBRARY_AS_DATAFILE` with
//! `LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE`, and `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR` with a name that
//! is not a full path fail with `ERROR_INVALID_PARAMETER`. Such requests are left to Windows so
//! it reports its own error.

use crate::error::{InvalidHandleFlags, RequestError};

/// `dwFlags` of `LoadLibraryEx`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct LoadFlags(pub u32);

impl LoadFlags {
    /// `LOAD_LIBRARY_AS_DATAFILE`.
    pub const AS_DATAFILE: Self = Self(0x2);
    /// `LOAD_WITH_ALTERED_SEARCH_PATH`.
    pub const WITH_ALTERED_SEARCH_PATH: Self = Self(0x8);
    /// `LOAD_LIBRARY_AS_IMAGE_RESOURCE`.
    pub const AS_IMAGE_RESOURCE: Self = Self(0x20);
    /// `LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE`.
    pub const AS_DATAFILE_EXCLUSIVE: Self = Self(0x40);
    /// `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR`.
    pub const SEARCH_DLL_LOAD_DIR: Self = Self(0x100);
    /// `LOAD_LIBRARY_SEARCH_APPLICATION_DIR`.
    pub const SEARCH_APPLICATION_DIR: Self = Self(0x200);
    /// `LOAD_LIBRARY_SEARCH_USER_DIRS`.
    pub const SEARCH_USER_DIRS: Self = Self(0x400);
    /// `LOAD_LIBRARY_SEARCH_SYSTEM32`.
    pub const SEARCH_SYSTEM32: Self = Self(0x800);
    /// `LOAD_LIBRARY_SEARCH_DEFAULT_DIRS`.
    pub const SEARCH_DEFAULT_DIRS: Self = Self(0x1000);
    /// `LOAD_LIBRARY_SAFE_CURRENT_DIRS`.
    pub const SAFE_CURRENT_DIRS: Self = Self(0x2000);
    /// `LOAD_LIBRARY_SEARCH_SYSTEM32_NO_FORWARDER`.
    pub const SEARCH_SYSTEM32_NO_FORWARDER: Self = Self(0x4000);

    /// Every `LOAD_LIBRARY_SEARCH_*` flag.
    pub const SEARCH: Self = Self(0x100 | 0x200 | 0x400 | 0x800 | 0x1000 | 0x4000);
    /// The flags that map the file as data or as an image resource.
    pub const DATA: Self = Self(0x2 | 0x20 | 0x40);
    /// The bits Windows accepts at all.
    pub const DEFINED: Self = Self(0xFFFF);

    #[must_use]
    pub(crate) const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    #[must_use]
    pub(crate) const fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    #[must_use]
    pub(crate) const fn and(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// The bits set in either.
    #[must_use]
    pub const fn or(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether Windows rejects the flags with `ERROR_INVALID_PARAMETER` regardless of the
    /// name.
    #[must_use]
    pub(crate) const fn rejected_by_windows(self) -> bool {
        !Self::DEFINED.contains(self)
            || self.contains(Self::AS_DATAFILE.or(Self::AS_DATAFILE_EXCLUSIVE))
    }

    /// How the request maps the file.
    #[must_use]
    pub(crate) const fn mode(self) -> LoadMode {
        if self.intersects(Self::DATA) {
            LoadMode::Data(DataView {
                image_resource: self.contains(Self::AS_IMAGE_RESOURCE),
                exclusive: self.contains(Self::AS_DATAFILE_EXCLUSIVE),
            })
        } else {
            LoadMode::Image
        }
    }

    /// Checks the flags of a request that selected a package module.
    ///
    /// Only search flags, `LOAD_LIBRARY_SAFE_CURRENT_DIRS` and data flags are accepted; every
    /// other flag changes what loading means (no initialization, signing or integrity policy,
    /// package identity).
    ///
    /// # Errors
    ///
    /// [`RequestError::ConflictingSearchFlags`] for an altered search path with search flags,
    /// which Windows answers inconsistently (measured: success for an image without imports,
    /// `ERROR_INVALID_PARAMETER` once imports are resolved); [`RequestError::Unsupported`] for
    /// any other flag.
    pub(crate) const fn check_for_package(self) -> Result<LoadMode, RequestError> {
        if self.contains(Self::WITH_ALTERED_SEARCH_PATH) && self.intersects(Self::SEARCH) {
            return Err(RequestError::ConflictingSearchFlags(self));
        }
        let mode = self.mode();
        let search = Self::WITH_ALTERED_SEARCH_PATH
            .or(Self::SEARCH)
            .or(Self::SAFE_CURRENT_DIRS);
        let allowed = match mode {
            LoadMode::Image => search,
            LoadMode::Data(_) => search.or(Self::DATA),
        };
        if allowed.contains(self) {
            Ok(mode)
        } else {
            Err(RequestError::Unsupported(self))
        }
    }
}

/// How a load request maps the module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum LoadMode {
    /// An executable image: imports resolved, initialized, listed as a loaded module.
    Image,
    /// A read-only view for resource APIs, neither initialized nor listed.
    Data(DataView),
}

/// The kind of view a data or resource load asks for.
///
/// Each such load maps its own view with a handle tagged in the low bits (measured: 2 with
/// `LOAD_LIBRARY_AS_IMAGE_RESOURCE`, else 1), unless the module is already loaded as an image:
/// then the image handle is returned with one more reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DataView {
    /// Mapped with image layout (`LOAD_LIBRARY_AS_IMAGE_RESOURCE`).
    pub image_resource: bool,
    /// `LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE`.
    pub exclusive: bool,
}

/// `dwFlags` of `GetModuleHandleEx`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct HandleFlags(pub u32);

impl HandleFlags {
    /// `GET_MODULE_HANDLE_EX_FLAG_PIN`.
    pub const PIN: Self = Self(0x1);
    /// `GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT`.
    pub const UNCHANGED_REFCOUNT: Self = Self(0x2);
    /// `GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS`.
    pub const FROM_ADDRESS: Self = Self(0x4);

    /// What the call does to the module's reference count.
    ///
    /// # Errors
    ///
    /// Unknown bits, and `PIN` with `UNCHANGED_REFCOUNT` (measured).
    pub const fn reference(self) -> Result<HandleReference, InvalidHandleFlags> {
        let pin = self.0 & Self::PIN.0 != 0;
        let unchanged = self.0 & Self::UNCHANGED_REFCOUNT.0 != 0;
        if self.0 & !(Self::PIN.0 | Self::UNCHANGED_REFCOUNT.0 | Self::FROM_ADDRESS.0) != 0
            || (pin && unchanged)
        {
            return Err(InvalidHandleFlags(self.0));
        }
        Ok(if pin {
            HandleReference::Pin
        } else if unchanged {
            HandleReference::Unchanged
        } else {
            HandleReference::Add
        })
    }
}

/// The effect of `GetModuleHandleEx` on the module it finds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HandleReference {
    /// One more reference, released by `FreeLibrary`.
    Add,
    /// No change.
    Unchanged,
    /// The module stays loaded until the process ends.
    Pin,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_rejects_undefined_bits_and_both_data_flags() {
        for bits in [0x1_0000, 0x8000_0000, 0x42, 0x62] {
            assert!(LoadFlags(bits).rejected_by_windows(), "{bits:#x}");
        }
        for bits in [0, 0x2, 0x20, 0x22, 0x40, 0x8, 0x1100, 0x8000] {
            assert!(!LoadFlags(bits).rejected_by_windows(), "{bits:#x}");
        }
    }

    #[test]
    fn modes() {
        assert_eq!(LoadFlags(0x8).mode(), LoadMode::Image);
        let data = |image_resource, exclusive| {
            LoadMode::Data(DataView {
                image_resource,
                exclusive,
            })
        };
        assert_eq!(LoadFlags(0x2).mode(), data(false, false));
        assert_eq!(LoadFlags(0x40).mode(), data(false, true));
        assert_eq!(LoadFlags(0x20).mode(), data(true, false));
        assert_eq!(LoadFlags(0x22).mode(), data(true, false));
        assert_eq!(LoadFlags(0x60).mode(), data(true, true));
    }

    #[test]
    fn package_flags() {
        for bits in [
            0, 0x8, 0x100, 0x200, 0x400, 0x800, 0x1000, 0x1f00, 0x4000, 0x2, 0x22, 0x40, 0xa,
            0x1202, 0x2000, 0x2008, 0x2200, 0x2002,
        ] {
            assert!(LoadFlags(bits).check_for_package().is_ok(), "{bits:#x}");
        }
        for bits in [0x1, 0x4, 0x10, 0x80, 0x8000, 0x3, 0x1001, 0x2001] {
            assert_eq!(
                LoadFlags(bits).check_for_package(),
                Err(RequestError::Unsupported(LoadFlags(bits))),
                "{bits:#x}"
            );
        }
        for bits in [0x808, 0x208, 0x10a] {
            assert_eq!(
                LoadFlags(bits).check_for_package(),
                Err(RequestError::ConflictingSearchFlags(LoadFlags(bits))),
                "{bits:#x}"
            );
        }
    }

    #[test]
    fn handle_flags() {
        assert_eq!(HandleFlags(0).reference(), Ok(HandleReference::Add));
        assert_eq!(HandleFlags(4).reference(), Ok(HandleReference::Add));
        assert_eq!(HandleFlags(1).reference(), Ok(HandleReference::Pin));
        assert_eq!(HandleFlags(6).reference(), Ok(HandleReference::Unchanged));
        assert_eq!(HandleFlags(3).reference(), Err(InvalidHandleFlags(3)));
        assert_eq!(HandleFlags(8).reference(), Err(InvalidHandleFlags(8)));
    }
}
