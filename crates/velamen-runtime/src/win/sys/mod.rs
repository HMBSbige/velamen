//! The originals of the intercepted system functions.
//!
//! Each hook family declares its functions once, in a table that is expanded here into the
//! originals and in [`super::hooks`] into the patches, so an entry whose signature differs
//! from the declared one does not compile.
//!
//! A function whose modules are all absent when the hooks are installed is resolved on its
//! first call, from a module loaded later, whose exports are not patched.
//!
//! Originals run in a [`reentry`] scope, so a system module that calls an intercepted function
//! through its own patched import during such a call gets the system behaviour. The `loader`
//! functions are called outside a scope: they run module code (TLS callbacks, `DllMain`, the
//! load a forwarder starts) that belongs to the application, and its calls must reach the
//! hooks. The `release` functions are `loader` functions that release their first argument, a
//! module. The `LdrUnloadDll` they make for it, through kernelbase's import on build 26300, is
//! part of the release their caller counted or passed on, so it is [`reentry::nest`]ed. The
//! `unscoped` functions are called outside a scope as well: `FindNextFile` continues searches
//! that `FindFirstFileExFromAppW` and `FindFirstFileTransactedW` start on a directory handle
//! the hooks opened, and its query of that handle must reach them. `CopyFileEx` and `CopyFile2`
//! are `unscoped` too: the system copy engine calls the application's progress routine. So are
//! `CreateFile2`, `CreateFile3`, `CreateFileFromAppW` and `CreateFile2FromAppW`, which open
//! through the native hook.
//!
//! An `#[optional]` function may be missing from a module that is loaded, on Windows releases
//! older than the function; it is then not intercepted.

use std::ffi::{CStr, c_void};
use std::ptr;
use std::sync::atomic::{AtomicPtr, Ordering};

use super::hook::abi::{last_error, set_last_error};
use super::hook::{Module, ModuleReference, reentry};

pub(crate) mod files;
#[cfg(target_arch = "x86_64")]
pub(crate) mod modules;
pub(crate) mod version;

/// kernel32 calls some functions through its own imports, which may be patched, so it comes
/// second.
pub(crate) const KERNEL: &[&str] = &["kernelbase", "kernel32"];
/// Functions kernel32 implements itself.
pub(crate) const KERNEL32: &[&str] = &["kernel32"];
pub(crate) const NTDLL: &[&str] = &["ntdll"];
#[cfg(target_arch = "x86_64")]
pub(crate) const USER32: &[&str] = &["user32"];
/// version.dll reaches kernelbase through its own imports, which are never patched.
pub(crate) const VERSION: &[&str] = &["version", "kernelbase", "kernel32"];

pub(crate) const FILE_IMPORTS: &[&str] = &[
    "kernel32",
    "kernelbase",
    "api-ms-win-core-file-l1-1-0",
    "api-ms-win-core-file-l1-2-0",
    "api-ms-win-core-file-l1-2-1",
    "api-ms-win-core-file-l1-2-5",
    "api-ms-win-core-file-l2-1-0",
    "api-ms-win-core-file-l2-1-1",
    "api-ms-win-core-file-l2-1-2",
    "api-ms-win-core-file-l2-1-3",
    "api-ms-win-core-file-l2-1-4",
];
pub(crate) const FROM_APP_IMPORTS: &[&str] = &["kernelbase", "api-ms-win-core-file-fromapp-l1-1-0"];
pub(crate) const HANDLE_IMPORTS: &[&str] =
    &["kernel32", "kernelbase", "api-ms-win-core-handle-l1-1-0"];
pub(crate) const MEMORY_IMPORTS: &[&str] = &[
    "api-ms-win-core-memory-l1-1-0",
    "api-ms-win-core-memory-l1-1-1",
    "api-ms-win-core-memory-l1-1-2",
    "api-ms-win-core-memory-l1-1-3",
    "api-ms-win-core-memory-l1-1-4",
    "api-ms-win-core-memory-l1-1-5",
    "api-ms-win-core-memory-l1-1-6",
    "api-ms-win-core-memory-l1-1-7",
    "api-ms-win-core-memory-l1-1-8",
    "api-ms-win-core-memory-l1-1-9",
];
#[cfg(target_arch = "x86_64")]
pub(crate) const LOADER_IMPORTS: &[&str] = &[
    "kernel32",
    "kernelbase",
    "api-ms-win-core-libraryloader-l1-1-0",
    "api-ms-win-core-libraryloader-l1-1-1",
    "api-ms-win-core-libraryloader-l1-2-0",
    "api-ms-win-core-libraryloader-l1-2-1",
    "api-ms-win-core-libraryloader-l1-2-2",
    "api-ms-win-core-libraryloader-l1-2-3",
];
pub(crate) const VERSION_IMPORTS: &[&str] = &[
    "version",
    "api-ms-win-core-version-l1-1-0",
    "api-ms-win-core-version-l1-1-1",
    "api-ms-win-core-versionansi-l1-1-1",
    "api-ms-win-downlevel-version-l1-1-0",
];

pub(crate) mod types {
    pub(crate) use std::ffi::c_void;
    #[cfg(target_arch = "x86_64")]
    pub(crate) use std::ptr::null;
    pub(crate) use std::ptr::null_mut;

    pub(crate) use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
    pub(crate) use windows_sys::Wdk::Storage::FileSystem::{
        FILE_BASIC_INFORMATION, FILE_NETWORK_OPEN_INFORMATION,
    };
    pub(crate) use windows_sys::Win32::Foundation::{
        FALSE, FILETIME, HANDLE, INVALID_HANDLE_VALUE, UNICODE_STRING,
    };
    #[cfg(target_arch = "x86_64")]
    pub(crate) use windows_sys::Win32::Foundation::{HGLOBAL, HMODULE, HRSRC};
    pub(crate) use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    pub(crate) use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, COPYFILE2_EXTENDED_PARAMETERS, CREATEFILE2_EXTENDED_PARAMETERS,
        FILE_TYPE_UNKNOWN, INVALID_FILE_ATTRIBUTES, LPPROGRESS_ROUTINE, WIN32_FIND_DATAA,
        WIN32_FIND_DATAW,
    };
    pub(crate) use windows_sys::Win32::System::IO::{IO_STATUS_BLOCK, OVERLAPPED, PIO_APC_ROUTINE};
    #[cfg(target_arch = "x86_64")]
    pub(crate) use windows_sys::Win32::System::LibraryLoader::{
        ENUMRESLANGPROCA, ENUMRESLANGPROCW, ENUMRESNAMEPROCA, ENUMRESNAMEPROCW, ENUMRESTYPEPROCA,
        ENUMRESTYPEPROCW,
    };
    pub(crate) use windows_sys::core::{BOOL, HRESULT, NTSTATUS};
}

/// For code that reaches an intercepted function indirectly, through an import of this image
/// or of a system module.
pub(crate) fn scoped<T>(call: impl FnOnce() -> T) -> T {
    let _scope = reentry::enter();
    call()
}

pub(crate) trait Function {
    type Args;
    type Output;
    type Error;
    /// The error of a call whose entry contained a panic.
    const UNHANDLED: Self::Error;

    unsafe fn original(args: Self::Args) -> Self::Output;

    fn fail(error: Self::Error) -> Self::Output;
}

pub(crate) struct Call<F: Function> {
    args: F::Args,
    saved: u32,
}

impl<F: Function> Call<F> {
    unsafe fn new(args: F::Args) -> Self {
        Self {
            args,
            saved: last_error(),
        }
    }

    /// Restores the caller's last error first, so a pass-through original sees it unchanged.
    pub(crate) fn pass(self) -> F::Output {
        set_last_error(self.saved);
        // SAFETY: `new` was given arguments that meet the function's contract.
        unsafe { F::original(self.args) }
    }

    /// # Safety
    ///
    /// The changed arguments must meet the function's contract.
    pub(crate) unsafe fn pass_with(mut self, adjust: impl FnOnce(&mut F::Args)) -> F::Output {
        adjust(&mut self.args);
        self.pass()
    }

    pub(crate) fn done<T>(self, value: T) -> T {
        set_last_error(self.saved);
        value
    }

    #[expect(
        clippy::unused_self,
        reason = "a call is answered once, also when it fails"
    )]
    pub(crate) fn fail(self, error: F::Error) -> F::Output {
        F::fail(error)
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ResolveError(pub(crate) &'static str);

pub(crate) struct Slot {
    /// NUL-terminated.
    name: &'static str,
    modules: &'static [&'static str],
    address: AtomicPtr<c_void>,
}

impl Slot {
    pub(crate) const fn new(name: &'static str, modules: &'static [&'static str]) -> Self {
        Self {
            name,
            modules,
            address: AtomicPtr::new(ptr::null_mut()),
        }
    }

    /// The address stays valid for the rest of the process: a pass-through may call it at any
    /// time, so the module that holds it is never released.
    pub(crate) fn address(&self) -> Option<*const c_void> {
        // The address names code its module mapped before; nothing else is published with it.
        let address = self.address.load(Ordering::Relaxed);
        if !address.is_null() {
            return Some(address);
        }
        let name = CStr::from_bytes_with_nul(self.name.as_bytes()).ok()?;
        let (found, holder) = self.modules.iter().find_map(|module| {
            let named = ModuleReference::by_name(module).ok()?;
            let found = scoped(|| named.export(name))?;
            // A forwarder resolves into another module.
            Some((found, ModuleReference::containing(found).ok()?))
        })?;
        let found = found.cast_mut().cast::<c_void>();
        match self.address.compare_exchange(
            ptr::null_mut(),
            found,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => {
                holder.leak();
                Some(found)
            }
            // A racing resolution was first; its reference holds the module.
            Err(stored) => Some(stored),
        }
    }

    pub(crate) fn resolve(&self) -> Result<(), ResolveError> {
        if self.address().is_some()
            || !self
                .modules
                .iter()
                .any(|module| Module::by_name(module).is_ok())
        {
            return Ok(());
        }
        Err(ResolveError(self.name.trim_end_matches('\0')))
    }
}

macro_rules! originals {
    (@failure win32 $failure:expr) => {
        type Error = ::velamen_status::Win32Error;
        const UNHANDLED: Self::Error = ::velamen_status::Win32Error(
            ::windows_sys::Win32::Foundation::ERROR_UNHANDLED_EXCEPTION,
        );

        fn fail(error: Self::Error) -> Self::Output {
            $crate::win::hook::abi::set_last_error(error.0);
            $failure
        }
    };
    (@failure hresult) => {
        type Error = ::velamen_status::Win32Error;
        const UNHANDLED: Self::Error = ::velamen_status::Win32Error(
            ::windows_sys::Win32::Foundation::ERROR_UNHANDLED_EXCEPTION,
        );

        /// Sets the last error too, as `CopyFile2` does.
        fn fail(error: Self::Error) -> Self::Output {
            $crate::win::hook::abi::set_last_error(error.0);
            error.hresult()
        }
    };
    (@failure native) => {
        type Error = NTSTATUS;
        const UNHANDLED: Self::Error =
            ::windows_sys::Win32::Foundation::STATUS_UNHANDLED_EXCEPTION;

        fn fail(error: Self::Error) -> Self::Output {
            error
        }
    };
    // The function reports a failure only through its return value, `$failure`.
    (@failure plain $failure:expr) => {
        type Error = ();
        const UNHANDLED: Self::Error = ();

        fn fail((): Self::Error) -> Self::Output {
            $failure
        }
    };
    (@unresolved win32) => {
        ::velamen_status::Win32Error::PROC_NOT_FOUND
    };
    (@unresolved hresult) => {
        ::velamen_status::Win32Error::PROC_NOT_FOUND
    };
    (@unresolved native) => {
        ::windows_sys::Win32::Foundation::STATUS_PROCEDURE_NOT_FOUND
    };
    (@unresolved plain) => {
        ()
    };
    (@scoped $args:tt $call:block) => {
        $crate::win::sys::scoped(|| $call)
    };
    (@loader $args:tt $call:block) => {
        $call
    };
    (@unscoped $args:tt $call:block) => {
        $call
    };
    (@release ($module:ident $(, $arg:ident)*) $call:block) => {{
        let _nested = $crate::win::hook::reentry::nest($module.addr());
        $call
    }};
    (@resolve $name:ident) => {
        $name::slot().resolve()?;
    };
    (@resolve $name:ident optional) => {
        let _ = $name::slot().resolve();
    };
    ($(
        $origin:ident [$($imports:ident),+] {$(
            $(#[$attribute:ident])?
            $scope:ident $kind:ident fn $name:ident($($arg:ident: $type:ty),* $(,)?) -> $output:ty
                $(= $failure:expr)? => $family:ident::$entry:ident;
        )*}
    )*) => {
        use $crate::win::sys::types::*;

        $($(
            #[doc = concat!("The system's `", stringify!($name), "`.")]
            pub(crate) struct $name;

            impl $name {
                fn slot() -> &'static $crate::win::sys::Slot {
                    static SLOT: $crate::win::sys::Slot = $crate::win::sys::Slot::new(
                        concat!(stringify!($name), "\0"),
                        $crate::win::sys::$origin,
                    );
                    &SLOT
                }

                pub(crate) unsafe fn call($($arg: $type),*) -> $output {
                    let Some(address) = Self::slot().address() else {
                        return <Self as $crate::win::sys::Function>::fail(
                            $crate::win::sys::originals!(@unresolved $kind),
                        );
                    };
                    // SAFETY: the slot holds the export with this name, which has this
                    // signature.
                    let original = unsafe {
                        ::std::mem::transmute::<
                            *const c_void,
                            unsafe extern "system" fn($($type),*) -> $output,
                        >(address)
                    };
                    $crate::win::sys::originals!(@$scope ($($arg),*) {
                        // SAFETY: the caller meets the function's contract.
                        unsafe { original($($arg),*) }
                    })
                }

                pub(crate) unsafe fn intercepted(
                    $($arg: $type),*
                ) -> $crate::win::sys::Call<Self> {
                    // SAFETY: the caller meets the function's contract.
                    unsafe { $crate::win::sys::Call::new(($($arg,)*)) }
                }
            }

            impl $crate::win::sys::Function for $name {
                type Args = ($($type,)*);
                type Output = $output;

                $crate::win::sys::originals!(@failure $kind $($failure)?);

                unsafe fn original(($($arg,)*): Self::Args) -> $output {
                    // SAFETY: the caller meets the function's contract.
                    unsafe { Self::call($($arg),*) }
                }
            }
        )*)*

        pub(crate) fn resolve() -> Result<(), $crate::win::sys::ResolveError> {
            $($($crate::win::sys::originals!(@resolve $name $($attribute)?);)*)*
            Ok(())
        }
    };
}

pub(crate) use originals;
