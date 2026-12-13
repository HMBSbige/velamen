//! Loader notifications for modules loaded and unloaded after the hooks were installed.

use std::ffi::c_void;
use std::fmt;
use std::mem;
use std::ptr;
use std::slice;

use windows_sys::Win32::Foundation::{STATUS_DLL_NOT_FOUND, UNICODE_STRING};

use super::abi::catch;
use super::module::Module;
use super::thread_storage;

/// `LDR_DLL_NOTIFICATION_REASON_LOADED` and `LDR_DLL_NOTIFICATION_REASON_UNLOADED`.
const REASON_LOADED: u32 = 1;
const REASON_UNLOADED: u32 = 2;

/// `LDR_DLL_LOADED_NOTIFICATION_DATA`, which `LDR_DLL_UNLOADED_NOTIFICATION_DATA` repeats.
#[repr(C)]
struct NotificationData {
    _flags: u32,
    full_dll_name: *const UNICODE_STRING,
    base_dll_name: *const UNICODE_STRING,
    dll_base: *mut c_void,
    size_of_image: u32,
}

type NotificationFunction = unsafe extern "system" fn(u32, *const c_void, *mut c_void);

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn LdrRegisterDllNotification(
        flags: u32,
        function: NotificationFunction,
        context: *mut c_void,
        cookie: *mut *mut c_void,
    ) -> i32;
    fn LdrUnregisterDllNotification(cookie: *mut c_void) -> i32;
}

/// A loader notification.
#[derive(Debug, Clone, Copy)]
pub enum DllEvent<'a> {
    /// A module was loaded. Microsoft documents the notification as coming when a DLL is first
    /// loaded, before dynamic linking. Measured on Windows 11 build 26300, the module's imports
    /// are already bound, as the binding of the entry's imports reads them here, and every
    /// module of a load is reported before any of them initializes.
    Loaded(LoadedDll<'a>),
    /// The module at this base is unloading. Measured on Windows 11: its image is still mapped,
    /// and Windows unmaps it after the callbacks return.
    Unloaded(usize),
}

/// A module Windows has just mapped, as the notification reports it, valid only during the call.
#[derive(Debug, Clone, Copy)]
pub struct LoadedDll<'a> {
    /// Its base, usable as an `HMODULE`.
    pub base: *mut u8,
    /// Its `SizeOfImage`.
    pub size: usize,
    /// The full name Windows knows it by.
    pub name: &'a [u16],
}

impl LoadedDll<'_> {
    /// The module, where its headers are well formed.
    #[must_use]
    pub fn module(&self) -> Option<Module> {
        // SAFETY: the loader reports the base and size of an image it has just mapped, which
        // stays mapped during the notification this value is valid for.
        unsafe { Module::from_base(self.base, self.size) }.ok()
    }
}

type NotificationCallback = dyn Fn(DllEvent<'_>) + Send + Sync;

struct Context {
    callback: Box<NotificationCallback>,
}

/// One loader notification registration. Dropping it unregisters the callback; if that fails,
/// the callback may still be installed, so its context is leaked instead of freed.
pub struct DllNotifications {
    cookie: *mut c_void,
    context: Option<Box<Context>>,
}

impl DllNotifications {
    /// Registers `callback` for DLL loads and unloads. It runs under the loader lock: it must not
    /// load modules, start threads or wait.
    pub fn register(
        callback: impl Fn(DllEvent<'_>) + Send + Sync + 'static,
    ) -> Result<Self, NotificationError> {
        let mut context = Box::new(Context {
            callback: Box::new(callback),
        });
        let mut cookie = ptr::null_mut();
        let pointer = (&raw mut *context).cast::<c_void>();
        // SAFETY: the function has the notification ABI and the context lives until
        // `unregister` succeeds.
        let status =
            unsafe { LdrRegisterDllNotification(0, notification, pointer, &raw mut cookie) };
        if status < 0 || cookie.is_null() {
            return Err(NotificationError::Register(status));
        }
        Ok(Self {
            cookie,
            context: Some(context),
        })
    }

    /// A cookie the loader does not know counts as unregistered: no callback can reach the
    /// context then.
    ///
    /// # Errors
    ///
    /// [`NotificationError::Unregister`]; whether the callback is still installed is then
    /// unknown, so its context stays alive.
    pub fn unregister(&mut self) -> Result<(), NotificationError> {
        if self.cookie.is_null() {
            return Ok(());
        }
        // SAFETY: the cookie came from `LdrRegisterDllNotification`.
        let status = unsafe { LdrUnregisterDllNotification(self.cookie) };
        if status < 0 && status != STATUS_DLL_NOT_FOUND {
            return Err(NotificationError::Unregister(status));
        }
        self.cookie = ptr::null_mut();
        self.context = None;
        Ok(())
    }
}

// SAFETY: the cookie is an opaque value the loader takes back from any thread, and the
// context holds a callback that is `Send` and `Sync` itself.
unsafe impl Send for DllNotifications {}

// SAFETY: as above; `&self` gives access to neither.
unsafe impl Sync for DllNotifications {}

impl Drop for DllNotifications {
    fn drop(&mut self) {
        if self.unregister().is_err() {
            mem::forget(self.context.take());
        }
    }
}

impl fmt::Debug for DllNotifications {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DllNotifications")
            .field("cookie", &self.cookie)
            .field("registered", &self.context.is_some())
            .finish()
    }
}

unsafe extern "system" fn notification(reason: u32, data: *const c_void, context: *mut c_void) {
    let _storage = thread_storage::ensure();
    if !matches!(reason, REASON_LOADED | REASON_UNLOADED) || data.is_null() {
        return;
    }
    // SAFETY: for both reasons the loader passes a non-null pointer to this layout.
    let data = unsafe { data.cast::<NotificationData>().read_unaligned() };
    let size = usize::try_from(data.size_of_image).unwrap_or(0);
    // Microsoft documents the structure, but notes that the notification may change or go in
    // later Windows: implausible values are refused so a changed layout cannot turn into a wild
    // read. An image is mapped at an allocation granularity boundary, and its size need not be a
    // multiple of a page.
    if data.dll_base.is_null()
        || !data.dll_base.addr().is_multiple_of(0x1_0000)
        || size == 0
        || size > 0x4000_0000
    {
        return;
    }
    // SAFETY: the loader passes the context registered with this callback.
    let Some(context) = (unsafe { context.cast::<Context>().as_ref() }) else {
        return;
    };
    let base = data.dll_base.cast::<u8>();
    let _ = catch(|| {
        if reason == REASON_UNLOADED {
            (context.callback)(DllEvent::Unloaded(base as usize));
            return;
        }
        // SAFETY: for a load notification the loader supplies a readable `UNICODE_STRING` whose
        // buffer is valid for this callback.
        let name = unsafe { read_name(data.full_dll_name) }.unwrap_or_default();
        (context.callback)(DllEvent::Loaded(LoadedDll { base, size, name }));
    });
}

/// # Safety
///
/// `pointer` must be null or point to a `UNICODE_STRING` whose `Buffer` is readable for
/// `Length` bytes for the lifetime the returned slice is used.
unsafe fn read_name<'a>(pointer: *const UNICODE_STRING) -> Option<&'a [u16]> {
    if pointer.is_null() {
        return None;
    }
    // SAFETY: the caller guarantees that `pointer` is readable.
    let string = unsafe { pointer.read_unaligned() };
    if string.Buffer.is_null() || string.Length == 0 || !string.Length.is_multiple_of(2) {
        return None;
    }
    let len = usize::from(string.Length / 2);
    // SAFETY: the caller guarantees that the buffer is readable for `Length` bytes.
    Some(unsafe { slice::from_raw_parts(string.Buffer, len) })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationError {
    /// `LdrRegisterDllNotification` returned this `NTSTATUS`.
    Register(i32),
    /// `LdrUnregisterDllNotification` returned this `NTSTATUS`.
    Unregister(i32),
}

impl NotificationError {
    /// The `NTSTATUS` value, which is not a Win32 error code.
    #[must_use]
    pub const fn status(self) -> i32 {
        match self {
            Self::Register(status) | Self::Unregister(status) => status,
        }
    }
}

impl fmt::Display for NotificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Register(status) => {
                write!(
                    f,
                    "LdrRegisterDllNotification failed with status {status:#010x}"
                )
            }
            Self::Unregister(status) => {
                write!(
                    f,
                    "LdrUnregisterDllNotification failed with status {status:#010x}"
                )
            }
        }
    }
}

impl std::error::Error for NotificationError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cookie_the_loader_does_not_know_is_unregistered() {
        let mut notifications = DllNotifications::register(|_| {}).unwrap();
        // SAFETY: the cookie is registered; the context stays alive until `unregister`.
        let status = unsafe { LdrUnregisterDllNotification(notifications.cookie) };
        assert_eq!(status, 0);
        assert_eq!(notifications.unregister(), Ok(()));
        assert!(notifications.context.is_none());
    }
}
