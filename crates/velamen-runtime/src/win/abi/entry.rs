//! A panic never crosses the ABI: the call fails as its function fails, with
//! `ERROR_UNHANDLED_EXCEPTION` for Win32 or `STATUS_UNHANDLED_EXCEPTION` for native. The native
//! `IO_STATUS_BLOCK` is left unwritten: callers read it only after a success, and the panic may
//! have interrupted the answer anywhere. `FreeLibraryAndExitThread` still ends its thread.

use std::ops::Deref;
#[cfg(target_arch = "x86_64")]
use std::sync::Arc;

use crate::win::file_service::FileService;
use crate::win::hook::abi::catch;
use crate::win::hook::{reentry, thread_storage};
#[cfg(target_arch = "x86_64")]
use crate::win::module_service::ModuleService;
use crate::win::sys::{Call, Function};

pub(crate) trait Service {
    type Current: Deref<Target = Self>;

    fn published() -> Option<Self::Current>;
}

impl Service for FileService {
    type Current = &'static Self;

    fn published() -> Option<&'static Self> {
        Self::current()
    }
}

#[cfg(target_arch = "x86_64")]
impl Service for ModuleService {
    type Current = Arc<Self>;

    fn published() -> Option<Arc<Self>> {
        Self::current()
    }
}

pub(crate) fn entry<F: Function, S: Service>(
    call: Call<F>,
    serve: impl FnOnce(&S, Call<F>) -> F::Output,
) -> F::Output {
    let _storage = thread_storage::ensure();
    catch(|| {
        if reentry::is_active() {
            return call.pass();
        }
        match S::published() {
            Some(service) => serve(&service, call),
            None => call.pass(),
        }
    })
    .unwrap_or_else(|_| F::fail(F::UNHANDLED))
}
