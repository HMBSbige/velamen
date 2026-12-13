//! Measured on Windows 11 build 26300 (x64), `LoadLibraryW` of bare names with a same-named
//! DLL in the application directory:
//!
//! - A contract-shaped name ([`ModuleName::api_set_contract`]) without a schema entry is
//!   searched like any module name (`api-ms-win-core-synch-l1-9-0.dll` loads from there).
//! - A contract with an entry resolves through it at any last version
//!   (`api-ms-win-core-synch-l1-2-99.dll` loads KERNELBASE).
//! - A contract with an entry but no host fails with `ERROR_MOD_NOT_FOUND` and is never
//!   searched (`api-ms-win-deprecated-apis-legacy-l1-1-0.dll`).
//!
//! No documented query tells whether a contract has an entry: `ApiSetQueryApiSetPresence`
//! reports a hostless contract as absent, and `ApiSetQueryApiSetPresenceEx` knows only the
//! last versions the schema lists. So the schema is read from the PEB, as the loader does.
//!
//! [`ModuleName::api_set_contract`]: velamen_modules::ModuleName::api_set_contract

use std::ptr;
use std::slice;

use velamen_modules::ApiSetSchema;

/// `PEB.ApiSetMap` on x64.
const PEB_API_SET_MAP: usize = 0x68;

pub(super) fn current() -> Option<ApiSetSchema<'static>> {
    let peb: usize;
    // SAFETY: on x64 `gs:[0x60]` is the TEB's PEB pointer; reading it has no other effect.
    unsafe {
        std::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, preserves_flags));
    }
    let field = ptr::with_exposed_provenance::<*const u8>(peb.checked_add(PEB_API_SET_MAP)?);
    // SAFETY: `field` is the PEB's `ApiSetMap`, a readable pointer.
    let map = unsafe { field.read() };
    if map.is_null() {
        return None;
    }
    // SAFETY: the namespace starts with its `Version` and `Size`, two readable `u32`s.
    let [version, size] = unsafe { map.cast::<[u32; 2]>().read_unaligned() };
    if version != ApiSetSchema::VERSION {
        return None;
    }
    // SAFETY: a version 6 namespace is `Size` bytes, mapped read-only before the process
    // ran any code and never unmapped.
    let bytes = unsafe { slice::from_raw_parts(map, usize::try_from(size).ok()?) };
    ApiSetSchema::new(bytes).ok()
}
