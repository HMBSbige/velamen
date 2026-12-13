//! The image maps read-only, so a request's mutable values live here, in a `VirtualAlloc`
//! allocation that outlives the request when a failed restore leaves the relay installed.

use core::cell::{Cell, UnsafeCell};
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize};

use crate::api::Api;
use crate::error::BootstrapError;
use crate::nt::{
    CfgCallTargetInfo, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualFreeFn,
};
use crate::placeholder::{self, MAX_PATH_UNITS, PendingState};

/// The largest number of 16-byte CFG call target slots in one page.
pub(crate) const CFG_SLOTS: usize = 256;

pub(crate) struct Scratch {
    pub(crate) placeholder: UnsafeCell<[u8; placeholder::MAX_LEN]>,
    pub(crate) path: UnsafeCell<[u16; MAX_PATH_UNITS]>,
    pub(crate) cfg_slots: UnsafeCell<[CfgCallTargetInfo; CFG_SLOTS]>,
}

#[derive(Default)]
pub(crate) struct Hook {
    /// The trampoline that continues the original syscall stub.
    pub(crate) original: AtomicUsize,
    pub(crate) target: AtomicUsize,
    pub(crate) page: AtomicUsize,
    pub(crate) active: AtomicBool,
    /// The thread currently filling a placeholder; zero means none.
    pub(crate) fill_owner: AtomicU32,
}

impl Scratch {
    const fn new() -> Self {
        Self {
            placeholder: UnsafeCell::new([0; placeholder::MAX_LEN]),
            path: UnsafeCell::new([0; MAX_PATH_UNITS]),
            cfg_slots: UnsafeCell::new([CfgCallTargetInfo::EMPTY; CFG_SLOTS]),
        }
    }
}

pub(crate) struct State {
    pub(crate) api: Api,
    pub(crate) pending: PendingState,
    pub(crate) scratch: Scratch,
    pub(crate) hook: Hook,
}

impl State {
    fn new(api: &Api, pending: PendingState) -> Self {
        Self {
            api: *api,
            pending,
            scratch: Scratch::new(),
            hook: Hook::default(),
        }
    }
}

// SAFETY: every shared field is an atomic or an `UnsafeCell` with serialized access:
// `cfg_slots` by the fill lock, `placeholder` and `path` by the request thread outside the
// hook, and the pending descriptor by publication before the prologue patch. `RealImage` only
// reads the caller's bytes, which outlive the request.
unsafe impl Sync for State {}

pub(crate) struct StateGuard {
    pointer: *mut State,
    free: VirtualFreeFn,
    release: Cell<bool>,
}

impl StateGuard {
    pub(crate) fn allocate(api: &Api, pending: PendingState) -> Result<Self, BootstrapError> {
        let size = size_of::<State>();
        // SAFETY: VirtualAlloc with a null hint has no memory preconditions.
        let raw = unsafe {
            (api.virtual_alloc)(
                ptr::null_mut(),
                size,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
            )
        };
        if raw.is_null() {
            return Err(BootstrapError::StateAllocate);
        }
        let pointer = raw.cast::<State>();
        // SAFETY: the allocation is `size_of::<State>()` writable, page-aligned bytes.
        unsafe { pointer.write(State::new(api, pending)) };
        Ok(Self {
            pointer,
            free: api.virtual_free,
            release: Cell::new(true),
        })
    }

    pub(crate) fn state(&self) -> &State {
        // SAFETY: `allocate` initialized the range, and `Drop` releases it after any borrow.
        unsafe { &*self.pointer }
    }

    /// For a hook that outlives the request.
    pub(crate) fn leak(&self) {
        self.release.set(false);
    }
}

impl Drop for StateGuard {
    fn drop(&mut self) {
        if self.release.get() {
            // SAFETY: the pointer came from `allocate` and no reference outlives this guard.
            let _ = unsafe { (self.free)(self.pointer.cast(), 0, MEM_RELEASE) };
        }
    }
}
