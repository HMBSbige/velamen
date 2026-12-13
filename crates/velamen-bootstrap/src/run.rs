use core::ptr;
use core::slice;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::api::{self, Api};
use crate::args::{self, BootstrapArgs, RuntimeMain};
use crate::error::BootstrapError;
use crate::foreign::{self, DirectoryName};
use crate::hook;
use crate::nt::{
    CFG_POLICY_ENABLED, ERROR_ALREADY_EXISTS, ERROR_BAD_EXE_FORMAT, Handle, INFINITE, Module,
    PROCESS_CONTROL_FLOW_GUARD_POLICY, SecurityAttributes, WAIT_ABANDONED, WAIT_OBJECT_0,
};
use crate::pe::RealImage;
use crate::placeholder::{self, PendingState, PlaceholderPath};
use crate::state::{State, StateGuard};
use crate::wide;

/// Units of the buffer for a lock's mutex name and its terminator; the longest takes 46.
const LOCK_NAME_UNITS: usize = 64;

/// A lock variable cannot live in the read-only image, so the process-wide lock is a kernel
/// mutex. A per-thread mutex name lets a reentrant call on the same thread report
/// [`BootstrapError::Reentered`] instead of waiting on itself.
struct BootstrapLock {
    api: Api,
    process: Handle,
    thread: Handle,
}

impl BootstrapLock {
    fn acquire(api: &Api) -> Result<Self, BootstrapError> {
        // SAFETY: GetCurrentProcessId reads only this process's identifier.
        let process_id = unsafe { (api.get_current_process_id)() };
        // SAFETY: GetCurrentThreadId reads only the current thread.
        let thread_id = unsafe { (api.get_current_thread_id)() };
        if thread_id == 0 {
            return Err(BootstrapError::Reentered);
        }
        let mut thread_buffer = [0u16; LOCK_NAME_UNITS];
        let Some(thread_name) = name(&mut thread_buffer, process_id, Some(thread_id)) else {
            return Err(BootstrapError::LockFailed);
        };
        let attributes = SecurityAttributes::NON_INHERITABLE;
        // SAFETY: SetLastError writes only this thread's last-error value.
        unsafe { (api.set_last_error)(0) };
        // SAFETY: the name is NUL-terminated and lives for the call; the attributes request
        // a non-inheritable handle.
        let thread = unsafe { (api.create_mutex)(&raw const attributes, 0, thread_name.as_ptr()) };
        // SAFETY: GetLastError reads this thread's last error.
        let exists = unsafe { (api.get_last_error)() };
        if thread.is_null() {
            return Err(BootstrapError::LockFailed);
        }
        if exists == ERROR_ALREADY_EXISTS {
            // SAFETY: the handle came from CreateMutexW and is closed exactly once here.
            let _ = unsafe { (api.close_handle)(thread) };
            return Err(BootstrapError::Reentered);
        }
        let mut process_buffer = [0u16; LOCK_NAME_UNITS];
        let Some(process_name) = name(&mut process_buffer, process_id, None) else {
            // SAFETY: the handle came from CreateMutexW and is closed exactly once here.
            let _ = unsafe { (api.close_handle)(thread) };
            return Err(BootstrapError::LockFailed);
        };
        // SAFETY: the name is NUL-terminated and lives for the call; the attributes request
        // a non-inheritable handle.
        let process =
            unsafe { (api.create_mutex)(&raw const attributes, 0, process_name.as_ptr()) };
        if process.is_null() {
            // SAFETY: the handle came from CreateMutexW and is closed exactly once here.
            let _ = unsafe { (api.close_handle)(thread) };
            return Err(BootstrapError::LockFailed);
        }
        // SAFETY: `process` is an open mutex handle; an abandoned mutex is still acquired.
        let wait = unsafe { (api.wait_for_single_object)(process, INFINITE) };
        if wait != WAIT_OBJECT_0 && wait != WAIT_ABANDONED {
            // SAFETY: both handles came from CreateMutexW and are closed exactly once here.
            let _ = unsafe { (api.close_handle)(process) };
            // SAFETY: same as above.
            let _ = unsafe { (api.close_handle)(thread) };
            return Err(BootstrapError::LockFailed);
        }
        Ok(Self {
            api: *api,
            process,
            thread,
        })
    }
}

impl Drop for BootstrapLock {
    fn drop(&mut self) {
        // SAFETY: the handle was acquired by `wait_for_single_object` and is owned here.
        let _ = unsafe { (self.api.release_mutex)(self.process) };
        // SAFETY: both handles came from CreateMutexW and are closed exactly once here.
        let _ = unsafe { (self.api.close_handle)(self.process) };
        // SAFETY: same as above.
        let _ = unsafe { (self.api.close_handle)(self.thread) };
    }
}

fn name(
    buffer: &mut [u16; LOCK_NAME_UNITS],
    process_id: u32,
    thread_id: Option<u32>,
) -> Option<&[u16]> {
    let mut length = wide::ascii(buffer, 0, b"Local\\velamen-bootstrap-")?;
    length = wide::decimal(buffer, length, process_id)?;
    if let Some(thread_id) = thread_id {
        length = wide::ascii(buffer, length, b"-")?;
        length = wide::decimal(buffer, length, thread_id)?;
    }
    *buffer.get_mut(length)? = 0;
    buffer.get(..length)
}

#[cfg(feature = "test-hooks")]
pub(crate) fn run(args: *const BootstrapArgs) -> u32 {
    // SAFETY: the export documents the pointer guarantees for `args`.
    match unsafe { try_run(args) } {
        Ok(value) => value,
        Err(error) => error.code(),
    }
}

/// # Safety
///
/// As for [`crate::velamen_bootstrap_main`].
pub(crate) unsafe fn try_run(args: *const BootstrapArgs) -> Result<u32, BootstrapError> {
    if args.is_null() {
        return Err(BootstrapError::InvalidArgs);
    }
    // SAFETY: the caller guarantees `args` is readable for one BootstrapArgs.
    let mut request = unsafe { ptr::read(args) };
    if request.main_image_base == 0 {
        request.main_image_base = current_image_base();
    }
    request.validate()?;

    let core = api::core()?;
    let resolved = api::resolve(&core)?;
    let _lock = BootstrapLock::acquire(&resolved)?;

    // SAFETY: the caller guarantees `inner_bytes` is readable for `inner_length` bytes.
    let real = unsafe { RealImage::parse(request.inner_bytes, request.inner_length)? };
    // SAFETY: the caller guarantees `logical_name` is readable for `logical_name_len` units.
    let logical = unsafe { slice::from_raw_parts(request.logical_name, request.logical_name_len) };
    args::validate_logical(logical)?;

    let cfg_enabled = real.cfg.is_some() && process_cfg_enabled(&resolved)?;
    #[cfg(feature = "test-hooks")]
    let faults = crate::test_hooks::Faults::of(request.flags);
    let placeholder_image_base = real.fields.image_base;
    #[cfg(feature = "test-hooks")]
    let placeholder_image_base = faults.image_base(placeholder_image_base);

    let nonce = nonce(&resolved);
    let pending = PendingState {
        real,
        nonce,
        placeholder_image_base,
        cfg_enabled,
        #[cfg(feature = "test-hooks")]
        faults,
        fill_error: AtomicU32::new(0),
        directory: DirectoryName::new(&resolved, nonce).ok_or(BootstrapError::PlaceholderPath)?,
        refused: AtomicBool::new(false),
    };
    let allocation = StateGuard::allocate(&resolved, pending)?;
    let state = allocation.state();

    // SAFETY: the request thread is the only writer of the placeholder buffer.
    let placeholder_buffer = unsafe { &mut *state.scratch.placeholder.get() };
    let placeholder_len =
        placeholder::build(&real, nonce, placeholder_image_base, placeholder_buffer)?;
    // SAFETY: the request thread is the only writer of the path buffer.
    let path_buffer = unsafe { &mut *state.scratch.path.get() };
    let mut path = PlaceholderPath::new(&resolved, logical, nonce, path_buffer)?;
    let bytes = placeholder_buffer
        .get(..placeholder_len)
        .ok_or(BootstrapError::PlaceholderShape)?;
    path.write(&resolved, bytes)
        .inspect_err(|_| path.cleanup(&resolved))?;
    #[cfg(feature = "test-hooks")]
    crate::test_hooks::written(&mut path);
    let module = load(&allocation, &mut path, &resolved)
        .and_then(|(module, load_error)| loaded(&resolved, &request, state, module, load_error))
        .inspect_err(|_| path.cleanup(&resolved))?;

    // SAFETY: the module is loaded and the name is a NUL-terminated byte string.
    let export =
        unsafe { (resolved.get_proc_address)(module, c"velamen_runtime_main".as_ptr().cast()) };
    let Some(main) = api::function::<RuntimeMain>(export) else {
        // SAFETY: GetLastError reads this thread's last error and needs no arguments.
        let export_error = unsafe { (resolved.get_last_error)() };
        write_last_error(&request, export_error);
        // SAFETY: the module came from LoadLibraryExW above and is released exactly once.
        let _ = unsafe { (resolved.free_library)(module) };
        path.cleanup(&resolved);
        return Err(BootstrapError::ExportMissing);
    };
    write_last_error(&request, 0);
    if !request.inner_base_out.is_null() {
        // SAFETY: the caller guarantees writable storage for one usize.
        unsafe { request.inner_base_out.write(module as usize) };
    }
    // SAFETY: `request` is the completed block and stays valid for the call.
    let value = unsafe { main(ptr::from_ref(&request).cast()) };
    path.cleanup(&resolved);
    Ok(value)
}

/// Loads the written placeholder with the map hook and the loader notification in place: the
/// module and the load's last error.
fn load(
    allocation: &StateGuard,
    path: &mut PlaceholderPath<'_>,
    api: &Api,
) -> Result<(Module, u32), BootstrapError> {
    let state = allocation.state();
    let prologue = hook::install(state)?;
    let watch =
        hook::notification_entry(&state.hook).and_then(|entry| foreign::watch(state, entry));
    let loaded = watch
        .ok_or(BootstrapError::NotificationFailed)
        .map(|watch| {
            let module = path.load(api);
            // SAFETY: GetLastError reads this thread's last error and needs no arguments.
            let load_error = unsafe { (api.get_last_error)() };
            (module, load_error, foreign::unwatch(api, watch))
        });
    // A notification that stays registered leads into the hook's page with the state.
    let unwatched = !matches!(loaded, Ok((.., false)));
    if !hook::remove(state, &prologue, unwatched) || !unwatched {
        // The relay or the notification stays reachable, so the state must stay allocated.
        allocation.leak();
    }
    loaded.map(|(module, load_error, _)| (module, load_error))
}

/// The inner module a placeholder load gave, or why it gave none usable; a module a
/// refused foreign image came with is released.
fn loaded(
    api: &Api,
    request: &BootstrapArgs,
    state: &State,
    module: Module,
    load_error: u32,
) -> Result<Module, BootstrapError> {
    if state.pending.refused.load(Ordering::Acquire) {
        if !module.is_null() {
            // SAFETY: the module came from LoadLibraryExW and is released exactly once.
            let _ = unsafe { (api.free_library)(module) };
        }
        write_last_error(request, ERROR_BAD_EXE_FORMAT);
        return Err(BootstrapError::ForeignImage);
    }
    if module.is_null() {
        write_last_error(request, load_error);
        return Err(match state.pending.fill_error.load(Ordering::Acquire) {
            0 => BootstrapError::LoadFailed,
            code => BootstrapError::Fill(code),
        });
    }
    Ok(module)
}

/// `gs:[0x60]` is the TEB's PEB pointer on x64.
pub(crate) fn peb() -> Option<usize> {
    let peb: usize;
    // SAFETY: reading the TEB pointer at `gs:[0x60]` has no operands or memory effects.
    unsafe {
        core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, preserves_flags));
    }
    (peb != 0).then_some(peb)
}

/// The main image's base, for an entry stub that leaves `main_image_base` zero.
pub(crate) fn current_image_base() -> usize {
    let Some(peb) = peb() else {
        return 0;
    };
    // SAFETY: `peb` is the mapped process environment block, and `PEB+0x10` is its
    // `ImageBaseAddress` field.
    let field = unsafe { ptr::with_exposed_provenance::<usize>(peb).add(2) };
    // SAFETY: `field` is the mapped `ImageBaseAddress`, a readable `usize`.
    unsafe { field.read() }
}

fn write_last_error(request: &BootstrapArgs, code: u32) {
    if !request.last_error_out.is_null() {
        // SAFETY: the caller guarantees writable storage for one u32.
        unsafe { request.last_error_out.write(code) };
    }
}

fn process_cfg_enabled(api: &Api) -> Result<bool, BootstrapError> {
    let mut policy = 0u32;
    // SAFETY: GetCurrentProcess has no preconditions.
    let process = unsafe { (api.get_current_process)() };
    // SAFETY: `policy` is a writable 4-byte buffer for this call.
    let ok = unsafe {
        (api.get_process_mitigation_policy)(
            process,
            PROCESS_CONTROL_FLOW_GUARD_POLICY,
            (&raw mut policy).cast(),
            size_of::<u32>(),
        )
    };
    if ok == 0 {
        return Err(BootstrapError::CfgPolicy);
    }
    Ok(policy & CFG_POLICY_ENABLED != 0)
}

/// The timestamp counter keeps two requests in the same millisecond on the same thread from
/// writing the same placeholder path.
fn nonce(api: &Api) -> u64 {
    // SAFETY: GetTickCount64 reads only a monotonic counter.
    let tick = unsafe { (api.get_tick_count64)() };
    // SAFETY: GetCurrentProcessId reads only this process's identifier.
    let pid = u64::from(unsafe { (api.get_current_process_id)() });
    // SAFETY: GetCurrentThreadId reads only the current thread.
    let thread = u64::from(unsafe { (api.get_current_thread_id)() });
    // SAFETY: RDTSC is unprivileged on x86_64 and reads only the timestamp counter.
    let stamp = unsafe { core::arch::x86_64::_rdtsc() };
    (stamp.rotate_left(17) ^ tick ^ pid.rotate_left(32) ^ thread.rotate_left(48)).max(1)
}
