//! The `ntdll!NtMapViewOfSection` hook. Nothing here is a writable static: the relay passes
//! this request's [`State`], encoded as an immediate, to [`hook_map`] as its first argument.

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::Ordering;

use crate::api::{self, Api};
use crate::error::BootstrapError;
use crate::fill;
use crate::foreign;
use crate::nt::{
    DllNotificationFn, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, MemoryBasicInformation,
    NtMapViewOfSectionFn, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_SIZE,
    STATUS_INVALID_IMAGE_FORMAT, Status,
};
use crate::placeholder::recognize;
use crate::protocol::{PROLOGUE_LEN, is_supported_prologue};
use crate::state::{Hook, State};

const RELAY_OFFSET: usize = 0x100;
/// Where the page has a jump to [`foreign::notified`] for the loader to call: where the process
/// image has control-flow guard, no address of the bootstrap's code in it is a valid call target,
/// and every address of a private executable page is one.
const NOTIFICATION_OFFSET: usize = 0x180;
const REL32_REACH: u64 = 0x7FFF_0000;
const RELAY_LEN: usize = 73;

pub(crate) fn install(state: &State) -> Result<[u8; PROLOGUE_LEN], BootstrapError> {
    let api = &state.api;
    let hook = &state.hook;
    if hook.active.load(Ordering::Acquire) {
        return Err(BootstrapError::HookPatch);
    }
    let target = api.nt_map_view_of_section as *const () as usize;
    let mut prologue = [0u8; PROLOGUE_LEN];
    // SAFETY: `target` is the exported syscall stub, which is readable code.
    unsafe { ptr::copy_nonoverlapping(target as *const u8, prologue.as_mut_ptr(), PROLOGUE_LEN) };
    if !is_supported_prologue(&prologue) {
        return Err(BootstrapError::HookUnsupportedPrologue);
    }
    let page = allocate_near(api, target)?;
    let page_address = page as usize;
    let setup = (|| {
        let relay = page_address
            .checked_add(RELAY_OFFSET)
            .ok_or(BootstrapError::HookAllocate)?;
        let after = target.checked_add(5).ok_or(BootstrapError::HookAllocate)?;
        let displacement = rel32(after, relay).ok_or(BootstrapError::HookRelayOutOfRange)?;
        build_trampoline(
            api,
            page,
            target as *const u8,
            &prologue,
            ptr::from_ref(state).addr(),
        )?;
        Ok(displacement)
    })();
    let displacement = setup.inspect_err(|_| {
        // SAFETY: the page came from VirtualAlloc above.
        let _ = unsafe { (api.virtual_free)(page.cast(), 0, MEM_RELEASE) };
    })?;
    hook.target.store(target, Ordering::Release);
    hook.page.store(page_address, Ordering::Release);
    hook.original.store(page_address, Ordering::Release);

    let mut old_target = 0u32;
    // SAFETY: the target is ntdll code; this only changes its page protection.
    let changed = unsafe {
        (api.virtual_protect)(
            target as *mut c_void,
            PROLOGUE_LEN,
            PAGE_EXECUTE_READWRITE,
            &raw mut old_target,
        )
    };
    if changed == 0 {
        clear(hook);
        // SAFETY: the page came from VirtualAlloc above and the hook was not applied.
        let _ = unsafe { (api.virtual_free)(page.cast(), 0, MEM_RELEASE) };
        return Err(BootstrapError::HookPatch);
    }
    // Displacement first, opcode last, so a thread that fetches the old prologue still sees a
    // complete instruction until the last byte changes.
    // SAFETY: the write is inside the bytes made writable above.
    unsafe { ptr::write_unaligned(target.wrapping_add(1) as *mut i32, displacement) };
    // SAFETY: the opcode store is the final change and is a single byte.
    unsafe { ptr::write_volatile(target as *mut u8, 0xE9) };
    // SAFETY: GetCurrentProcess has no preconditions.
    let process = unsafe { (api.get_current_process)() };
    // SAFETY: `target` is the patched prologue, whose first bytes just became writable.
    let _ =
        unsafe { (api.flush_instruction_cache)(process, target as *const c_void, PROLOGUE_LEN) };
    let mut ignored = 0u32;
    // SAFETY: restoring the original protection of the same page range.
    let _ = unsafe {
        (api.virtual_protect)(
            target as *mut c_void,
            PROLOGUE_LEN,
            old_target,
            &raw mut ignored,
        )
    };
    hook.active.store(true, Ordering::Release);
    Ok(prologue)
}

/// Returns `false` when the prologue could not be restored; the page then stays mapped and
/// the relay passes later mappings straight through. The page also stays where `release` is
/// false, as for a loader notification that still leads into it.
pub(crate) fn remove(state: &State, prologue: &[u8; PROLOGUE_LEN], release: bool) -> bool {
    let api = &state.api;
    let hook = &state.hook;
    if !hook.active.swap(false, Ordering::AcqRel) {
        return true;
    }
    let target = hook.target.load(Ordering::Acquire);
    let page = hook.page.load(Ordering::Acquire);
    let mut restored = target == 0;
    if target != 0 {
        let mut previous = 0u32;
        // SAFETY: the target is ntdll code; only its protection changes.
        let changed = unsafe {
            (api.virtual_protect)(
                target as *mut c_void,
                PROLOGUE_LEN,
                PAGE_EXECUTE_READWRITE,
                &raw mut previous,
            )
        };
        if changed != 0 {
            restored = true;
            // SAFETY: the destination is the 24 writable bytes saved before patching.
            unsafe {
                ptr::copy_nonoverlapping(prologue.as_ptr(), target as *mut u8, PROLOGUE_LEN);
            }
            // SAFETY: GetCurrentProcess has no preconditions.
            let process = unsafe { (api.get_current_process)() };
            // SAFETY: `target` is the restored prologue.
            let _ = unsafe {
                (api.flush_instruction_cache)(process, target as *const c_void, PROLOGUE_LEN)
            };
            let mut ignored = 0u32;
            // SAFETY: restoring the original protection of the same page range.
            let _ = unsafe {
                (api.virtual_protect)(
                    target as *mut c_void,
                    PROLOGUE_LEN,
                    previous,
                    &raw mut ignored,
                )
            };
        }
    }
    if page != 0 && restored && release {
        // SAFETY: the page came from VirtualAlloc in `install`.
        let _ = unsafe { (api.virtual_free)(page as *mut c_void, 0, MEM_RELEASE) };
        clear(hook);
    }
    restored
}

/// The loader notification callback of the installed hook's page.
pub(crate) fn notification_entry(hook: &Hook) -> Option<DllNotificationFn> {
    let page = hook.page.load(Ordering::Acquire);
    if page == 0 {
        return None;
    }
    api::function(ptr::with_exposed_provenance_mut(page + NOTIFICATION_OFFSET))
}

fn clear(hook: &Hook) {
    hook.active.store(false, Ordering::Release);
    hook.original.store(0, Ordering::Release);
    hook.target.store(0, Ordering::Release);
    hook.page.store(0, Ordering::Release);
}

fn allocate_near(api: &Api, target: usize) -> Result<*mut u8, BootstrapError> {
    /// The allocation granularity.
    const STEP: u64 = 0x1_0000;
    let target64 = u64::try_from(target).map_err(|_| BootstrapError::HookAllocate)?;
    let distances = (1..REL32_REACH.div_ceil(STEP)).map(|index| index * STEP);
    let below = distances
        .clone()
        .take_while(|&distance| distance < target64)
        .map(|distance| target64 - distance);
    let above = distances.map(|distance| target64.saturating_add(distance));
    below
        .chain(above)
        .find_map(|wanted| try_allocate(api, wanted, target))
        .ok_or(BootstrapError::HookAllocate)
}

fn try_allocate(api: &Api, wanted: u64, target: usize) -> Option<*mut u8> {
    let wanted = usize::try_from(wanted).ok()?;
    // SAFETY: VirtualAlloc reserves and commits a new private range at a hint address.
    let page = unsafe {
        (api.virtual_alloc)(
            ptr::without_provenance_mut(wanted),
            PAGE_SIZE,
            MEM_RESERVE | MEM_COMMIT,
            PAGE_EXECUTE_READWRITE,
        )
    }
    .cast::<u8>();
    if page.is_null() {
        return None;
    }
    let reachable = page
        .addr()
        .checked_add(RELAY_OFFSET)
        .zip(target.checked_add(5))
        .and_then(|(relay, destination)| rel32(destination, relay))
        .is_some();
    if !reachable {
        // SAFETY: the page came from the VirtualAlloc above.
        let _ = unsafe { (api.virtual_free)(page.cast(), 0, MEM_RELEASE) };
        return None;
    }
    Some(page)
}

fn rel32(from: usize, to: usize) -> Option<i32> {
    let from = i64::try_from(from).ok()?;
    let to = i64::try_from(to).ok()?;
    i32::try_from(to.checked_sub(from)?).ok()
}

fn build_trampoline(
    api: &Api,
    page: *mut u8,
    target: *const u8,
    prologue: &[u8; PROLOGUE_LEN],
    state: usize,
) -> Result<(), BootstrapError> {
    // The copy runs as it is: the accepted prologue's only relative instruction is the
    // `jne rel8` at offset 16, whose target, offset 21, lies inside the copy.
    // SAFETY: `page` is a private 0x1000-byte allocation.
    unsafe { ptr::copy_nonoverlapping(prologue.as_ptr(), page, PROLOGUE_LEN) };
    write_absolute_jump(
        page.wrapping_add(PROLOGUE_LEN),
        (target as usize).wrapping_add(PROLOGUE_LEN),
    )?;
    build_relay(
        page.wrapping_add(RELAY_OFFSET),
        state,
        hook_map as *const () as usize,
    )?;
    write_absolute_jump(
        page.wrapping_add(NOTIFICATION_OFFSET),
        foreign::notified as *const () as usize,
    )?;
    // SAFETY: GetCurrentProcess has no preconditions.
    let process = unsafe { (api.get_current_process)() };
    // SAFETY: the private page is writable and executable and no other thread uses it yet.
    let flushed = unsafe { (api.flush_instruction_cache)(process, page.cast(), PAGE_SIZE) };
    if flushed == 0 {
        return Err(BootstrapError::HookPatch);
    }
    let mut previous = 0u32;
    // SAFETY: the private page is writable and executable; only its protection changes.
    let protected = unsafe {
        (api.virtual_protect)(page.cast(), PAGE_SIZE, PAGE_EXECUTE_READ, &raw mut previous)
    };
    if protected == 0 {
        return Err(BootstrapError::HookPatch);
    }
    Ok(())
}

/// `hook_map` takes the state pointer as an extra first argument, so it has seven stack
/// arguments where the syscall has six. The relay builds a fresh frame below the return
/// address:
///
/// ```text
/// push protect, alloc, inherit, view, offset, commit, zero_bits  ; reverse order
/// sub rsp, 0x20                                                 ; shadow space
/// call hook_map
/// add rsp, 0x58
/// ret                                                           ; [rsp] is untouched
/// ```
///
/// The 88-byte frame keeps `rsp` 8 modulo 16 at `hook_map`'s entry, as the x64 ABI requires.
fn build_relay(at: *mut u8, state: usize, entry: usize) -> Result<(), BootstrapError> {
    let mut code = [0u8; RELAY_LEN];
    let mut cursor = 0usize;
    // r10 keeps the incoming stack pointer while the outgoing arguments are pushed.
    emit(&mut code, &mut cursor, &[0x49, 0x89, 0xE2])?;
    // zero_bits is the fifth argument of `hook_map`.
    emit(&mut code, &mut cursor, &[0x4D, 0x89, 0xCB])?;
    // Push the incoming stack arguments in reverse, from win32_protect up to commit_size.
    for offset in [0x50u8, 0x48, 0x40, 0x38, 0x30, 0x28] {
        emit(&mut code, &mut cursor, &[0x41, 0xFF, 0x72, offset])?;
    }
    emit(&mut code, &mut cursor, &[0x41, 0x53])?;
    emit(&mut code, &mut cursor, &[0x48, 0x83, 0xEC, 0x20])?;
    emit(&mut code, &mut cursor, &[0x4D, 0x89, 0xC1])?;
    emit(&mut code, &mut cursor, &[0x49, 0x89, 0xD0])?;
    emit(&mut code, &mut cursor, &[0x48, 0x89, 0xCA])?;
    emit(&mut code, &mut cursor, &[0x48, 0xB9])?;
    emit(&mut code, &mut cursor, &state.to_le_bytes())?;
    emit(&mut code, &mut cursor, &[0x49, 0xBB])?;
    emit(&mut code, &mut cursor, &entry.to_le_bytes())?;
    emit(&mut code, &mut cursor, &[0x41, 0xFF, 0xD3])?;
    emit(&mut code, &mut cursor, &[0x48, 0x83, 0xC4, 0x58])?;
    emit(&mut code, &mut cursor, &[0xC3])?;
    if cursor != RELAY_LEN {
        return Err(BootstrapError::HookPatch);
    }
    // SAFETY: `at` is inside the private page, which is still writable and readable here.
    unsafe { ptr::copy_nonoverlapping(code.as_ptr(), at, RELAY_LEN) };
    Ok(())
}

fn emit(
    code: &mut [u8; RELAY_LEN],
    cursor: &mut usize,
    bytes: &[u8],
) -> Result<(), BootstrapError> {
    let end = cursor
        .checked_add(bytes.len())
        .ok_or(BootstrapError::HookPatch)?;
    let slot = code
        .get_mut(*cursor..end)
        .ok_or(BootstrapError::HookPatch)?;
    slot.copy_from_slice(bytes);
    *cursor = end;
    Ok(())
}

fn write_absolute_jump(at: *mut u8, destination: usize) -> Result<(), BootstrapError> {
    // mov rax, imm64; jmp rax
    let mut code = [0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xE0];
    let [_, _, address @ .., _, _] = &mut code;
    *address = u64::try_from(destination)
        .map_err(|_| BootstrapError::HookPatch)?
        .to_le_bytes();
    // SAFETY: the destination is inside the private page, which is still writable here.
    unsafe { ptr::copy_nonoverlapping(code.as_ptr(), at, code.len()) };
    Ok(())
}

struct FillGuard<'a> {
    hook: &'a Hook,
}

impl<'a> FillGuard<'a> {
    /// `None` means pass the view through: on the same thread it is a nested map from the
    /// loader, which must not wait on itself; another thread's view is unrelated, because the
    /// bootstrap lock serializes requests.
    fn acquire(api: &Api, hook: &'a Hook) -> Option<Self> {
        // SAFETY: GetCurrentThreadId reads only the current thread.
        let thread = unsafe { (api.get_current_thread_id)() };
        if thread == 0 {
            return None;
        }
        loop {
            match hook
                .fill_owner
                .compare_exchange(0, thread, Ordering::Acquire, Ordering::Relaxed)
            {
                Ok(_) => return Some(Self { hook }),
                Err(owner) if owner == thread => return None,
                Err(_) => {
                    for _ in 0..4096 {
                        core::hint::spin_loop();
                        if hook.fill_owner.load(Ordering::Relaxed) == 0 {
                            break;
                        }
                    }
                    if hook.fill_owner.load(Ordering::Relaxed) != 0 {
                        return None;
                    }
                }
            }
        }
    }
}

impl Drop for FillGuard<'_> {
    fn drop(&mut self) {
        self.hook.fill_owner.store(0, Ordering::Release);
    }
}

/// Gives the thread back its last error when dropped: `NtMapViewOfSection` reports through its
/// status alone, and the calls of this hook may set it (`GetProcessId` does for a handle without
/// query access, measured on build 26300).
struct KeptLastError<'a> {
    api: &'a Api,
    saved: u32,
}

impl<'a> KeptLastError<'a> {
    fn new(api: &'a Api) -> Self {
        // SAFETY: GetLastError reads this thread's last error.
        let saved = unsafe { (api.get_last_error)() };
        Self { api, saved }
    }
}

impl Drop for KeptLastError<'_> {
    fn drop(&mut self) {
        // SAFETY: SetLastError writes only this thread's last-error value.
        unsafe { (self.api.set_last_error)(self.saved) };
    }
}

/// # Safety
///
/// The caller must enter through [`build_relay`] with `state` naming the request whose hook
/// is installed, and must pass the arguments of `NtMapViewOfSection` unchanged.
unsafe extern "system" fn hook_map(
    state: *const State,
    section: *mut c_void,
    process: *mut c_void,
    base_address: *mut *mut c_void,
    zero_bits: usize,
    commit_size: usize,
    section_offset: *mut i64,
    view_size: *mut usize,
    inherit_disposition: u32,
    allocation_type: u32,
    win32_protect: u32,
) -> Status {
    if state.is_null() {
        return STATUS_INVALID_IMAGE_FORMAT;
    }
    // SAFETY: the relay embeds a state that outlives the installed hook.
    let state = unsafe { &*state };
    let _last_error = KeptLastError::new(&state.api);
    let original = state.hook.original.load(Ordering::Acquire);
    if original == 0 {
        return STATUS_INVALID_IMAGE_FORMAT;
    }
    // SAFETY: `install` published a complete trampoline before setting `original`.
    let original: NtMapViewOfSectionFn = unsafe { core::mem::transmute(original) };
    // SAFETY: the caller supplied these arguments for this ABI; they are forwarded as is.
    let status = unsafe {
        original(
            section,
            process,
            base_address,
            zero_bits,
            commit_size,
            section_offset,
            view_size,
            inherit_disposition,
            allocation_type,
            win32_protect,
        )
    };
    if status < 0 {
        return status;
    }
    if !state.hook.active.load(Ordering::Acquire) {
        return status;
    }
    let api = &state.api;
    if base_address.is_null() || !is_current_process(api, process) {
        return status;
    }
    // SAFETY: a successful NtMapViewOfSection wrote the view base through this pointer.
    let base = unsafe { *base_address };
    if base.is_null() {
        return status;
    }
    let mut available = if view_size.is_null() {
        0
    } else {
        // SAFETY: a successful NtMapViewOfSection wrote the view size through this pointer.
        unsafe { *view_size }
    };
    if available == 0 {
        available = region_size(api, base.cast_const());
    }
    if available < PAGE_SIZE {
        return status;
    }
    #[cfg(feature = "test-hooks")]
    let available = available.saturating_sub(state.pending.faults.view_shortage);
    let base = base.cast::<u8>();
    let filled = match FillGuard::acquire(api, &state.hook) {
        Some(_guard) if recognize(api, base, available, &state.pending) => {
            // SAFETY: the fill guard is held, and the request thread does not touch the slots
            // while the hook is installed.
            let slots = unsafe { &mut *state.scratch.cfg_slots.get() };
            Some(fill::fill(api, &state.pending, base, available, slots))
        }
        _ => None,
    };
    let error = match filled {
        Some(Err(error)) => error,
        None if foreign::in_directory(api, base, &state.pending.directory) => {
            BootstrapError::ForeignImage
        }
        Some(Ok(())) | None => return status,
    };
    state
        .pending
        .fill_error
        .store(error.code(), Ordering::Release);
    // SAFETY: `base` is the view returned by the original call and the loader has not seen it
    // yet.
    let _ = unsafe { (api.unmap_view_of_file)(base.cast()) };
    // SAFETY: `base_address` is the caller's output for this successful map.
    unsafe { *base_address = ptr::null_mut() };
    if !view_size.is_null() {
        // SAFETY: `view_size` is the caller's output for this successful map.
        unsafe { *view_size = 0 };
    }
    STATUS_INVALID_IMAGE_FORMAT
}

fn is_current_process(api: &Api, process: *mut c_void) -> bool {
    // SAFETY: GetCurrentProcess has no preconditions.
    if process == unsafe { (api.get_current_process)() } {
        return true;
    }
    // SAFETY: an invalid handle makes GetProcessId return 0.
    let id = unsafe { (api.get_process_id)(process) };
    // SAFETY: GetCurrentProcessId reads only this process's identifier.
    id != 0 && id == unsafe { (api.get_current_process_id)() }
}

fn region_size(api: &Api, address: *const c_void) -> usize {
    let mut info = MemoryBasicInformation::EMPTY;
    // SAFETY: `info` is writable for its size and `address` is a mapped view.
    let written =
        unsafe { (api.virtual_query)(address, &raw mut info, size_of::<MemoryBasicInformation>()) };
    if written == size_of::<MemoryBasicInformation>() {
        info.region_size
    } else {
        0
    }
}
