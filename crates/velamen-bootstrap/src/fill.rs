use core::ptr;

use crate::api::Api;
use crate::error::BootstrapError;
use crate::nt::{
    CFG_CALL_TARGET_PROCESSED, CFG_CALL_TARGET_VALID, CfgCallTargetInfo,
    IMAGE_FILE_RELOCS_STRIPPED, MEM_COMMIT, MemoryBasicInformation, PAGE_EXECUTE_READWRITE,
    PAGE_READONLY,
};
use crate::pe::{CfgTable, Fixup, RealImage, optional_header, to_usize};
use crate::placeholder::PendingState;
use crate::protocol::section_protection;
use crate::state::CFG_SLOTS;

const CFG_PAGE: u32 = 0x1000;

#[expect(
    clippy::too_many_lines,
    reason = "headers, sections, relocations, protections and CFG form one ordered write pass"
)]
pub(crate) fn fill(
    api: &Api,
    pending: &PendingState,
    base: *mut u8,
    view_size: usize,
    slots: &mut [CfgCallTargetInfo; CFG_SLOTS],
) -> Result<(), BootstrapError> {
    let real = &pending.real;
    let image_size = to_usize(real.fields.size_of_image);
    if view_size < image_size {
        return Err(BootstrapError::FillViewTooSmall);
    }
    let mut previous = 0u32;
    // SAFETY: the view is committed for `image_size` bytes; only protections change.
    let changed = unsafe {
        (api.virtual_protect)(
            base.cast(),
            image_size,
            PAGE_EXECUTE_READWRITE,
            &raw mut previous,
        )
    };
    if changed == 0 {
        return Err(BootstrapError::FillProtectFailed);
    }

    let placeholder_headers = to_usize(real.placeholder_headers);
    let headers = real
        .bytes()
        .get(..to_usize(real.fields.size_of_headers))
        .ok_or(BootstrapError::FillBadLayout)?;
    if placeholder_headers > image_size {
        return Err(BootstrapError::FillBadLayout);
    }
    // SAFETY: `placeholder_headers` is inside the writable view.
    unsafe { ptr::write_bytes(base, 0, placeholder_headers) };

    for index in 0..real.fields.section_count {
        let section = real.section(index).ok_or(BootstrapError::FillBadLayout)?;
        let start = to_usize(section.virtual_address);
        let extent = to_usize(section.extent());
        if start.checked_add(extent).is_none_or(|end| end > image_size) {
            return Err(BootstrapError::FillBadLayout);
        }
        let destination = base.wrapping_add(start);
        // SAFETY: `start + extent` was checked against the writable view.
        unsafe { ptr::write_bytes(destination, 0, extent) };
        if section.raw_size != 0 {
            let raw_start = to_usize(section.raw_pointer);
            let raw_len = to_usize(section.raw_size);
            let source = real
                .bytes()
                .get(raw_start..raw_start.saturating_add(raw_len))
                .ok_or(BootstrapError::FillBadLayout)?;
            let copy = source.len().min(extent);
            let source = source.get(..copy).ok_or(BootstrapError::FillBadLayout)?;
            // SAFETY: both ranges were checked; the view and the module bytes do not overlap.
            unsafe { ptr::copy_nonoverlapping(source.as_ptr(), destination, copy) };
        }
    }
    // SAFETY: the headers are no longer than the placeholder's, which were checked against the
    // writable view; the view and the module bytes do not overlap.
    unsafe { ptr::copy_nonoverlapping(headers.as_ptr(), base, headers.len()) };
    let image_base_offset = real
        .fields
        .optional_offset
        .checked_add(optional_header::IMAGE_BASE)
        .ok_or(BootstrapError::FillBadLayout)?;
    if image_base_offset
        .checked_add(8)
        .is_none_or(|end| end > image_size)
    {
        return Err(BootstrapError::FillBadLayout);
    }
    let actual = base as u64;
    // SAFETY: the 8-byte ImageBase field is inside the writable view.
    unsafe { ptr::write_unaligned(base.wrapping_add(image_base_offset).cast::<u64>(), actual) };

    let delta = actual.wrapping_sub(real.fields.image_base);
    if delta != 0 {
        if real.fields.characteristics & IMAGE_FILE_RELOCS_STRIPPED != 0
            || !real.fields.has_relocations
        {
            return Err(BootstrapError::FillBadLayout);
        }
        apply_relocations(real, base, delta)?;
    }

    // SAFETY: the header range is inside the view; only its protection changes.
    let protected = unsafe {
        (api.virtual_protect)(base.cast(), headers.len(), PAGE_READONLY, &raw mut previous)
    };
    if protected == 0 {
        return Err(BootstrapError::FillProtectFailed);
    }
    for index in 0..real.fields.section_count {
        let section = real.section(index).ok_or(BootstrapError::FillBadLayout)?;
        let extent = to_usize(section.virtual_size);
        if extent != 0 {
            let start = to_usize(section.virtual_address);
            // SAFETY: the range was checked above; only its protection changes.
            let protected = unsafe {
                (api.virtual_protect)(
                    base.wrapping_add(start).cast(),
                    extent,
                    section_protection(section.characteristics),
                    &raw mut previous,
                )
            };
            if protected == 0 {
                return Err(BootstrapError::FillProtectFailed);
            }
        }
    }
    // SAFETY: GetCurrentProcess has no preconditions.
    let process = unsafe { (api.get_current_process)() };
    // SAFETY: the whole view is committed and executable after the protections were set.
    let flushed = unsafe { (api.flush_instruction_cache)(process, base.cast(), image_size) };
    if flushed == 0 {
        return Err(BootstrapError::FillFlushFailed);
    }
    if let Some(table) = real.cfg
        && pending.cfg_enabled
    {
        #[cfg(feature = "test-hooks")]
        if pending.faults.cfg_failure {
            apply_cfg(api, base, image_size.min(to_usize(CFG_PAGE)), table, slots)?;
            return Err(BootstrapError::CfgFailed);
        }
        apply_cfg(api, base, image_size, table, slots)?;
    }
    Ok(())
}

/// Walks the relocations in the validated module bytes, not in the view, so that exactly the
/// validated fixups apply.
fn apply_relocations(real: &RealImage, base: *mut u8, delta: u64) -> Result<(), BootstrapError> {
    real.pe()
        .for_each_fixup(|fixup| match fixup {
            Fixup::Dir64(rva) => {
                let slot = base.wrapping_add(to_usize(rva));
                // SAFETY: the walk yields only slots inside SizeOfImage, which is writable.
                let value = unsafe { ptr::read_unaligned(slot.cast::<u64>()) };
                // SAFETY: the same slot is writable.
                unsafe { ptr::write_unaligned(slot.cast::<u64>(), value.wrapping_add(delta)) };
            }
            Fixup::HighLow(rva) => {
                let slot = base.wrapping_add(to_usize(rva));
                let addend = u32::try_from(delta & u64::from(u32::MAX)).unwrap_or(0);
                // SAFETY: as for an 8-byte slot.
                let value = unsafe { ptr::read_unaligned(slot.cast::<u32>()) };
                // SAFETY: the same slot is writable.
                unsafe { ptr::write_unaligned(slot.cast::<u32>(), value.wrapping_add(addend)) };
            }
        })
        .map_err(|_| BootstrapError::FillBadLayout)
}

fn apply_cfg(
    api: &Api,
    base: *mut u8,
    image_size: usize,
    table: CfgTable,
    slots: &mut [CfgCallTargetInfo; CFG_SLOTS],
) -> Result<(), BootstrapError> {
    let stride = to_usize(table.stride);
    let entries = base.wrapping_add(to_usize(table.table_rva));
    // SAFETY: GetCurrentProcess has no preconditions.
    let process = unsafe { (api.get_current_process)() };
    let mut cursor = 0u32;
    let mut page = 0u32;
    while to_usize(page) < image_size {
        for (index, slot) in slots.iter_mut().enumerate() {
            slot.offset = index.saturating_mul(16);
            slot.flags = 0;
        }
        let page_end = page.saturating_add(CFG_PAGE);
        if page_end <= page {
            return Err(BootstrapError::CfgFailed);
        }
        while cursor < table.count {
            let entry = to_usize(cursor)
                .checked_mul(stride)
                .map(|offset| entries.wrapping_add(offset))
                .ok_or(BootstrapError::CfgFailed)?;
            // SAFETY: the table range was validated against SizeOfImage at parse time.
            let rva = unsafe { ptr::read_unaligned(entry.cast::<u32>()) };
            if rva >= page_end {
                break;
            }
            if rva >= page {
                let slot = slots
                    .get_mut(to_usize((rva - page) / 16))
                    .ok_or(BootstrapError::CfgFailed)?;
                slot.flags = CFG_CALL_TARGET_VALID;
            }
            cursor = cursor.saturating_add(1);
        }
        let address = base.wrapping_add(to_usize(page));
        let mut info = MemoryBasicInformation::EMPTY;
        // SAFETY: `info` is writable for its size and `address` is inside the module view.
        let written = unsafe {
            (api.virtual_query)(
                address.cast(),
                &raw mut info,
                size_of::<MemoryBasicInformation>(),
            )
        };
        if written != size_of::<MemoryBasicInformation>()
            || info.state != MEM_COMMIT
            || info.allocation_base != base.cast()
        {
            return Err(BootstrapError::CfgFailed);
        }
        // SAFETY: `address` is a committed page of this module and `slots` holds 256
        // entries whose offsets are 16-byte aligned and inside that page.
        let marked = unsafe {
            (api.set_valid_call_targets)(
                process,
                address.cast(),
                to_usize(CFG_PAGE),
                u32::try_from(CFG_SLOTS).unwrap_or(256),
                slots.as_mut_ptr(),
            )
        };
        if marked == 0 {
            return Err(BootstrapError::CfgFailed);
        }
        if slots
            .iter()
            .any(|slot| slot.flags & CFG_CALL_TARGET_PROCESSED == 0)
        {
            return Err(BootstrapError::CfgFailed);
        }
        page = page_end;
    }
    Ok(())
}
