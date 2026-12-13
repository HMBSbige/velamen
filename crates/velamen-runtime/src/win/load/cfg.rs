//! Windows registers an image's CFG targets when it creates the view from the image file, so a
//! filled placeholder starts with none. They are registered after the loader returns, so the
//! module's TLS callbacks and `DllMain` run in the documented window where an invalid indirect
//! call is not rejected.

use std::array;
use std::cell::Cell;
use std::fmt;
use std::io;
use std::ptr;
use std::sync::Arc;

use velamen_pe::{PeError, PeFile};
use windows_sys::Wdk::System::SystemServices::PAGE_SIZE;
use windows_sys::Win32::System::Memory::{
    CFG_CALL_TARGET_INFO, MEM_COMMIT, MEM_RESERVE, MEMORY_BASIC_INFORMATION, PAGE_PROTECTION_FLAGS,
    SetProcessValidCallTargets, VirtualQuery,
};
use windows_sys::Win32::System::SystemServices::{
    CFG_CALL_TARGET_PROCESSED, CFG_CALL_TARGET_VALID,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

use super::placeholder::RegisteredPlaceholder;
use crate::win::hook::memory::{self, PAGE_LEN};

const PAGE_MASK: u32 = PAGE_SIZE - 1;
const SLOT_SIZE: usize = 16;
const SLOTS: usize = PAGE_LEN / SLOT_SIZE;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Plan {
    /// Sorted and deduplicated: `apply_with` walks them page by page.
    entries: Vec<u32>,
    /// Every committed page up to here is restored, not only pages with targets, so data pages
    /// are explicitly left invalid.
    size_of_image: u32,
}

impl Plan {
    pub(crate) fn parse(data: &[u8]) -> Result<Option<Self>, CfgError> {
        let file = PeFile::parse(data).map_err(CfgError::Pe)?;
        let Some(config) = file.load_config().map_err(CfgError::LoadConfig)? else {
            return Ok(None);
        };
        let functions = config.guard_cf_functions().map_err(CfgError::GuardTable)?;
        if functions.len() == 0 {
            return Ok(None);
        }
        let size_of_image = file.optional_header().size_of_image;
        let mut entries = Vec::with_capacity(functions.len());
        for function in functions {
            if function.rva >= size_of_image {
                return Err(CfgError::EntryOutOfImage(function.rva));
            }
            entries.push(function.rva);
        }
        entries.sort_unstable();
        entries.dedup();
        Ok(Some(Self {
            entries,
            size_of_image,
        }))
    }
}

pub(crate) fn apply(plan: &Plan, base: *mut u8) -> Result<(), CfgError> {
    apply_with(plan, base, memory::cfg_enabled, set_page).map(|_| ())
}

fn apply_with<Policy, Set>(
    plan: &Plan,
    base: *mut u8,
    policy: Policy,
    mut set_page: Set,
) -> Result<usize, CfgError>
where
    Policy: FnOnce() -> io::Result<bool>,
    Set: FnMut(*const u8, &mut [CFG_CALL_TARGET_INFO]) -> io::Result<()>,
{
    if !policy().map_err(CfgError::Policy)? {
        return Ok(0);
    }
    let mut slots: [_; SLOTS] = array::from_fn(|index| CFG_CALL_TARGET_INFO {
        Offset: index * SLOT_SIZE,
        Flags: 0,
    });

    let mut entries = plan.entries.iter().copied().peekable();
    let mut pages = 0;
    for page_rva in (0..plan.size_of_image).step_by(PAGE_LEN) {
        let mut valid = [false; SLOTS];
        while let Some(rva) = entries.next_if(|rva| (rva & !PAGE_MASK) == page_rva) {
            let index = (rva & PAGE_MASK) as usize / SLOT_SIZE;
            if let Some(entry) = valid.get_mut(index) {
                *entry = true;
            }
        }
        for (slot, is_valid) in slots.iter_mut().zip(valid) {
            slot.Flags = if is_valid {
                CFG_CALL_TARGET_VALID as usize
            } else {
                0
            };
        }

        let page = base.wrapping_add(page_rva as usize);
        let Some(before) = page_state(page.cast_const(), base)? else {
            // A view only reserves the pages from the end of the headers or a section to the
            // next section alignment, so no code can run there.
            if valid.contains(&true) {
                return Err(CfgError::PageNotCommitted {
                    address: page as usize,
                });
            }
            continue;
        };
        set_page(page.cast_const(), &mut slots).map_err(CfgError::Api)?;
        for (index, slot) in slots.iter().enumerate() {
            if slot.Flags & CFG_CALL_TARGET_PROCESSED as usize == 0 {
                return Err(CfgError::SlotNotProcessed {
                    page: page as usize,
                    offset: index * SLOT_SIZE,
                });
            }
        }
        let after = page_state(page.cast_const(), base)?;
        if after != Some(before) {
            return Err(CfgError::ProtectionChanged {
                address: page as usize,
            });
        }
        pages += 1;
    }
    Ok(pages)
}

/// The page's protection; `None` for a page of the module that is reserved but not committed.
fn page_state(page: *const u8, base: *mut u8) -> Result<Option<PAGE_PROTECTION_FLAGS>, CfgError> {
    let mut info = MEMORY_BASIC_INFORMATION::default();
    // SAFETY: `info` is writable for the size passed.
    let written = unsafe {
        VirtualQuery(
            page.cast(),
            &raw mut info,
            size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    if written == 0 {
        return Err(CfgError::Query(io::Error::last_os_error()));
    }
    let committed = match info.State {
        MEM_COMMIT => true,
        MEM_RESERVE => false,
        _ => {
            return Err(CfgError::PageNotCommitted {
                address: page as usize,
            });
        }
    };
    if info.AllocationBase != base.cast() {
        return Err(CfgError::PageNotInModule {
            address: page as usize,
        });
    }
    Ok(committed.then_some(info.Protect))
}

/// Calls through the import, not a `GetProcAddress` pointer: that pointer would itself be an
/// unregistered CFG target.
fn set_page(page: *const u8, slots: &mut [CFG_CALL_TARGET_INFO]) -> io::Result<()> {
    let count = u32::try_from(slots.len()).map_err(|_| io::Error::other("too many CFG slots"))?;
    // SAFETY: the current process pseudo handle is always valid and needs no closing.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: `page` is the page-aligned base of a committed page in this process, and
    // `slots` holds `count` writable descriptors whose offsets lie inside that page.
    let marked = unsafe {
        SetProcessValidCallTargets(process, page.cast(), PAGE_LEN, count, slots.as_mut_ptr())
    };
    if marked == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// A placeholder with CFG targets, filled at `base`.
#[derive(Debug)]
pub(crate) struct Pending {
    pub(crate) base: usize,
    pub(crate) placeholder: Arc<RegisteredPlaceholder>,
}

thread_local! {
    /// The list of this thread's outermost live [`Collector`]. A raw pointer has no
    /// destructor to register, which a thread whose TLS the loader has released could not run.
    static PENDING: Cell<*mut Vec<Pending>> = const { Cell::new(ptr::null_mut()) };
}

/// While it lives, the map hook records the placeholders this thread fills; nested ones share
/// the outermost one's list.
pub(crate) struct Collector {
    owner: bool,
}

pub(crate) fn collect() -> Collector {
    if !PENDING.get().is_null() {
        return Collector { owner: false };
    }
    PENDING.set(Box::into_raw(Box::new(Vec::new())));
    Collector { owner: true }
}

impl Drop for Collector {
    fn drop(&mut self) {
        if self.owner {
            // SAFETY: the owner put a pointer from `Box::into_raw` there, and takes it back once.
            drop(unsafe { Box::from_raw(PENDING.replace(ptr::null_mut())) });
        }
    }
}

fn with_pending<R>(use_list: impl FnOnce(&mut Vec<Pending>) -> R) -> Option<R> {
    let list = PENDING.get();
    // SAFETY: a non-null pointer is the list of this thread's outermost live collector, which
    // only this thread uses, and no reference to it outlives the call.
    (!list.is_null()).then(|| use_list(unsafe { &mut *list }))
}

pub(crate) fn record(base: usize, placeholder: &Arc<RegisteredPlaceholder>) {
    with_pending(|pending| {
        pending.push(Pending {
            base,
            placeholder: Arc::clone(placeholder),
        });
    });
}

/// Recording happens under the loader lock, where it must not allocate.
pub(crate) fn reserve(additional: usize) {
    with_pending(|pending| pending.reserve(additional));
}

pub(crate) fn mark() -> usize {
    with_pending(|pending| pending.len()).unwrap_or(0)
}

pub(crate) fn take(mark: usize) -> Vec<Pending> {
    with_pending(|pending| {
        if mark > pending.len() {
            return Vec::new();
        }
        pending.split_off(mark)
    })
    .unwrap_or_default()
}

#[derive(Debug)]
pub enum CfgError {
    /// The real image is not a readable PE image.
    Pe(PeError),
    /// The load configuration directory is malformed.
    LoadConfig(PeError),
    /// The CFG function table is malformed or lies outside the image.
    GuardTable(PeError),
    /// A CFG function table entry lies outside `SizeOfImage`.
    EntryOutOfImage(u32),
    /// The process's CFG policy could not be read.
    Policy(io::Error),
    /// A page with targets is not committed, or a page of the module is not even reserved.
    PageNotCommitted {
        /// Address of the page.
        address: usize,
    },
    /// A target page does not belong to the module being restored.
    PageNotInModule {
        /// Address of the page.
        address: usize,
    },
    /// A target page's protection changed across the call.
    ProtectionChanged {
        /// Address of the page.
        address: usize,
    },
    Query(io::Error),
    /// `SetProcessValidCallTargets` failed.
    Api(io::Error),
    /// Windows did not process one of the requested offsets.
    SlotNotProcessed {
        /// Address of the page.
        page: usize,
        /// Offset of the slot in the page.
        offset: usize,
    },
}

impl CfgError {
    pub(crate) fn is_image_defect(&self) -> bool {
        matches!(
            self,
            Self::Pe(_) | Self::LoadConfig(_) | Self::GuardTable(_) | Self::EntryOutOfImage(_)
        )
    }
}

impl fmt::Display for CfgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pe(error) => write!(f, "the real image is malformed: {error}"),
            Self::LoadConfig(error) => {
                write!(
                    f,
                    "the real image's load configuration is malformed: {error}"
                )
            }
            Self::GuardTable(error) => {
                write!(
                    f,
                    "the real image's CFG function table is malformed: {error}"
                )
            }
            Self::EntryOutOfImage(rva) => {
                write!(
                    f,
                    "the CFG function at RVA {rva:#x} lies outside SizeOfImage"
                )
            }
            Self::Policy(error) => write!(f, "reading the process CFG policy failed: {error}"),
            Self::PageNotCommitted { address } => {
                write!(f, "the CFG target page at {address:#x} is not committed")
            }
            Self::PageNotInModule { address } => {
                write!(
                    f,
                    "the CFG target page at {address:#x} is not part of the module"
                )
            }
            Self::ProtectionChanged { address } => {
                write!(f, "the CFG target page at {address:#x} changed protection")
            }
            Self::Query(error) => write!(f, "querying a CFG target page failed: {error}"),
            Self::Api(error) => write!(f, "SetProcessValidCallTargets failed: {error}"),
            Self::SlotNotProcessed { page, offset } => write!(
                f,
                "SetProcessValidCallTargets left the slot at {page:#x}+{offset:#x} unprocessed"
            ),
        }
    }
}

impl std::error::Error for CfgError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Pe(error) | Self::LoadConfig(error) | Self::GuardTable(error) => Some(error),
            Self::Policy(error) | Self::Query(error) | Self::Api(error) => Some(error),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::ptr;

    use velamen_testkit::pe::{GuardCf, Pe};
    use velamen_testkit::samples;
    use windows_sys::Win32::System::Memory::{
        MEM_RESERVE, PAGE_READONLY, PAGE_READWRITE, VirtualAlloc, VirtualProtect,
    };

    use crate::win::load::test_support::{Allocation, kernel32};

    fn processed(slots: &mut [CFG_CALL_TARGET_INFO]) {
        for slot in slots {
            slot.Flags |= CFG_CALL_TARGET_PROCESSED as usize;
        }
    }

    #[test]
    fn a_process_without_cfg_is_left_untouched() {
        let plan = Plan {
            entries: vec![0x1000],
            size_of_image: 0x2000,
        };
        let pages = apply_with(
            &plan,
            ptr::null_mut(),
            || Ok(false),
            |_, _| panic!("a process without CFG must not call the system"),
        )
        .expect("a process without CFG is skipped");
        assert_eq!(pages, 0);
    }

    #[test]
    fn a_policy_query_failure_is_reported() {
        let error = apply_with(
            &Plan::default(),
            ptr::null_mut(),
            || Err(io::Error::other("no policy")),
            |_, _| panic!("unreachable"),
        )
        .expect_err("a failed policy query is an error");
        assert!(matches!(error, CfgError::Policy(_)), "{error}");
    }

    #[test]
    fn targets_are_grouped_by_page_and_only_their_slots_are_valid() {
        let allocation = Allocation::new(0x3000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        let plan = Plan {
            entries: vec![0x1000, 0x1010, 0x2000],
            size_of_image: 0x3000,
        };
        let mut requests = Vec::new();
        let pages = apply_with(
            &plan,
            allocation.0,
            || Ok(true),
            |page, slots| {
                assert_eq!(slots.len(), SLOTS);
                assert_eq!(slots.first().map(|slot| slot.Offset), Some(0));
                assert_eq!(
                    slots.last().map(|slot| slot.Offset),
                    Some((SLOTS - 1) * SLOT_SIZE)
                );
                let valid: Vec<usize> = slots
                    .iter()
                    .filter(|slot| slot.Flags & CFG_CALL_TARGET_VALID as usize != 0)
                    .map(|slot| slot.Offset)
                    .collect();
                assert_eq!(
                    slots
                        .iter()
                        .filter(|slot| slot.Flags & CFG_CALL_TARGET_VALID as usize == 0)
                        .count(),
                    SLOTS - valid.len()
                );
                requests.push((page as usize, valid));
                processed(slots);
                Ok(())
            },
        )
        .expect("a committed page is accepted");
        assert_eq!(pages, 3);
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[0].0, allocation.0 as usize);
        assert_eq!(requests[0].1.len(), 0);
        assert_eq!(requests[1].0, allocation.0 as usize + 0x1000);
        assert_eq!(requests[1].1, vec![0, 0x10]);
        assert_eq!(requests[2].0, allocation.0 as usize + 0x2000);
        assert_eq!(requests[2].1, vec![0]);
    }

    #[test]
    fn a_slot_the_system_left_unprocessed_is_an_error() {
        let allocation = Allocation::new(0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        let plan = Plan {
            entries: vec![0],
            size_of_image: 0x1000,
        };
        let error = apply_with(&plan, allocation.0, || Ok(true), |_, _| Ok(()))
            .expect_err("an unprocessed slot is an error");
        assert!(
            matches!(error, CfgError::SlotNotProcessed { offset: 0, .. }),
            "{error}"
        );
    }

    #[test]
    fn an_api_failure_is_reported() {
        let allocation = Allocation::new(0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        let plan = Plan {
            entries: vec![0],
            size_of_image: 0x1000,
        };
        let error = apply_with(
            &plan,
            allocation.0,
            || Ok(true),
            |_, _| Err(io::Error::other("refused")),
        )
        .expect_err("an API failure is an error");
        assert!(matches!(error, CfgError::Api(_)), "{error}");
    }

    #[test]
    fn a_reserved_page_is_not_committed() {
        let allocation = Allocation::new(0x2000, MEM_RESERVE, PAGE_READWRITE);
        // SAFETY: the allocation is reserved, so committing its first page is valid.
        let first =
            unsafe { VirtualAlloc(allocation.0.cast(), PAGE_LEN, MEM_COMMIT, PAGE_READWRITE) };
        assert_eq!(
            first,
            allocation.0.cast(),
            "committing the first page failed"
        );
        let plan = Plan {
            entries: vec![0x1000],
            size_of_image: 0x2000,
        };
        let error = apply_with(
            &plan,
            allocation.0,
            || Ok(true),
            |_, slots| {
                processed(slots);
                Ok(())
            },
        )
        .expect_err("a reserved page is an error");
        assert!(
            matches!(error, CfgError::PageNotCommitted { .. }),
            "{error}"
        );
    }

    #[test]
    fn a_reserved_page_without_targets_is_skipped() {
        let allocation = Allocation::new(0x2000, MEM_RESERVE, PAGE_READWRITE);
        // SAFETY: the allocation is reserved, so committing its second page is valid.
        let second = unsafe {
            VirtualAlloc(
                allocation.0.wrapping_add(PAGE_LEN).cast(),
                PAGE_LEN,
                MEM_COMMIT,
                PAGE_READWRITE,
            )
        };
        assert!(!second.is_null(), "committing the second page failed");
        let plan = Plan {
            entries: vec![0x1000],
            size_of_image: 0x2000,
        };
        let mut requests = Vec::new();
        let pages = apply_with(
            &plan,
            allocation.0,
            || Ok(true),
            |page, slots| {
                requests.push(page as usize);
                processed(slots);
                Ok(())
            },
        )
        .expect("a reserved page without targets is skipped");
        assert_eq!(pages, 1);
        assert_eq!(requests, [allocation.0 as usize + PAGE_LEN]);
    }

    #[test]
    fn a_page_outside_the_module_is_an_error() {
        let allocation = Allocation::new(0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        let base = allocation.0.wrapping_add(0x1000);
        let plan = Plan {
            entries: vec![0],
            size_of_image: 0x1000,
        };
        let error = apply_with(
            &plan,
            base,
            || Ok(true),
            |_, _| panic!("a foreign page must not reach the system"),
        )
        .expect_err("a foreign page is an error");
        assert!(matches!(error, CfgError::PageNotInModule { .. }), "{error}");
    }

    #[test]
    fn a_changed_protection_is_an_error() {
        let allocation = Allocation::new(0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        let plan = Plan {
            entries: vec![0],
            size_of_image: 0x1000,
        };
        let error = apply_with(
            &plan,
            allocation.0,
            || Ok(true),
            |page, slots| {
                let mut previous = 0;
                // SAFETY: `page` is inside the test allocation and only its protection changes.
                let changed = unsafe {
                    VirtualProtect(page.cast(), PAGE_LEN, PAGE_READONLY, &raw mut previous)
                };
                assert_ne!(changed, 0, "VirtualProtect failed");
                processed(slots);
                Ok(())
            },
        )
        .expect_err("a changed protection is an error");
        assert!(
            matches!(error, CfgError::ProtectionChanged { .. }),
            "{error}"
        );
    }

    #[test]
    fn fills_are_recorded_only_while_collecting() {
        let placeholder = Arc::new(RegisteredPlaceholder {
            real: Arc::new(kernel32()),
            section_rva: 0,
            cfg: Some(Arc::new(Plan {
                entries: vec![0x1000],
                size_of_image: 0x2000,
            })),
            match_units: Vec::new(),
        });
        record(1, &placeholder);
        assert_eq!(mark(), 0);

        let collector = collect();
        record(1, &placeholder);
        record(2, &placeholder);
        assert_eq!(mark(), 2);
        let taken = take(1);
        assert_eq!(taken.len(), 1);
        assert_eq!(taken[0].base, 2);

        record(3, &placeholder);
        assert_eq!(mark(), 2);
        drop(collector);
        assert_eq!(mark(), 0, "the outermost collector clears leftovers");
    }

    /// A table of many pages' targets, out of order and with repeats, as a linker may leave it.
    #[test]
    fn a_large_table_is_planned_whole_in_order_and_once() {
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        let entries: Vec<u32> = (0..40_000)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                0x1000 + u32::try_from(state % 32_000).unwrap() * 4
            })
            .collect();
        let distinct: BTreeSet<u32> = entries.iter().copied().collect();
        assert!(!entries.is_sorted() && distinct.len() < entries.len());
        let image = Pe::dll()
            .guard_cf(GuardCf::Table { entries, extra: 1 })
            .build();

        let plan = Plan::parse(&image).unwrap().unwrap();
        assert!(plan.entries.iter().copied().eq(distinct));
        assert!(
            plan.entries
                .last()
                .is_some_and(|&rva| rva < plan.size_of_image)
        );
    }

    #[test]
    #[ignore = "needs the built x64 Avalonia sample: cargo xtask samples build --arch x64 --sample avalonia --dotnet 10"]
    fn r2r_assemblies_without_load_config_have_no_plan() {
        for name in [
            "System.Collections.dll",
            "System.Private.CoreLib.dll",
            "Avalonia.Base.dll",
        ] {
            let bytes = samples::read(format!("x64/avalonia/net10.0/multifile-scd/{name}"));
            assert!(
                Plan::parse(&bytes)
                    .expect("the assembly is a readable image")
                    .is_none(),
                "{name} must not have CFG targets without a load configuration"
            );
        }
    }

    #[test]
    #[ignore = "needs the built x64 driver sample: cargo xtask samples build --arch x64 --sample driver --dotnet 10"]
    fn a_module_without_cfg_has_no_plan() {
        let bytes = samples::read("x64/driver/net10.0/plugin.dll");
        assert!(
            Plan::parse(&bytes)
                .expect("the plugin is a readable image")
                .is_none(),
            "the plugin must not have CFG targets"
        );
    }
}
