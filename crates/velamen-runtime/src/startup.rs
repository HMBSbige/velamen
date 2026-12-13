use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::AsRawHandle;
use std::panic::{self, AssertUnwindSafe};
use std::path::PathBuf;
use std::ptr;
use std::slice;
use std::sync::{Arc, Mutex, PoisonError};

use velamen_bootstrap::{BootstrapArgs, RuntimeMain};
use velamen_path::{FullPath, VirtualRoot, full_path};
use velamen_pe::PeHeaders;
use velamen_product::{BindingImage, RedirectedImport};
use windows_sys::Win32::Storage::FileSystem::BY_HANDLE_FILE_INFORMATION;
use windows_sys::Win32::System::Diagnostics::Debug::{
    IMAGE_NT_OPTIONAL_HDR32_MAGIC, IMAGE_NT_OPTIONAL_HDR64_MAGIC, IMAGE_SUBSYSTEM_WINDOWS_CUI,
};
use windows_sys::Win32::System::SystemServices::IMAGE_NT_SIGNATURE;

use crate::file_service::{FileService, MountError, WindowsDirectories};
use crate::hooks::RuntimeHooks;
use crate::package::{LoadError, PackageFile};
use crate::startup_failure::{StartupFailure, Subsystem, report_startup_failure};
use crate::win::module_service::ModuleService;
use crate::win::sys::files::GetFileInformationByHandle;
use crate::win::sys::modules::{GetModuleFileNameW, GetModuleHandleW};
use crate::win::{entry_imports, tls_slot};

// Checks the export against the signature the bootstrap calls.
const _: RuntimeMain = velamen_runtime_main;

/// The entry the bootstrap calls after mapping this DLL. `args` points to a [`BootstrapArgs`]
/// readable for the call.
///
/// Returns zero once the hooks are installed. Any failure, a panic included, is reported and
/// ends the process; no panic crosses back into the loader stub.
#[unsafe(no_mangle)]
pub extern "system" fn velamen_runtime_main(args: *const BootstrapArgs) -> u32 {
    // Before any hook is installed, so a failure report never sees a half-patched loader.
    let subsystem = subsystem();
    // A panic hook would print a second report before the contained panic reaches us.
    let previous_hook = panic::take_hook();
    panic::set_hook(Box::new(|_| {}));
    let outcome = panic::catch_unwind(AssertUnwindSafe(|| start(args, subsystem)));
    panic::set_hook(previous_hook);
    let error = match outcome {
        Ok(Ok(())) => return 0,
        Ok(Err(error)) => error,
        Err(_) => StartupError::runtime("the runtime panicked during startup"),
    };
    report_startup_failure(error.failure, subsystem, error.detail)
}

/// The caller's block, once its `size` says it is the one this runtime was built for.
fn read_request(args: *const BootstrapArgs) -> Result<BootstrapArgs, StartupError> {
    if args.is_null() {
        return Err(StartupError::runtime(
            "the runtime was called without an argument block",
        ));
    }
    // SAFETY: the exported function's caller passes a readable block, which starts with its
    // `size`; `read_unaligned` accepts any alignment.
    let size = unsafe { args.cast::<u32>().read_unaligned() };
    if usize::try_from(size).ok() != Some(size_of::<BootstrapArgs>()) {
        return Err(StartupError::runtime(format!(
            "the argument block has size {size}, expected {}",
            size_of::<BootstrapArgs>()
        )));
    }
    // SAFETY: `size` says the caller's block is a whole `BootstrapArgs`.
    let request = unsafe { args.read_unaligned() };
    if request.main_image_base == 0 {
        return Err(StartupError::runtime("the main image base is zero"));
    }
    Ok(request)
}

fn start(args: *const BootstrapArgs, subsystem: Subsystem) -> Result<(), StartupError> {
    crate::win::temp_cleanup::sweep();
    let request = read_request(args)?;
    let module_path = module_file_name().map_err(|error| {
        StartupError::runtime(format!("reading the module file name failed: {error}"))
    })?;
    let dirs = WindowsDirectories::new();
    let module_full = full_path(&module_path, &dirs).map_err(|error| {
        StartupError::runtime(format!("resolving the running image path failed: {error}"))
    })?;
    let root = root_of(&module_full)?;
    let product = PathBuf::from(OsString::from_wide(&module_full.to_extended_length()));
    // `PackageFile::open` excludes writers, and the service keeps this handle.
    let package = PackageFile::open(&product).map_err(|error| {
        StartupError::load(&error, format!("opening the product failed: {error}"))
    })?;
    let descriptor = package.descriptor().copied();
    let image_base = request.main_image_base as *const u8;
    // Before any package module initializes, as its `DllMain` may edit the array.
    let callbacks = descriptor
        .as_ref()
        // SAFETY: `main_image_base` is the base of the running entry image, the product whose
        // descriptor this is.
        .map(|descriptor| unsafe { tls_slot::give_back(image_base, descriptor) })
        .transpose()
        .map_err(|error| {
            StartupError::runtime(format!(
                "giving the first TLS callback slot back failed: {error}"
            ))
        })?
        .flatten();
    let volume_serial = volume_serial(package.backing()).map_err(|error| {
        StartupError::runtime(format!("reading the product volume failed: {error}"))
    })?;
    let service =
        FileService::mount(package, root, volume_serial).map_err(|error| match error {
            MountError::Load(error) => StartupError::load(&error, error.to_string()),
            MountError::AlreadyMounted => StartupError::runtime(error.to_string()),
        })?;
    install(service, request.main_image_base)?;
    if let Some(callbacks) = callbacks {
        // SAFETY: `give_back` returned the array, and the preloader keeps the first slot's
        // address where its block says until the call returns.
        unsafe { tls_slot::continue_from_first(callbacks, subsystem, request.first_tls_slot) }
            .map_err(|error| {
                StartupError::runtime(format!(
                    "standing in for the TLS callback after an empty first one failed: {error}"
                ))
            })?;
    }
    Ok(())
}

fn root_of(path: &FullPath) -> Result<VirtualRoot, StartupError> {
    let directory = path
        .parent()
        .ok_or_else(|| StartupError::runtime("the running image has no parent directory"))?;
    VirtualRoot::new(directory).map_err(|error| {
        StartupError::runtime(format!(
            "the running image directory is not a virtual root: {error}"
        ))
    })
}

/// Installs the hooks for `files`, then binds the imports the entry at `image_base` has of
/// package modules: Windows loads a [`BindingImage`] that has the same imports as it would the
/// entry, and what it bound fills the entry's slots before any module of that load initializes.
pub(crate) fn install(files: &'static FileService, image_base: usize) -> Result<(), StartupError> {
    // SAFETY: `image_base` is the base of the running entry image, which the loader mapped
    // for this process.
    let imports = unsafe { entry_imports::ParsedImports::parse(image_base as *const u8) }
        .map_err(|error| StartupError::package(error.to_string()))?
        .filter(|imports| !imports.imports().is_empty());
    let binding = imports
        .as_ref()
        .map(|imports| BindingImage::new(imports.imports()))
        .transpose()
        .map_err(|error| StartupError::package(error.to_string()))?;
    let (image, slots) = binding
        .map(|BindingImage { bytes, slots }| (bytes, slots))
        .unzip();
    let hooks = RuntimeHooks::install_with(files, image)
        .map_err(|error| StartupError::runtime(error.to_string()))?;
    // The hooks must live for the rest of the process, through the report of a failure below
    // too: what Windows loads from here on binds its imports to them.
    std::mem::forget(hooks);
    let (Some(imports), Some(slots)) = (imports, slots) else {
        return Ok(());
    };
    let service = ModuleService::current().ok_or_else(|| {
        StartupError::runtime("the module service is not installed for the entry imports")
    })?;
    let providers = providers(imports.imports());
    let filled = Arc::new(Mutex::new(None));
    let fill = Arc::clone(&filled);
    let binding_slots = slots.clone();
    service
        .load_entry_imports(&binding_slots, move |binding| {
            // SAFETY: Windows loaded the image built for `imports`, whose IAT slots `slots`
            // gives.
            let result = unsafe { imports.fill(binding.cast_const().cast(), &slots) };
            *fill.lock().unwrap_or_else(PoisonError::into_inner) = Some(result);
        })
        .map_err(|failure| {
            let mut detail = format!(
                "binding the entry's imports of {providers} failed: Windows error {}",
                failure.error.0
            );
            if let Some(unbound) = failure.unbound {
                detail = format!("{detail}: {unbound}");
            }
            StartupError::module(detail)
        })?;
    let filled = filled.lock().unwrap_or_else(PoisonError::into_inner).take();
    match filled {
        Some(result) => result.map_err(|error| StartupError::runtime(error.to_string())),
        None => Err(StartupError::runtime(
            "the entry's imports were bound but not filled",
        )),
    }
}

fn providers(imports: &[RedirectedImport]) -> String {
    let mut modules: Vec<&str> = Vec::new();
    for import in imports {
        if !modules
            .iter()
            .any(|module| module.eq_ignore_ascii_case(&import.module))
        {
            modules.push(&import.module);
        }
    }
    modules.join(", ")
}

fn module_file_name() -> io::Result<Vec<u16>> {
    const MAX_UNITS: usize = 32_768;
    let mut buffer = vec![0u16; 260];
    loop {
        let capacity = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
        // SAFETY: `buffer` is writable for `capacity` units and a null module names the
        // running image.
        let written =
            unsafe { GetModuleFileNameW::call(ptr::null_mut(), buffer.as_mut_ptr(), capacity) };
        if written == 0 {
            return Err(io::Error::last_os_error());
        }
        let written = usize::try_from(written).unwrap_or(buffer.len());
        if written < buffer.len() {
            buffer.truncate(written);
            return Ok(buffer);
        }
        if buffer.len() >= MAX_UNITS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the running image path exceeds the Win32 limit",
            ));
        }
        buffer.resize((buffer.len() * 2).min(MAX_UNITS), 0);
    }
}

fn volume_serial(file: &File) -> io::Result<u32> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle came from an open file and `info` is writable.
    let ok = unsafe { GetFileInformationByHandle::call(file.as_raw_handle(), &raw mut info) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info.dwVolumeSerialNumber)
}

fn subsystem() -> Subsystem {
    // SAFETY: a null module names the entry EXE, which the loader has mapped.
    let base = unsafe { GetModuleHandleW::call(ptr::null()) } as *const u8;
    if base.is_null() {
        return Subsystem::Console;
    }
    // SAFETY: the entry image is mapped, so its DOS header is readable.
    let dos = unsafe { slice::from_raw_parts(base, 64) };
    let Ok(nt_offset) = PeHeaders::nt_headers_offset(dos) else {
        return Subsystem::Console;
    };
    let nt_offset = nt_offset as usize;
    // Keeps a corrupt `e_lfanew` from reading far away.
    if nt_offset > 0x0010_0000 {
        return Subsystem::Console;
    }
    let nt = base.wrapping_add(nt_offset);
    // SAFETY: the loader validated the image at this base, so the NT headers and the
    // optional header it describes are mapped and readable.
    let signature = unsafe { nt.cast::<u32>().read_unaligned() };
    // SAFETY: as above; the optional header magic follows the 20-byte file header.
    let magic = unsafe { nt.wrapping_add(24).cast::<u16>().read_unaligned() };
    // SAFETY: as above; `Subsystem` lies at the same offset in PE32 and PE32+.
    let value = unsafe { nt.wrapping_add(24 + 68).cast::<u16>().read_unaligned() };
    if signature != IMAGE_NT_SIGNATURE
        || !matches!(
            magic,
            IMAGE_NT_OPTIONAL_HDR32_MAGIC | IMAGE_NT_OPTIONAL_HDR64_MAGIC
        )
    {
        return Subsystem::Console;
    }
    if value == IMAGE_SUBSYSTEM_WINDOWS_CUI {
        Subsystem::Console
    } else {
        Subsystem::Gui
    }
}

#[derive(Debug)]
pub(crate) struct StartupError {
    failure: StartupFailure,
    detail: String,
}

impl StartupError {
    fn new(failure: StartupFailure, detail: impl Into<String>) -> Self {
        Self {
            failure,
            detail: detail.into(),
        }
    }

    fn package(detail: String) -> Self {
        Self::new(StartupFailure::PackageCorrupt, detail)
    }

    fn runtime(detail: impl Into<String>) -> Self {
        Self::new(StartupFailure::RuntimeStart, detail)
    }

    fn module(detail: String) -> Self {
        Self::new(StartupFailure::ModuleLoad, detail)
    }

    fn load(error: &LoadError, detail: String) -> Self {
        let failure = match error {
            LoadError::Product(_)
            | LoadError::Placement(_)
            | LoadError::Format(_)
            | LoadError::Descriptor(_) => StartupFailure::PackageCorrupt,
            LoadError::Io(_) | LoadError::OutOfMemory => StartupFailure::RuntimeStart,
        };
        Self::new(failure, detail)
    }
}
