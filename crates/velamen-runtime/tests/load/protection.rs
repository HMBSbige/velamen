//! A package module's pages have the protection Windows gives the same DLL loaded from disk,
//! and the module the size and headers.

use std::ffi::CStr;
use std::fmt;
use std::fs;
use std::mem::transmute;
use std::path::Path;
use std::{ptr, slice};

use velamen_pe::{CliFlags, FileCharacteristics, OptionalHeaderKind, PeFile};
use velamen_runtime::load::{PlaceholderSet, install};
use velamen_testkit::samples;
use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE, STATUS_ACCESS_VIOLATION};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RESERVE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READWRITE,
    PAGE_EXECUTE_WRITECOPY, PAGE_NOACCESS, PAGE_READWRITE, PAGE_WRITECOPY, VirtualQuery,
};
use windows_sys::Win32::System::ProcessStatus::{K32GetModuleInformation, MODULEINFO};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

use super::common;
use crate::loader::{self, Library};

const PAGE_SIZE: usize = 0x1000;

/// What `VirtualQuery` reports for one page, with the differences a package module keeps
/// folded away: a page Windows only reserves is committed and inaccessible, and a page of a
/// writable section is already a private copy.
fn page(address: *const u8) -> (u32, u32) {
    let mut info = MEMORY_BASIC_INFORMATION::default();
    // SAFETY: `info` is writable for the size passed.
    let written = unsafe {
        VirtualQuery(
            address.cast(),
            &raw mut info,
            size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    assert_ne!(written, 0, "VirtualQuery failed at {address:p}");
    match (info.State, info.Protect) {
        (MEM_RESERVE, _) => (MEM_COMMIT, PAGE_NOACCESS),
        (state, PAGE_WRITECOPY) => (state, PAGE_READWRITE),
        (state, PAGE_EXECUTE_WRITECOPY) => (state, PAGE_EXECUTE_READWRITE),
        (state, protection) => (state, protection),
    }
}

fn section_of(file: &PeFile<'_>, rva: u32) -> String {
    file.sections()
        .find(|section| section.contains_rva(rva))
        .map_or_else(
            || "headers or alignment".to_owned(),
            |section| String::from_utf8_lossy(section.name_bytes()).into_owned(),
        )
}

fn call(module: HMODULE, name: &CStr) {
    let address = loader::proc(module, name);
    assert!(!address.is_null(), "the export {name:?} is missing");
    // SAFETY: the fixture exports these as `extern "system" fn()` returning a small integer,
    // which is discarded.
    let function: extern "system" fn() -> u32 = unsafe { transmute(address) };
    let _ = function();
}

/// The size of the module the loader records.
fn module_size(module: HMODULE) -> u32 {
    let mut info = MODULEINFO::default();
    // SAFETY: the current process pseudo handle is always valid and needs no closing.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: `module` is loaded, and `info` is writable for the size passed.
    let read = unsafe {
        K32GetModuleInformation(
            process,
            module,
            &raw mut info,
            u32::try_from(size_of::<MODULEINFO>()).expect("a small structure"),
        )
    };
    assert_ne!(read, 0, "GetModuleInformation failed");
    info.SizeOfImage
}

/// The first `len` bytes of `module`, its headers.
fn headers(module: HMODULE, len: usize) -> Vec<u8> {
    // SAFETY: the headers of a loaded module are readable for `SizeOfHeaders` bytes.
    unsafe { slice::from_raw_parts(module.cast_const().cast::<u8>(), len) }.to_vec()
}

/// `headers` of the module `name` with the file `file`, loaded at `base`, after checking the
/// fields that differ between a load from disk and from the package, which are then cleared:
/// `ImageBase`, and the DLL flag of a managed EXE image.
fn without_load_fields(
    file: &PeFile<'_>,
    name: &str,
    mut headers: Vec<u8>,
    base: u64,
    from_disk: bool,
) -> Vec<u8> {
    let side = if from_disk {
        "from disk"
    } else {
        "from the package"
    };
    let loaded = PeFile::parse(&headers).expect("the module's headers parse");
    let offsets = *loaded.header_offsets();
    let kind = loaded.optional_header().kind;
    let image_base = loaded.optional_header().image_base;
    let characteristics = loaded.file_header().characteristics;

    let cli = file.cli_header().expect("the CLI header is readable");
    let il_only = cli.is_some_and(|cli| cli.flags.contains(CliFlags::IL_ONLY));
    // Windows leaves the ImageBase of an IL-only image as the file has it (measured on build
    // 26300); the runtime relocates one, see `managed.rs`, and records where in a field of the
    // file's width.
    let expected = match (il_only, from_disk, file.optional_header().kind) {
        (true, true, _) => file.optional_header().image_base,
        (true, false, OptionalHeaderKind::Pe32) => base & u64::from(u32::MAX),
        _ => base,
    };
    assert_eq!(
        image_base, expected,
        "{name}: ImageBase {side} at {base:#x}"
    );
    let at = offsets.image_base(kind);
    let width = if kind == OptionalHeaderKind::Pe32Plus {
        8
    } else {
        4
    };
    headers[at..at + width].fill(0);

    let exe = !file
        .file_header()
        .characteristics
        .contains(FileCharacteristics::DLL);
    if cli.is_some() && exe {
        // The loader only takes a placeholder as a DLL.
        assert_eq!(
            characteristics.contains(FileCharacteristics::DLL),
            !from_disk,
            "{name}: the DLL flag of a managed EXE image {side}"
        );
        let at = offsets.characteristics();
        let cleared = characteristics.0 & !FileCharacteristics::DLL.0;
        headers[at..at + 2].copy_from_slice(&cleared.to_le_bytes());
    }
    headers
}

/// Loads the module from disk and through a placeholder, calls the exports of each, and checks
/// that they have the same page protections, the same size and the same headers but for the
/// fields [`without_load_fields`] checks.
pub(super) fn compare(dll: &Path, name: &str, exports: &[&CStr]) {
    let bytes = fs::read(dll).expect("reading the module failed");
    let file = PeFile::parse(&bytes).expect("the module is a PE image");
    let size = usize::try_from(file.optional_header().size_of_image).expect("SizeOfImage");
    let size_of_headers =
        usize::try_from(file.optional_header().size_of_headers).expect("SizeOfHeaders");

    let disk = Library::load_searching(dll);
    install().expect("installing the NtMapViewOfSection hook failed");
    let placeholders = PlaceholderSet::new().expect("creating the placeholder directory failed");
    placeholders
        .add_bytes(Path::new(name), &bytes)
        .expect("creating the placeholder failed");
    let package = placeholders
        .load(Path::new(name))
        .expect("loading the placeholder failed");
    for export in exports {
        call(disk.0, export);
        call(package, export);
    }
    let sizes = [disk.0, package].map(module_size);
    let bases = [disk.0, package].map(|module| module as u64);
    let headers = [disk.0, package].map(|module| headers(module, size_of_headers));

    let mut differences: Vec<Difference> = Vec::new();
    for rva in (0..size).step_by(PAGE_SIZE) {
        let on_disk = page(disk.0.cast_const().cast::<u8>().wrapping_add(rva));
        let packaged = page(package.cast_const().cast::<u8>().wrapping_add(rva));
        if on_disk == packaged {
            continue;
        }
        let section = section_of(&file, u32::try_from(rva).expect("an RVA"));
        match differences.last_mut() {
            Some(last)
                if last.end == rva
                    && last.section == section
                    && (last.on_disk, last.packaged) == (on_disk, packaged) =>
            {
                last.end = rva + PAGE_SIZE;
            }
            _ => differences.push(Difference {
                start: rva,
                end: rva + PAGE_SIZE,
                section,
                on_disk,
                packaged,
            }),
        }
    }
    // SAFETY: the single reference `PlaceholderSet::load` returned.
    unsafe { FreeLibrary(package) };
    drop(disk);
    placeholders
        .remove()
        .expect("removing the placeholder directory failed");
    let report: Vec<String> = differences.iter().map(Difference::to_string).collect();
    assert!(
        report.is_empty(),
        "{name} differs from a disk load:\n{}",
        report.join("\n")
    );
    let [disk_size, package_size] = sizes;
    assert_eq!(package_size, disk_size, "{name}: the module size");
    let ([disk_headers, package_headers], [disk_base, package_base]) = (headers, bases);
    let disk_headers = without_load_fields(&file, name, disk_headers, disk_base, true);
    let package_headers = without_load_fields(&file, name, package_headers, package_base, false);
    let differing: Vec<usize> = (0..size_of_headers)
        .filter(|&at| package_headers[at] != disk_headers[at])
        .collect();
    assert!(
        differing.is_empty(),
        "{name}: the headers differ at {differing:#x?}"
    );
}

struct Difference {
    start: usize,
    end: usize,
    section: String,
    on_disk: (u32, u32),
    packaged: (u32, u32),
}

impl fmt::Display for Difference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:#07x}..{:#07x} ({}): (state, protection) {:x?} on disk, {:x?} from the package",
            self.start, self.end, self.section, self.on_disk, self.packaged
        )
    }
}

pub(super) fn child(case: &str, dll: &Path, placeholders: &PlaceholderSet) {
    let module = match case {
        "compare" => {
            compare(dll, "sections.dll", &[c"delayed", c"answer"]);
            return;
        }
        "write_disk" => loader::load_searching(dll).expect("loading the module from disk failed"),
        "write_package" => {
            placeholders
                .add(Path::new("sections.dll"), dll)
                .expect("creating the placeholder failed");
            placeholders
                .load(Path::new("sections.dll"))
                .expect("loading the placeholder failed")
        }
        other => panic!("unknown protection case {other}"),
    };
    let code = loader::proc(module, c"answer").cast::<u8>().cast_mut();
    assert!(!code.is_null(), "the export answer is missing");
    // SAFETY: the export's code is readable.
    let byte = unsafe { ptr::read_volatile(code) };
    // SAFETY: deliberately writes the byte back to code that is executable but not writable,
    // which must fault.
    unsafe { ptr::write_volatile(code, byte) };
    eprintln!("writing to the code of the {case} module did not fault");
    std::process::exit(99);
}

#[test]
fn a_package_module_has_the_page_protections_of_a_disk_load() {
    let (_scratch, dll) = common::sections_dll();
    {
        let _lock = super::load_lock();
        compare(&dll, "sections.dll", &[c"delayed", c"answer"]);
    }
    super::cfg_child("protection_compare", &dll, None).run();
}

#[test]
fn writing_to_the_code_of_a_package_module_faults() {
    let (_scratch, dll) = common::sections_dll();
    for case in ["protection_write_disk", "protection_write_package"] {
        let output = super::cfg_child(case, &dll, None).output();
        assert_eq!(
            output.status.code().map(i32::cast_unsigned),
            Some(STATUS_ACCESS_VIOLATION.cast_unsigned()),
            "{case} must fault\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
#[ignore = "needs the built x64 Avalonia sample: cargo xtask samples build --arch x64 --sample avalonia --dotnet 10"]
fn managed_images_have_the_page_protections_of_a_disk_load() {
    let _lock = super::load_lock();
    for name in [
        // PE32 IL-only, which a 64-bit process admits as AnyCPU.
        "Avalonia.Base.dll",
        // PE32+ IL-only.
        "AvaloniaProbe.dll",
        // ReadyToRun.
        "System.Collections.dll",
    ] {
        let dll = samples::require(format!("x64/avalonia/net10.0/multifile-scd/{name}"));
        compare(&dll, name, &[]);
    }
}

#[test]
#[ignore = "needs the built x64 interop sample: cargo xtask samples build --arch x64 --sample interop --dotnet 10"]
fn a_mixed_mode_image_has_the_page_protections_of_a_disk_load() {
    let directory = samples::require("x64/interop/net10.0/multifile-scd");
    let _lock = super::load_lock();
    // A placeholder of a managed image is loaded without searching its directory, so its
    // native dependencies come from disk first.
    let _dependencies: Vec<_> = [
        "vcruntime140.dll",
        "vcruntime140_1.dll",
        "msvcp140.dll",
        "Ijwhost.dll",
    ]
    .into_iter()
    .map(|name| Library::load_searching(directory.join(name)))
    .collect();
    compare(&directory.join("Bridge.dll"), "Bridge.dll", &[]);
}
