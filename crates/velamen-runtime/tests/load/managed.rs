use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

use velamen_pe::{
    CliFlags, FileCharacteristics, Machine, OptionalHeaderKind, PeFile, RelocationKind,
};
use velamen_runtime::load::{PlaceholderSet, install};
use velamen_testkit::samples;
use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE};

use super::common;
use crate::loader;

fn sample(name: &str) -> Vec<u8> {
    samples::read(format!("x64/avalonia/net10.0/multifile-scd/{name}"))
}

#[test]
#[ignore = "needs the built x64 Avalonia sample: cargo xtask samples build --arch x64 --sample avalonia --dotnet 10"]
fn a_pe32_il_only_assembly_loads() {
    let bytes = sample("Avalonia.Base.dll");
    let real = PeFile::parse(&bytes).expect("Avalonia.Base.dll is a PE image");
    let _lock = super::load_lock();
    install().expect("installing the NtMapViewOfSection hook failed");
    let placeholders = PlaceholderSet::new().expect("creating the placeholder directory failed");
    let placeholder = placeholders
        .add_bytes(Path::new("Avalonia.Base.dll"), &bytes)
        .expect("creating the PE32 placeholder failed");
    common::check_placeholder_shape(&placeholder, &real, Machine::I386, OptionalHeaderKind::Pe32);
    // A PE32 placeholder needs an IL-only CLI header for the 64-bit loader to admit it.
    let placeholder_bytes = fs::read(&placeholder).expect("reading the placeholder failed");
    let placeholder_file = PeFile::parse(&placeholder_bytes).expect("the placeholder parses");
    let cli = placeholder_file
        .cli_header()
        .expect("the placeholder CLI header is malformed")
        .expect("the PE32 placeholder has no CLI header");
    assert!(cli.flags.contains(CliFlags::IL_ONLY));

    let module = placeholders
        .load(Path::new("Avalonia.Base.dll"))
        .expect("loading the PE32 placeholder failed");
    assert!(loader::proc(module, c"NoSuchExport").is_null());
    // SAFETY: `module` is the single load reference returned by `PlaceholderSet::load`.
    unsafe { FreeLibrary(module) };
    placeholders
        .remove()
        .expect("removing the placeholder directory failed");
}

#[test]
#[ignore = "needs the built x64 Avalonia sample: cargo xtask samples build --arch x64 --sample avalonia --dotnet 10"]
fn a_pe32_image_with_the_32bit_machine_flag_loads() {
    let bytes = sample("System.Runtime.dll");
    let real = PeFile::parse(&bytes).expect("System.Runtime.dll is a PE image");
    assert!(
        real.file_header()
            .characteristics
            .contains(FileCharacteristics::MACHINE_32BIT),
        "the fixture must carry the 32BIT_MACHINE flag"
    );
    let _lock = super::load_lock();
    install().expect("installing the NtMapViewOfSection hook failed");
    let placeholders = PlaceholderSet::new().expect("creating the placeholder directory failed");
    placeholders
        .add_bytes(Path::new("System.Runtime.dll"), &bytes)
        .expect("creating the 32BIT-MACHINE placeholder failed");
    let module = placeholders
        .load(Path::new("System.Runtime.dll"))
        .expect("loading the 32BIT-MACHINE placeholder failed");
    // SAFETY: `module` is the single load reference returned by `PlaceholderSet::load`.
    unsafe { FreeLibrary(module) };
    placeholders
        .remove()
        .expect("removing the placeholder directory failed");
}

#[test]
#[ignore = "needs the built x64 Avalonia sample: cargo xtask samples build --arch x64 --sample avalonia --dotnet 10"]
fn a_pe32_plus_r2r_assembly_loads() {
    let bytes = sample("System.Collections.dll");
    let real = PeFile::parse(&bytes).expect("System.Collections.dll is a PE image");
    let _lock = super::load_lock();
    install().expect("installing the NtMapViewOfSection hook failed");
    let placeholders = PlaceholderSet::new().expect("creating the placeholder directory failed");
    let placeholder = placeholders
        .add_bytes(Path::new("System.Collections.dll"), &bytes)
        .expect("creating the R2R placeholder failed");
    common::check_placeholder_shape(
        &placeholder,
        &real,
        Machine::AMD64,
        OptionalHeaderKind::Pe32Plus,
    );
    let module = placeholders
        .load(Path::new("System.Collections.dll"))
        .expect("loading the R2R placeholder failed");
    // SAFETY: `module` is the single load reference returned by `PlaceholderSet::load`.
    unsafe { FreeLibrary(module) };
    placeholders
        .remove()
        .expect("removing the placeholder directory failed");
}

#[test]
#[ignore = "needs the built x64 Avalonia sample: cargo xtask samples build --arch x64 --sample avalonia --dotnet 10"]
fn corelib_loads_through_a_placeholder() {
    let bytes = sample("System.Private.CoreLib.dll");
    let real = PeFile::parse(&bytes).expect("System.Private.CoreLib.dll is a PE image");
    let _lock = super::load_lock();
    install().expect("installing the NtMapViewOfSection hook failed");
    let placeholders = PlaceholderSet::new().expect("creating the placeholder directory failed");
    let placeholder = placeholders
        .add_bytes(Path::new("System.Private.CoreLib.dll"), &bytes)
        .expect("creating the CoreLib placeholder failed");
    common::check_placeholder_shape(
        &placeholder,
        &real,
        Machine::AMD64,
        OptionalHeaderKind::Pe32Plus,
    );
    let module = placeholders
        .load(Path::new("System.Private.CoreLib.dll"))
        .expect("loading the CoreLib placeholder failed");
    // SAFETY: `module` is the single load reference returned by `PlaceholderSet::load`.
    unsafe { FreeLibrary(module) };
    placeholders
        .remove()
        .expect("removing the placeholder directory failed");
}

#[test]
#[ignore = "needs the built x64 Avalonia sample: cargo xtask samples build --arch x64 --sample avalonia --dotnet 10"]
#[expect(
    clippy::cast_ptr_alignment,
    reason = "the read uses read_unaligned, which accepts an unaligned pointer"
)]
fn two_pe32_images_with_the_same_preferred_base_are_relocated() {
    const PREFERRED: usize = 0x1000_0000;
    let base_bytes = sample("Avalonia.Base.dll");
    let controls_bytes = sample("Avalonia.Controls.dll");
    let base_real = PeFile::parse(&base_bytes).expect("Avalonia.Base.dll is a PE image");
    let controls_real =
        PeFile::parse(&controls_bytes).expect("Avalonia.Controls.dll is a PE image");
    assert_eq!(
        base_real.optional_header().image_base,
        controls_real.optional_header().image_base,
        "the fixtures must share a preferred base"
    );

    let _lock = super::load_lock();
    install().expect("installing the NtMapViewOfSection hook failed");
    let placeholders = PlaceholderSet::new().expect("creating the placeholder directory failed");
    placeholders
        .add_bytes(Path::new("Avalonia.Base.dll"), &base_bytes)
        .expect("creating the first placeholder failed");
    placeholders
        .add_bytes(Path::new("Avalonia.Controls.dll"), &controls_bytes)
        .expect("creating the second placeholder failed");

    let Some(reservation) = common::reserve(PREFERRED) else {
        eprintln!("skipping the PE32 relocation test: the preferred base is unavailable");
        placeholders
            .remove()
            .expect("removing the placeholder directory failed");
        return;
    };

    let first = placeholders
        .load(Path::new("Avalonia.Controls.dll"))
        .expect("loading the first PE32 placeholder failed");
    let second = placeholders
        .load(Path::new("Avalonia.Base.dll"))
        .expect("loading the second PE32 placeholder failed");
    assert_ne!(first as usize, PREFERRED);
    assert_ne!(second as usize, PREFERRED);
    for (handle, bytes, real) in [
        (first, &controls_bytes, &controls_real),
        (second, &base_bytes, &base_real),
    ] {
        let relocation = real
            .base_relocations()
            .expect("the relocations are readable")
            .map(|relocation| relocation.expect("a relocation descriptor"))
            .find(|relocation| relocation.kind == RelocationKind::HIGHLOW)
            .expect("the PE32 image has a HIGHLOW relocation");
        let offset = real
            .rva_to_offset(relocation.rva)
            .expect("the relocation is file-backed");
        let original = u32::from_le_bytes(*bytes[offset..].first_chunk().expect("four bytes"));
        let slot = (handle as *const u8)
            .wrapping_add(usize::try_from(relocation.rva).expect("an RVA"))
            .cast::<u32>();
        // SAFETY: the relocation lies inside the loaded image and the handle is live until
        // both references are released below.
        let actual = unsafe { ptr::read_unaligned(slot) };
        // A HIGHLOW fixup adds the low 32 bits of the delta.
        let delta = (handle as u64).wrapping_sub(real.optional_header().image_base);
        let delta = u32::try_from(delta & u64::from(u32::MAX)).unwrap();
        assert_eq!(
            actual,
            original.wrapping_add(delta),
            "the HIGHLOW relocation was not applied at the foreign base"
        );
    }

    for handle in [first, second] {
        // SAFETY: each handle is one load reference returned by `PlaceholderSet::load`.
        unsafe { FreeLibrary(handle) };
    }
    drop(reservation);
    placeholders
        .remove()
        .expect("removing the placeholder directory failed");
}

#[test]
#[ignore = "needs the built x64 Avalonia sample: cargo xtask samples build --arch x64 --sample avalonia --dotnet 10"]
fn a_managed_placeholder_reports_its_path_on_disk() {
    let bytes = sample("Avalonia.Base.dll");
    let _lock = super::load_lock();
    install().expect("installing the NtMapViewOfSection hook failed");
    let placeholders = PlaceholderSet::new().expect("creating the placeholder directory failed");
    let placeholder = placeholders
        .add_bytes(Path::new("sub\\Avalonia.Base.dll"), &bytes)
        .expect("creating the placeholder failed");
    let module: HMODULE = placeholders
        .load(Path::new("sub\\Avalonia.Base.dll"))
        .expect("loading the placeholder failed");
    let loaded: Vec<u16> = loader::module_path(module)
        .as_os_str()
        .encode_wide()
        .collect();
    let expected: Vec<u16> = placeholder.as_os_str().encode_wide().collect();
    assert!(
        velamen_path::eq_ignore_case(&loaded, &expected),
        "GetModuleFileNameW returned {}, not {}",
        String::from_utf16_lossy(&loaded),
        placeholder.display()
    );
    // SAFETY: `module` is the single load reference returned by `PlaceholderSet::load`.
    unsafe { FreeLibrary(module) };
    placeholders
        .remove()
        .expect("removing the placeholder directory failed");
}
