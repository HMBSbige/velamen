//! Modules whose sections are aligned below a page load through placeholders as from disk.
//! Windows maps such an image from its file as it is, in one copy-on-write block, and refuses
//! one whose section is larger than its raw data (measured on build 26300).

use std::fs;
use std::path::Path;
use std::slice;

use velamen_pe::{
    DirectoryIndex, DllCharacteristics, FileCharacteristics, OptionalHeaderKind, PeFile,
    RelocationKind,
};
use velamen_runtime::load::{PlaceholderSet, install};
use velamen_testkit::{Scratch, samples};
use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE};

use super::{common, protection};
use crate::loader::Library;

const PAGE_SIZE: usize = 0x1000;

/// Loads `bytes` through a placeholder for `name` in `placeholders`.
fn load_package(placeholders: &PlaceholderSet, name: &str, bytes: &[u8]) -> HMODULE {
    install().expect("installing the NtMapViewOfSection hook failed");
    placeholders
        .add_bytes(Path::new(name), bytes)
        .expect("creating the placeholder failed");
    placeholders
        .load(Path::new(name))
        .expect("loading the placeholder failed")
}

/// From the smallest alignment `link.exe` accepts for a DLL with the static CRT, whose objects
/// ask for 128 bytes, to the largest below a page, and DLLs without a CRT, smaller than a page,
/// one of them smaller than the 1 KiB of headers of a placeholder of a page-aligned image.
#[test]
fn modules_aligned_below_a_page_have_the_pages_size_and_headers_of_a_disk_load() {
    let built: Vec<_> = [128, 512, 2048]
        .into_iter()
        .map(common::aligned_dll)
        .chain([
            common::tiny_dll("tiny", &["/ALIGN:512"]),
            common::tiny_dll("tiny16", &["/ALIGN:16"]),
        ])
        .collect();
    let _lock = super::load_lock();
    for (_scratch, dll) in &built {
        let name = dll
            .file_name()
            .and_then(|name| name.to_str())
            .expect("a name");
        protection::compare(dll, name, &[c"answer"]);
    }
}

/// Bytes no section holds and those past `SizeOfImage` to the end of the last page come from
/// the file too.
#[test]
fn every_byte_of_the_file_is_mapped_as_from_disk() {
    let (scratch, dll) = common::tiny_dll("tiny", &["/ALIGN:512"]);
    let mut bytes = fs::read(&dll).expect("reading the module failed");
    let file = PeFile::parse(&bytes).expect("the module is a PE image");
    let size = usize::try_from(file.optional_header().size_of_image).unwrap();
    let end = size.next_multiple_of(PAGE_SIZE);
    let code = file.sections().next().expect("a section");
    let padding = code.pointer_to_raw_data + code.virtual_size
        ..code.pointer_to_raw_data + code.size_of_raw_data;
    let padding = usize::try_from(padding.start).unwrap()..usize::try_from(padding.end).unwrap();
    let image_base = file
        .header_offsets()
        .image_base(OptionalHeaderKind::Pe32Plus);
    let slots: Vec<usize> = file
        .base_relocations()
        .expect("the relocations are readable")
        .map(|relocation| relocation.expect("a relocation"))
        .filter(|relocation| relocation.kind == RelocationKind::DIR64)
        .map(|relocation| usize::try_from(relocation.rva).unwrap())
        .collect();
    assert!(
        !padding.is_empty() && !slots.is_empty() && bytes.len() == size && size < end,
        "the fixture has code padding, a relocation and room after SizeOfImage"
    );
    bytes[padding.clone()].fill(0xCC);
    bytes.resize(end, 0x5A);
    let marked = scratch.write("marked.dll", &bytes);

    let _lock = super::load_lock();
    let disk = Library::load_searching(&marked);
    let placeholders = PlaceholderSet::new().expect("creating the placeholder directory failed");
    let package = load_package(&placeholders, "marked.dll", &bytes);
    // Without where Windows put the module, which the relocated slots and `ImageBase` hold.
    let mapped = |module: HMODULE| {
        // SAFETY: Windows maps the module to the end of its last page.
        let mapped = unsafe { slice::from_raw_parts(module.cast_const().cast::<u8>(), end) };
        let mut mapped = mapped.to_vec();
        mapped[image_base..image_base + 8].fill(0);
        for &slot in &slots {
            let value = u64::from_le_bytes(mapped[slot..slot + 8].try_into().unwrap());
            let rva = value.wrapping_sub(module as u64);
            mapped[slot..slot + 8].copy_from_slice(&rva.to_le_bytes());
        }
        mapped
    };
    let (on_disk, packaged) = (mapped(disk.0), mapped(package));
    // SAFETY: the single reference `PlaceholderSet::load` returned.
    unsafe { FreeLibrary(package) };
    drop(disk);
    placeholders
        .remove()
        .expect("removing the placeholder directory failed");
    assert_eq!(
        [on_disk[padding.start], on_disk[size]],
        [0xCC, 0x5A],
        "Windows maps the padding and the bytes past SizeOfImage"
    );
    let differing: Vec<usize> = (0..end).filter(|&at| packaged[at] != on_disk[at]).collect();
    assert!(
        differing.is_empty(),
        "the module differs from a disk load at {differing:#x?}"
    );
}

/// Windows relocates a module whose preferred base is taken itself, whatever its size.
#[test]
fn a_module_smaller_than_a_page_moves_as_from_disk() {
    let (_scratch, dll) = common::tiny_dll("tiny", &["/ALIGN:512"]);
    let bytes = fs::read(&dll).expect("reading the module failed");
    let header = *PeFile::parse(&bytes)
        .expect("the module is a PE image")
        .optional_header();
    assert!(usize::try_from(header.size_of_image).unwrap() < PAGE_SIZE);
    let _lock = super::load_lock();
    // `None` where something else holds the base already.
    let _reservation = common::reserve(usize::try_from(header.image_base).unwrap());
    let disk = Library::load_searching(&dll);
    let placeholders = PlaceholderSet::new().expect("creating the placeholder directory failed");
    let package = load_package(&placeholders, "tiny.dll", &bytes);
    for module in [disk.0, package] {
        assert_ne!(module as u64, header.image_base);
        assert_eq!(common::call0(module, c"answer"), 42);
    }
    // SAFETY: the single reference `PlaceholderSet::load` returned.
    unsafe { FreeLibrary(package) };
    drop(disk);
    placeholders
        .remove()
        .expect("removing the placeholder directory failed");
}

/// Modules that end less than the 144 bytes of a placeholder section after the headers of their
/// placeholder: what `rust-lld` links of an entry alone with its sections aligned to 4 to 32
/// bytes. Windows maps a placeholder aligned below a page to the end of its page, past
/// `SizeOfImage`, and moves it where it moves the module (measured on build 26300).
#[test]
fn modules_smaller_than_a_placeholder_section_load_as_from_disk() {
    let built = [4, 8, 16, 32]
        .map(|alignment| common::entry_only_dll(&format!("entry{alignment}"), alignment));
    let _lock = super::load_lock();
    for (_scratch, dll) in &built {
        let name = dll
            .file_name()
            .and_then(|name| name.to_str())
            .expect("a name");
        let bytes = fs::read(dll).expect("reading the module failed");
        let file = PeFile::parse(&bytes).expect("the module is a PE image");
        let header = *file.optional_header();
        // The headers of a placeholder below a page: a DOS header, the NT headers and one section
        // header.
        let headers = 0x40 + 0x18 + u32::from(file.file_header().size_of_optional_header) + 0x28;
        let section = headers.next_multiple_of(header.file_alignment);
        assert!(
            header.size_of_image < section + 0x90,
            "{name} has {:#x} bytes",
            header.size_of_image
        );

        let disk = Library::load_searching(dll);
        let from_disk = disk.0 as u64 == header.image_base;
        drop(disk);
        install().expect("installing the NtMapViewOfSection hook failed");
        let placeholders =
            PlaceholderSet::new().expect("creating the placeholder directory failed");
        let packaged = placeholders
            .add_bytes(Path::new(name), &bytes)
            .map_err(|error| error.to_string())
            .and_then(|_| {
                placeholders
                    .load(Path::new(name))
                    .map_err(|error| error.to_string())
            })
            .map(|package| {
                // SAFETY: the single reference `PlaceholderSet::load` returned.
                unsafe { FreeLibrary(package) };
                package as u64 == header.image_base
            });
        placeholders
            .remove()
            .expect("removing the placeholder directory failed");
        assert_eq!(
            packaged,
            Ok(from_disk),
            "{name} from the package, at its preferred base as from disk"
        );
        protection::compare(dll, name, &[]);
    }
}

/// `image` with its relocations stripped as `/FIXED` strips them, but still asking for ASLR,
/// which `link.exe` and `rust-lld` refuse to link with `/FIXED`.
fn stripped(image: &[u8]) -> Vec<u8> {
    let offsets = *PeFile::parse(image).expect("a PE image").header_offsets();
    let mut stripped = image.to_vec();
    let at = offsets.characteristics();
    let characteristics = u16::from_le_bytes([stripped[at], stripped[at + 1]]);
    stripped[at..at + 2]
        .copy_from_slice(&(characteristics | FileCharacteristics::RELOCS_STRIPPED.0).to_le_bytes());
    let relocations = offsets.data_directory(DirectoryIndex::BaseReloc);
    stripped[relocations..relocations + 8].fill(0);
    stripped
}

/// Windows maps an image whose relocations are stripped at its preferred base even where it asks
/// for ASLR, whatever its alignment (measured on build 26300). The one of a single section is
/// two blocks of 512 bytes, its headers and its section, which is all a placeholder has too.
#[test]
fn a_module_whose_relocations_are_stripped_loads_at_its_preferred_base_as_from_disk() {
    let fixed = [
        ("fixed64", &["/ALIGN:64", "/FIXED"][..]),
        (
            "single512",
            &["/ALIGN:512", "/MERGE:.rdata=.text", "/FIXED"],
        ),
    ]
    .map(|(name, link_args)| {
        let (scratch, dll) = common::tiny_dll(name, link_args);
        let image = fs::read(dll).unwrap();
        (scratch, format!("{name}.dll"), image)
    });
    assert_eq!(
        PeFile::parse(&fixed[1].2)
            .unwrap()
            .optional_header()
            .size_of_image,
        0x400
    );
    let dynamic = [32, 64, 4096].map(|alignment| {
        let (scratch, dll) = common::tiny_dll(
            &format!("tiny{alignment}"),
            &[&format!("/ALIGN:{alignment}")],
        );
        let image = stripped(&fs::read(dll).unwrap());
        scratch.write(format!("stripped{alignment}.dll"), &image);
        (scratch, format!("stripped{alignment}.dll"), image)
    });
    let images = fixed
        .into_iter()
        .chain(dynamic)
        .map(|(scratch, name, image)| {
            let file = PeFile::parse(&image).expect("the module is a PE image");
            assert!(
                file.file_header()
                    .characteristics
                    .contains(FileCharacteristics::RELOCS_STRIPPED)
                    && file.base_relocations().unwrap().next().is_none(),
                "{name} has relocations"
            );
            let asks_for_aslr = file
                .optional_header()
                .dll_characteristics
                .contains(DllCharacteristics::DYNAMIC_BASE);
            assert_eq!(asks_for_aslr, name.starts_with("stripped"), "{name}");
            let preferred = file.optional_header().image_base;
            (scratch, name, image, preferred)
        })
        .collect::<Vec<_>>();

    let _lock = super::load_lock();
    for (scratch, name, _, preferred) in &images {
        // Unloaded at the end of the iteration, which frees the preferred base again.
        let disk = Library::load_searching(scratch.path(name));
        assert_eq!(disk.0 as u64, *preferred, "{name} from disk");
        assert_eq!(common::call0(disk.0, c"answer"), 42);
    }
    install().expect("installing the NtMapViewOfSection hook failed");
    let placeholders = PlaceholderSet::new().expect("creating the placeholder directory failed");
    let packaged: Vec<_> = images
        .iter()
        .map(|(_, name, image, _)| {
            let loaded = placeholders
                .add_bytes(Path::new(name), image)
                .map_err(|error| error.to_string())
                .and_then(|_| {
                    placeholders
                        .load(Path::new(name))
                        .map_err(|error| error.to_string())
                })
                .map(|package| {
                    let answer = common::call0(package, c"answer");
                    // SAFETY: the single reference `PlaceholderSet::load` returned.
                    unsafe { FreeLibrary(package) };
                    (format!("{package:p}"), answer)
                });
            (name.as_str(), loaded)
        })
        .collect();
    placeholders
        .remove()
        .expect("removing the placeholder directory failed");
    let at_preferred: Vec<_> = images
        .iter()
        .map(|(_, name, _, preferred)| (name.as_str(), Ok((format!("{preferred:#x}"), 42))))
        .collect();
    assert_eq!(packaged, at_preferred, "the modules from the package");
}

/// `image` with its sections aligned to `alignment`, below a page: each section's raw data at
/// its address and at least as large as the section, as Windows requires of such an image.
fn aligned_below_a_page(image: &[u8], alignment: u32) -> Vec<u8> {
    let file = PeFile::parse(image).expect("a PE image");
    let offsets = *file.header_offsets();
    let headers = usize::try_from(file.optional_header().size_of_headers).unwrap();
    let mut aligned = image[..headers].to_vec();
    for (index, section) in file.sections().enumerate() {
        let start = usize::try_from(section.virtual_address).unwrap();
        let size = section
            .virtual_extent()
            .max(section.size_of_raw_data)
            .next_multiple_of(alignment);
        let raw = usize::try_from(section.pointer_to_raw_data).unwrap();
        let len = usize::try_from(section.size_of_raw_data.min(size)).unwrap();
        aligned.resize(start + usize::try_from(size).unwrap(), 0);
        aligned[start..start + len].copy_from_slice(&image[raw..raw + len]);
        let header = offsets.section_header(u16::try_from(index).unwrap());
        aligned[header + 16..header + 20].copy_from_slice(&size.to_le_bytes());
        aligned[header + 20..header + 24].copy_from_slice(&section.virtual_address.to_le_bytes());
    }
    let alignments = offsets.optional_header + 32;
    for at in [alignments, alignments + 4] {
        aligned[at..at + 4].copy_from_slice(&alignment.to_le_bytes());
    }
    // The certificates are no longer where the table says.
    let security = offsets.data_directory(DirectoryIndex::Security);
    aligned[security..security + 8].fill(0);
    aligned
}

/// They have the pages, size and headers of a disk load but for the `ImageBase` and the DLL flag
/// [`protection::compare`] checks apart, as page-aligned ones. Neither the C# compiler of the
/// .NET 11 SDK nor the C# compiler and `ilasm` of .NET Framework 4 align sections below 8 KiB, so
/// the assemblies are laid out again.
#[test]
#[ignore = "needs the built x64 Avalonia sample: cargo xtask samples build --arch x64 --sample avalonia --dotnet 10"]
fn il_only_assemblies_aligned_below_a_page_differ_from_a_disk_load_where_page_aligned_ones_do() {
    let scratch = Scratch::new("load-aligned-managed");
    let _lock = super::load_lock();
    // PE32, which a 64-bit process admits as AnyCPU, and PE32+.
    for name in ["Avalonia.Base.dll", "AvaloniaProbe.dll"] {
        let image = samples::read(format!("x64/avalonia/net10.0/multifile-scd/{name}"));
        let dll = scratch.write(name, &aligned_below_a_page(&image, 0x200));
        protection::compare(&dll, name, &[]);
    }
}
