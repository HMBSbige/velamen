//! A product whose own image and a DLL beside it on disk are language-neutral, with their
//! satellites only in the package, against the same deployment on disk. Windows loads both
//! images from disk, so only where they are deployed makes them package files' neighbours:
//! their resources and version information must come from those satellites.

use std::env;
use std::fs;
use std::path::Path;
use std::ptr;

use velamen_pe::{DataDirectory, DirectoryIndex, PeFile, SectionCharacteristics, SectionHeader};
use velamen_testkit::child::Child;
use velamen_testkit::pe::n32;
use velamen_testkit::pe::resources::lay_out;
use velamen_testkit::{Scratch, wide_z, write};
use windows_sys::Win32::Foundation::GENERIC_READ;
use windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;

use crate::common::{assert_same_lines, marked_lines};
use crate::loader::{load, module_file_name, module_handle};
use crate::mui::{
    language_id, lookups, main_file, main_resources, neutral, transcript, valid_satellite,
};
use crate::product::{product, start};
use crate::version_info::{describe, describe_by_handle, resource_tree, ui_languages};

/// Which deployment a child runs in: `disk` or `product`; the driver has none.
const ROLE: &str = "VELAMEN_TEST_MUI_MAIN";
const MARK: &str = "mui-main ";

pub(crate) fn main_image_like_disk() {
    match env::var(ROLE).as_deref() {
        Ok("disk") => report(),
        Ok("product") => {
            assert_eq!(start(), 0);
            report();
        }
        _ => drive(),
    }
}

fn report() {
    let first = language_id(&ui_languages()[0]);
    // SAFETY: a null name asks for the main image.
    let main = unsafe { GetModuleHandleW(ptr::null()) };
    let dll = load(&wide_z("main.dll"));
    assert_eq!(
        Path::new(&module_file_name(dll)).parent(),
        env::current_exe().unwrap().parent(),
        "main.dll is not the one beside the image"
    );
    for (label, module) in [("NULL", ptr::null_mut()), ("main", main), ("main.dll", dll)] {
        for line in transcript(module, first)
            .into_iter()
            .chain(lookups(module, first))
        {
            println!("{MARK}{label}: {line}");
        }
    }
    assert_eq!(module_handle("main.dll"), dll);
    let image = env::current_exe().unwrap();
    let beside = image.with_file_name("main.dll");
    for (label, name) in [
        ("image", image.to_str().unwrap()),
        ("image by name", "app.exe"),
        ("main.dll", beside.to_str().unwrap()),
        ("main.dll by name", "main.dll"),
    ] {
        for flags in [None, Some(0), Some(1), Some(2), Some(3)] {
            let found = describe(name, flags);
            println!("{MARK}version {label} {flags:?}: {found}");
        }
    }
    for (label, path) in [("image", &image), ("main.dll", &beside)] {
        let path = path.to_str().unwrap();
        for flags in 0..4 {
            let found = describe_by_handle(path, GENERIC_READ, flags);
            println!("{MARK}version {label} by handle {flags}: {found}");
        }
        let found = describe_by_handle(path, FILE_READ_ATTRIBUTES, 3);
        println!("{MARK}version {label} by handle without read access: {found}");
    }
}

fn drive() {
    let first = ui_languages().swap_remove(0);
    let scratch = Scratch::new("mui-main");
    let image = with_resources(fs::read(env::current_exe().unwrap()).unwrap());
    let satellites = [
        (format!("{first}/app.exe.mui"), valid_satellite(&first)),
        (format!("{first}/main.dll.mui"), valid_satellite(&first)),
    ];
    let dll = main_file(Some(&neutral()));

    let disk = scratch.path("disk");
    write(&disk.join("app.exe"), &image);
    write(&disk.join("main.dll"), &dll);
    for (path, bytes) in &satellites {
        write(&disk.join(path), bytes);
    }
    let on_disk = report_of(&disk.join("app.exe"), "disk");
    // The satellites of both files serve a lookup without a language and their version.
    let line = format!("{MARK}NULL: RT_STRING None: ");
    let served = on_disk.iter().find(|found| found.starts_with(&line));
    assert!(
        served.is_some_and(|served| served.ends_with(&format!("\"{first} 0\""))),
        "{on_disk:#?}"
    );
    for label in ["image", "main.dll by name"] {
        let line = format!("{MARK}version {label} None: ");
        let found = on_disk.iter().find(|found| found.starts_with(&line));
        assert!(
            found.is_some_and(|found| found.ends_with(&format!("Some(\"{first} version\")"))),
            "{on_disk:#?}"
        );
    }
    for label in ["image", "main.dll"] {
        let line = format!("{MARK}version {label} by handle 1: ");
        let found = on_disk.iter().find(|found| found.starts_with(&line));
        let localized = format!("Some(\"{first} version\"), position Some(7)");
        assert!(
            found.is_some_and(|found| found.ends_with(&localized)),
            "{on_disk:#?}"
        );
    }

    let product = product(&scratch, &image, &satellites);
    write(&product.with_file_name("main.dll"), &dll);
    assert_same_lines(&report_of(&product, "product"), &on_disk, "main image");
}

fn report_of(exe: &Path, role: &str) -> Vec<String> {
    let mut child = Child::of(exe, "mui_main").env(ROLE, role);
    child.command().current_dir(exe.parent().unwrap());
    marked_lines(child, MARK)
}

/// `image` with the resources of a language-neutral file in a section of their own.
fn with_resources(mut image: Vec<u8>) -> Vec<u8> {
    let pe = PeFile::parse(&image).unwrap();
    assert!(
        pe.directory(DirectoryIndex::Resource)
            .is_none_or(|resources| resources.size == 0)
    );
    let offsets = *pe.header_offsets();
    let optional = pe.optional_header();
    let (alignment, file_alignment) = (optional.section_alignment, optional.file_alignment);
    let rva = optional.size_of_image.next_multiple_of(alignment);
    let count = pe.file_header().number_of_sections;
    let slot = offsets.section_header(count);
    assert!(slot + SectionHeader::SIZE <= usize::try_from(optional.size_of_headers).unwrap());
    assert!(pe.overlay().is_none());

    let mut data = lay_out(&resource_tree(main_resources(Some(&neutral()))), rva)
        .bytes
        .0;
    let len = n32(data.len());
    data.resize(data.len().next_multiple_of(file_alignment as usize), 0);
    let offset = image.len().next_multiple_of(file_alignment as usize);
    let header = SectionHeader {
        name: *b".rsrc\0\0\0",
        virtual_size: len,
        virtual_address: rva,
        size_of_raw_data: n32(data.len()),
        pointer_to_raw_data: n32(offset),
        pointer_to_relocations: 0,
        pointer_to_linenumbers: 0,
        number_of_relocations: 0,
        number_of_linenumbers: 0,
        characteristics: SectionCharacteristics(
            SectionCharacteristics::INITIALIZED_DATA.0 | SectionCharacteristics::READ.0,
        ),
    };
    image[slot..slot + SectionHeader::SIZE].copy_from_slice(&header.encode());
    let mut put = |at: usize, bytes: &[u8]| image[at..at + bytes.len()].copy_from_slice(bytes);
    put(offsets.number_of_sections(), &(count + 1).to_le_bytes());
    put(
        offsets.size_of_image(),
        &(rva + len).next_multiple_of(alignment).to_le_bytes(),
    );
    let directory = DataDirectory {
        virtual_address: rva,
        size: len,
    };
    put(
        offsets.data_directory(DirectoryIndex::Resource),
        &directory.encode(),
    );
    image.resize(offset, 0);
    image.extend(data);
    image
}
