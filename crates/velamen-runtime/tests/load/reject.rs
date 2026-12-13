use std::path::Path;

use velamen_pe::{DirectoryIndex, ErrorKind, PeFile};
use velamen_runtime::load::{FillError, MapError, PlaceholderError, PlaceholderSet, install};

#[test]
fn installation_either_succeeds_or_names_the_unsupported_stub() {
    let _lock = super::load_lock();
    match install() {
        Ok(()) => install().expect("a repeated installation must succeed"),
        Err(MapError::UnsupportedPrologue { address }) => {
            eprintln!("ntdll!NtMapViewOfSection at {address:#x} has an unsupported stub");
        }
        Err(error) => panic!("installing the hook failed for an unexpected reason: {error}"),
    }
}

#[test]
fn an_executable_is_not_accepted_as_a_package_module() {
    let _lock = super::load_lock();
    let placeholders = PlaceholderSet::new().expect("creating the placeholder directory failed");
    let exe = std::env::current_exe().expect("the test executable has no path");
    let error = placeholders
        .add(Path::new("not-a-dll.dll"), &exe)
        .expect_err("an EXE must be rejected");
    assert!(matches!(error, PlaceholderError::Image(_)), "{error}");
    placeholders
        .remove()
        .expect("removing the placeholder directory failed");
}

#[test]
fn a_fixup_inside_the_relocation_table_is_rejected() {
    let _lock = super::load_lock();
    let system = std::env::var_os("SystemRoot").expect("SystemRoot is set");
    let mut bytes = std::fs::read(Path::new(&system).join("System32").join("version.dll"))
        .expect("reading version.dll failed");
    // Point the first fixup of the first block at the table's own first bytes.
    let (table, at) = {
        let pe = PeFile::parse(&bytes).expect("version.dll is a PE image");
        let table = pe
            .directory(DirectoryIndex::BaseReloc)
            .expect("version.dll has relocations")
            .virtual_address;
        let section = pe
            .sections()
            .find(|section| {
                (section.virtual_address..section.virtual_address + section.size_of_raw_data)
                    .contains(&table)
            })
            .expect("the relocation table is in a section");
        let at = table - section.virtual_address + section.pointer_to_raw_data;
        (table, usize::try_from(at).unwrap())
    };
    bytes[at..at + 4].copy_from_slice(&(table & !0xFFF).to_le_bytes());
    let entry = 0xA000 | u16::try_from(table & 0xFFF).unwrap();
    bytes[at + 8..at + 10].copy_from_slice(&entry.to_le_bytes());

    let placeholders = PlaceholderSet::new().expect("creating the placeholder directory failed");
    let error = placeholders
        .add_bytes(Path::new("self-patching.dll"), &bytes)
        .expect_err("a self-patching relocation table must be rejected");
    assert!(
        matches!(&error, PlaceholderError::Image(FillError::Pe(error))
            if error.kind() == ErrorKind::InsideOwnTable(table)),
        "{error}"
    );
    placeholders
        .remove()
        .expect("removing the placeholder directory failed");
}
