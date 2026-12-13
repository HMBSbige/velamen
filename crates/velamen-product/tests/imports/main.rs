//! Import redirection on synthetic PE32+ entries, so the tests run on any host.
#[cfg(test)]
mod fixture;

use velamen_format::descriptor_flags;
use velamen_pe::{BaseRelocation, DirectoryIndex, PeFile, RelocationKind, SectionCharacteristics};
use velamen_product::{
    GuardCfgError, ImportRedirectError, Inconsistency, PlanError, RUNTIME_CODE_OFFSET,
    RedirectedImportsError, RedirectedSymbol, RuntimeCode, read_redirected_imports,
};
use velamen_testkit::pe::{FILE_HEADER, OPTIONAL_HEADER};

use crate::fixture::{
    CODE, IMAGE_BASE, IMAGE_END, Options, PACKAGE_IAT, PACKAGE_MODULES, PRELOADER, SECRET_HINT,
    change_descriptor, checked_reads, image, image_with, inconsistencies, product, redirect,
    redirect_error, runtime, rva, u64_at,
};

#[test]
fn redirects_package_imports() {
    let bytes = image(Options {
        tls: true,
        ..Options::default()
    });
    let (plan, out) = redirect(&bytes, PACKAGE_MODULES).unwrap();
    assert_eq!(inconsistencies(&out), []);
    let [metadata, slots, vlmn] = plan.sections() else {
        panic!("expected three sections, got {:?}", plan.sections());
    };
    assert_eq!(metadata.name, *b".vlmnt\0\0");
    assert_eq!(metadata.virtual_address, IMAGE_END);
    assert_eq!(slots.virtual_address, IMAGE_END + 0x1000);
    assert_eq!(vlmn.virtual_address, IMAGE_END + 0x2000);
    assert_eq!(metadata.pointer_to_raw_data, 0x1000);
    assert_eq!(plan.descriptor().flags, descriptor_flags::TLS_ENTRY);
    assert_eq!(plan.descriptor().runtime_rva, vlmn.virtual_address + 80);

    let redirected = read_redirected_imports(&PeFile::parse(&out).unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(redirected.len(), 2);
    assert_eq!(redirected[0].module, "util.dll");
    assert_eq!(
        redirected[0].symbol,
        RedirectedSymbol::Name {
            name: b"Secret".to_vec(),
            hint: SECRET_HINT
        }
    );
    assert_eq!(redirected[0].iat_rva, PACKAGE_IAT[0]);
    assert_eq!(redirected[1].symbol, RedirectedSymbol::Ordinal(5));
    assert_eq!(redirected[1].iat_rva, PACKAGE_IAT[1]);

    let entry = PeFile::parse(&bytes).unwrap();
    let pe = PeFile::parse(&out).unwrap();
    assert_eq!(pe.file_header().number_of_sections, 6);
    let (old, new) = (entry.optional_header(), pe.optional_header());
    assert_eq!(new.address_of_entry_point, old.address_of_entry_point);
    assert_eq!(new.size_of_code, old.size_of_code + vlmn.size_of_raw_data);
    assert_eq!(
        new.size_of_initialized_data,
        old.size_of_initialized_data + metadata.size_of_raw_data + slots.size_of_raw_data
    );
    assert_eq!(new.size_of_image, vlmn.virtual_address + 0x1000);
    assert_eq!(pe.imports().unwrap().count(), 1);
    let descriptor = pe.imports().unwrap().next().unwrap().unwrap();
    assert_eq!(descriptor.name.to_bytes(), b"KERNEL32.dll");
    // The trampolines follow the code, and the fail thunk the trampolines.
    let fail_thunk = vlmn.virtual_address + 80 + 0x40 + 2 * 16;
    for (index, import) in (0..).zip(&redirected) {
        let trampoline = rva(u64_at(&pe, import.iat_rva));
        assert_eq!(trampoline, vlmn.virtual_address + 80 + 0x40 + index * 16);
        let code = pe.read_rva(trampoline, 16).unwrap();
        assert_eq!(&code[..2], &[0xFF, 0x25]);
        let displacement = i32::from_le_bytes(*code[2..].first_chunk().unwrap());
        assert_eq!(
            i64::from(trampoline) + 6 + i64::from(displacement),
            i64::from(import.resolved_slot_rva)
        );
        assert_eq!(&code[6..], &[0xCC; 10]);
        assert_eq!(
            u64_at(&pe, import.resolved_slot_rva),
            IMAGE_BASE + u64::from(fail_thunk)
        );
    }
    let thunk = pe.read_rva(fail_thunk, 16).unwrap();
    assert_eq!(&thunk[..5], &[0xB8, 0x7F, 0, 0, 0]);
    assert_eq!(thunk[15], 0xC3);
    assert_eq!(
        pe.read_rva(metadata.virtual_address, 8).unwrap(),
        b"VLMNIMP1"
    );
    assert_eq!(pe.read_rva(vlmn.virtual_address + 80, 0x40).unwrap(), &CODE);
}

/// Ordinal 0 is the first export of a directory whose `Base` is 0.
#[test]
fn redirects_an_import_of_ordinal_0() {
    let mut bytes = image(Options::default());
    // The second entries of the lookup table and IAT of `util.dll`, in `.data` at file offset
    // 0x600, import ordinal 5.
    for table in [0x680, 0x6A0] {
        bytes[table + 8..table + 16].copy_from_slice(&(1_u64 << 63).to_le_bytes());
    }
    let (_, out) = redirect(&bytes, PACKAGE_MODULES).unwrap();
    assert_eq!(inconsistencies(&out), []);
    let redirected = read_redirected_imports(&PeFile::parse(&out).unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(redirected[1].symbol, RedirectedSymbol::Ordinal(0));
}

/// The loader compares import names byte by byte, whatever their encoding.
#[test]
fn redirects_imports_by_names_that_are_not_ascii() {
    for name in [&b"\xFF"[..], "café".as_bytes()] {
        let mut bytes = image(Options::default());
        // `Secret` and its terminator, at `.data` offset 0x132.
        let field = &mut bytes[0x732..0x739];
        field.fill(0);
        field[..name.len()].copy_from_slice(name);
        let (_, out) = redirect(&bytes, PACKAGE_MODULES).unwrap();
        assert_eq!(inconsistencies(&out), []);
        let redirected = read_redirected_imports(&PeFile::parse(&out).unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(
            redirected[0].symbol,
            RedirectedSymbol::Name {
                name: name.to_vec(),
                hint: SECRET_HINT
            }
        );
    }
}

#[test]
fn merges_relocations_and_pads_odd_blocks() {
    let bytes = image(Options {
        tls: true,
        ..Options::default()
    });
    let (plan, out) = redirect(&bytes, PACKAGE_MODULES).unwrap();

    let pe = PeFile::parse(&out).unwrap();
    let directory = pe.directory(DirectoryIndex::BaseReloc).unwrap();
    assert!(plan.sections()[0].contains_rva(directory.virtual_address));
    let mut entries = Vec::new();
    let mut has_absolute = false;
    for relocation in pe.base_relocations().unwrap() {
        let relocation = relocation.unwrap();
        if relocation.kind == RelocationKind::ABSOLUTE {
            has_absolute = true;
        }
        entries.push((relocation.rva, relocation.kind));
    }
    for import in read_redirected_imports(&PeFile::parse(&out).unwrap())
        .unwrap()
        .unwrap()
    {
        assert!(entries.contains(&(import.iat_rva, RelocationKind::DIR64)));
        assert!(entries.contains(&(import.resolved_slot_rva, RelocationKind::DIR64)));
    }
    let tls = pe.directory(DirectoryIndex::Tls).unwrap().virtual_address;
    let callbacks = rva(pe.tls().unwrap().unwrap().address_of_callbacks);
    assert!(entries.contains(&(tls, RelocationKind::DIR64)));
    assert!(entries.contains(&(tls + 24, RelocationKind::DIR64)));
    assert!(entries.contains(&(callbacks, RelocationKind::DIR64)));
    assert!(has_absolute);

    let table = pe
        .read_rva(
            directory.virtual_address,
            usize::try_from(directory.size).unwrap(),
        )
        .unwrap();
    let mut at = 0;
    while at < table.len() {
        let size =
            usize::try_from(u32::from_le_bytes(*table[at + 4..].first_chunk().unwrap())).unwrap();
        assert!(size >= 8);
        assert_eq!(size % 4, 0);
        at += size;
    }
    assert_eq!(at, table.len());
}

#[test]
fn absolute_padding_at_an_iat_slot_is_not_a_conflict() {
    let mut bytes = image(Options::default());
    // The page 0x2000 block ends with an ABS pad; give it the offset of the first package module
    // slot.
    let pad = 0xE22;
    bytes[pad..pad + 2]
        .copy_from_slice(&u16::try_from(PACKAGE_IAT[0] & 0xFFF).unwrap().to_le_bytes());
    let (_, out) = redirect(&bytes, PACKAGE_MODULES).unwrap();
    assert_eq!(inconsistencies(&out), []);
}

#[test]
fn the_preloader_takes_the_first_tls_callback_slot() {
    let bytes = image(Options {
        tls: true,
        ..Options::default()
    });
    let (plan, out) = redirect(&bytes, PACKAGE_MODULES).unwrap();
    assert_eq!(inconsistencies(&out), []);
    let pe = PeFile::parse(&out).unwrap();
    // The loader keeps reading the entry's directory and callback array.
    assert_eq!(
        pe.directory(DirectoryIndex::Tls).unwrap().virtual_address,
        0x2200
    );
    let tls = pe.tls().unwrap().unwrap();
    assert_eq!(tls.address_of_callbacks, IMAGE_BASE + 0x2240);
    let callbacks: Vec<u64> = tls.callbacks().unwrap().map(Result::unwrap).collect();
    let preloader = plan.descriptor().runtime_rva + PRELOADER;
    assert_eq!(callbacks, vec![IMAGE_BASE + u64::from(preloader)]);
    // The preloader continues to the callback it took the place of.
    assert_eq!(plan.descriptor().tls_callback, 0x1010);
}

#[test]
fn the_preloader_takes_an_empty_first_tls_callback_slot() {
    let mut bytes = image(Options {
        tls: true,
        ..Options::default()
    });
    // The array at 0x2240 loses its only callback, and the callback its relocation.
    bytes[0x840..0x848].fill(0);
    bytes[0xE20..0xE22].fill(0);
    let (plan, out) = redirect(&bytes, PACKAGE_MODULES).unwrap();
    assert_eq!(inconsistencies(&out), []);
    let pe = PeFile::parse(&out).unwrap();
    // The loader keeps reading the entry's array, where the entry can write a callback.
    assert_eq!(
        pe.directory(DirectoryIndex::Tls).unwrap().virtual_address,
        0x2200
    );
    let preloader = IMAGE_BASE + u64::from(plan.descriptor().runtime_rva + PRELOADER);
    assert_eq!([u64_at(&pe, 0x2240), u64_at(&pe, 0x2248)], [preloader, 0]);
    assert!(pe.base_relocations().unwrap().any(|relocation| {
        relocation.unwrap()
            == BaseRelocation {
                rva: 0x2240,
                kind: RelocationKind::DIR64,
                high_adj_low: None,
            }
    }));
    // There is no callback to continue to, and the slot gets back its zero.
    assert_eq!(plan.descriptor().tls_callback, 0);
    assert_eq!(
        plan.descriptor().flags,
        descriptor_flags::TLS_ENTRY | descriptor_flags::EMPTY_TLS_SLOT
    );
    // Without `.vlmnt` there is no relocation for the slot, so the entry point starts the
    // runtime and the array stays empty.
    let (plan, out) = product(&bytes, &[], runtime(true)).unwrap();
    assert_eq!(plan.descriptor().flags, descriptor_flags::RUNTIME_ENTRY);
    assert_eq!(out[0x840..0x850], [0; 16]);

    // A callback after the empty slot, with its relocation, which the runtime stands in for
    // until the loader has passed it, stays where it is.
    bytes[0x848..0x850].copy_from_slice(&(IMAGE_BASE + 0x1010).to_le_bytes());
    bytes[0xE20..0xE22].copy_from_slice(&0xA248_u16.to_le_bytes());
    let (plan, out) = redirect(&bytes, PACKAGE_MODULES).unwrap();
    assert_eq!(inconsistencies(&out), []);
    let pe = PeFile::parse(&out).unwrap();
    assert_eq!(
        pe.directory(DirectoryIndex::Tls).unwrap().virtual_address,
        0x2200
    );
    assert_eq!(
        [u64_at(&pe, 0x2240), u64_at(&pe, 0x2248)],
        [preloader, IMAGE_BASE + 0x1010]
    );
    let relocated: Vec<u32> = pe
        .base_relocations()
        .unwrap()
        .map(Result::unwrap)
        .filter(|relocation| relocation.kind == RelocationKind::DIR64)
        .map(|relocation| relocation.rva)
        .collect();
    assert!(relocated.contains(&0x2240) && relocated.contains(&0x2248));
    assert_eq!(
        plan.descriptor().flags,
        descriptor_flags::TLS_ENTRY | descriptor_flags::EMPTY_TLS_SLOT
    );
}

#[test]
fn a_tls_callback_array_past_the_file_data_has_no_callbacks() {
    let mut bytes = image(Options {
        tls: true,
        ..Options::default()
    });
    let table = PeFile::parse(&bytes)
        .unwrap()
        .header_offsets()
        .section_table;
    // `.data` gets 0x1000 bytes in memory, of which the file holds 0x800; the array moves past
    // them, where the loader reads zeros.
    let data_virtual_size = table + 40 + 8;
    bytes[data_virtual_size..data_virtual_size + 4].copy_from_slice(&0x1000_u32.to_le_bytes());
    bytes[0x818..0x820].copy_from_slice(&(IMAGE_BASE + 0x2900).to_le_bytes());
    for preloader in [true, false] {
        for modules in [PACKAGE_MODULES, &[]] {
            let (_, out) = product(&bytes, modules, runtime(preloader)).unwrap();
            assert_eq!(inconsistencies(&out), [], "{preloader} {modules:?}");
        }
    }
}

#[test]
fn a_tls_callback_array_that_ends_its_section_ends_where_the_loader_stops() {
    for slots in [&[0][..], &[0, IMAGE_BASE + 0x1010]] {
        let mut bytes = image(Options {
            tls: true,
            ..Options::default()
        });
        // The array takes the last bytes of `.text`, after which the loader maps zeros up to
        // the section alignment.
        let len = 8 * slots.len();
        for (at, slot) in (0x600 - len..).step_by(8).zip(slots) {
            bytes[at..at + 8].copy_from_slice(&slot.to_le_bytes());
        }
        let array = IMAGE_BASE + 0x1200 - len as u64;
        bytes[0x818..0x820].copy_from_slice(&array.to_le_bytes());
        let (plan, out) = redirect(&bytes, PACKAGE_MODULES).unwrap();
        assert_eq!(inconsistencies(&out), [], "{slots:x?}");
        assert_eq!(
            plan.descriptor().flags,
            descriptor_flags::TLS_ENTRY | descriptor_flags::EMPTY_TLS_SLOT
        );
    }
}

#[test]
fn creates_tls_when_the_entry_has_none() {
    let (plan, out) = redirect(&image(Options::default()), PACKAGE_MODULES).unwrap();
    assert_eq!(inconsistencies(&out), []);
    let pe = PeFile::parse(&out).unwrap();
    let tls = pe.tls().unwrap().unwrap();
    assert_eq!(tls.start_address_of_raw_data, 0);
    assert_eq!(tls.end_address_of_raw_data, 0);
    let index = rva(tls.address_of_index);
    assert!(plan.sections()[1].contains_rva(index));
    assert_eq!(pe.read_rva(index, 4).unwrap(), &[0, 0, 0, 0]);
    assert!(plan.sections()[0].contains_rva(rva(tls.address_of_callbacks)));
    let callbacks: Vec<u64> = tls.callbacks().unwrap().map(Result::unwrap).collect();
    let preloader = plan.descriptor().runtime_rva + PRELOADER;
    assert_eq!(callbacks, vec![IMAGE_BASE + u64::from(preloader)]);
}

#[test]
fn a_runtime_without_a_preloader_starts_at_the_entry_point() {
    let bytes = image(Options {
        guarded: true,
        ..Options::default()
    });
    let (plan, out) = product(&bytes, PACKAGE_MODULES, runtime(false)).unwrap();
    assert_eq!(inconsistencies(&out), []);
    let vlmn = plan.sections()[2];
    let runtime_entry = vlmn.virtual_address + RUNTIME_CODE_OFFSET;
    assert_eq!(plan.descriptor().flags, descriptor_flags::RUNTIME_ENTRY);
    let pe = PeFile::parse(&out).unwrap();
    assert_eq!(pe.optional_header().address_of_entry_point, runtime_entry);
    // No TLS callback runs the runtime, so the entry gets no TLS.
    assert!(pe.tls().unwrap().is_none());
    assert_eq!(plan.descriptor().tls_callback, 0);
    // The trampolines follow the code.
    let trampoline = vlmn.virtual_address + 80 + 0x40;
    let config = pe.load_config().unwrap().unwrap();
    assert_eq!(config.guard_cf_function_count(), Some(6));
    let table = config.guard_cf_functions().unwrap();
    let rvas: Vec<u32> = table
        .as_bytes()
        .as_chunks::<4>()
        .0
        .iter()
        .map(|chunk| u32::from_le_bytes(*chunk))
        .collect();
    assert_eq!(
        rvas,
        [
            0x1010,
            0x1020,
            0x1030,
            runtime_entry,
            trampoline,
            trampoline + 0x10
        ]
    );
}

#[test]
fn extends_the_cfg_table_for_both_strides() {
    for stride_five in [false, true] {
        let bytes = image(Options {
            tls: true,
            guarded: true,
            stride_five,
        });
        let (plan, out) = redirect(&bytes, PACKAGE_MODULES).unwrap();
        assert_eq!(inconsistencies(&out), []);
        let pe = PeFile::parse(&out).unwrap();
        let config = pe.load_config().unwrap().unwrap();
        let table_rva = rva(config.guard_cf_function_table().unwrap());
        assert!(plan.sections()[0].contains_rva(table_rva));
        assert_eq!(config.guard_cf_function_count(), Some(6));
        let table = config.guard_cf_functions().unwrap();
        let stride = if stride_five { 5 } else { 4 };
        assert_eq!(table.stride(), stride);
        assert_eq!(table.as_bytes().len(), 6 * stride);
        let rvas: Vec<u32> = table.map(|function| function.rva).collect();
        assert!(rvas.is_sorted());
        for import in read_redirected_imports(&PeFile::parse(&out).unwrap())
            .unwrap()
            .unwrap()
        {
            assert!(rvas.contains(&rva(u64_at(&pe, import.iat_rva))));
        }
        assert!(rvas.contains(&(plan.descriptor().runtime_rva + PRELOADER)));
    }
}

#[test]
fn a_guarded_entry_without_redirection_gets_its_table_after_the_code() {
    let bytes = image(Options {
        guarded: true,
        ..Options::default()
    });
    let (plan, out) = product(&bytes, &[], runtime(false)).unwrap();
    let [vlmn] = plan.sections() else {
        panic!("expected one section, got {:?}", plan.sections());
    };
    assert_eq!(vlmn.virtual_address, IMAGE_END);
    let runtime_entry = vlmn.virtual_address + RUNTIME_CODE_OFFSET;
    let pe = PeFile::parse(&out).unwrap();
    assert_eq!(pe.optional_header().address_of_entry_point, runtime_entry);
    let config = pe.load_config().unwrap().unwrap();
    assert_eq!(
        config.guard_cf_function_table(),
        Some(IMAGE_BASE + u64::from(runtime_entry + 0x40))
    );
    assert_eq!(config.guard_cf_function_count(), Some(4));
    let table = config.guard_cf_functions().unwrap();
    assert_eq!(&table.as_bytes()[12..], &runtime_entry.to_le_bytes());
    assert_eq!(vlmn.virtual_size, 80 + 0x40 + 4 * 4);
}

#[test]
fn a_layout_only_product_keeps_the_imports() {
    let layout_only = RuntimeCode {
        code: &[],
        entry: None,
        preloader: None,
    };
    let (plan, out) = product(&image(Options::default()), PACKAGE_MODULES, layout_only).unwrap();
    let [vlmn] = plan.sections() else {
        panic!("expected one section, got {:?}", plan.sections());
    };
    assert!(
        vlmn.characteristics
            .contains(SectionCharacteristics::INITIALIZED_DATA)
    );
    assert_eq!(plan.descriptor().flags, 0);
    assert_eq!(plan.descriptor().runtime_rva, 0);
    assert_eq!(PeFile::parse(&out).unwrap().imports().unwrap().count(), 2);
    assert_eq!(
        read_redirected_imports(&PeFile::parse(&out).unwrap()),
        Ok(None)
    );
}

#[test]
fn shifts_later_import_descriptors_and_zeroes_the_tail() {
    let mut bytes = image(Options::default());
    let windows = bytes[0x600..0x614].to_vec();
    let package = bytes[0x614..0x628].to_vec();
    bytes[0x600..0x614].copy_from_slice(&package);
    bytes[0x614..0x628].copy_from_slice(&windows);

    let (_, out) = redirect(&bytes, PACKAGE_MODULES).unwrap();
    assert_eq!(&out[0x600..0x614], windows.as_slice());
    assert!(out[0x614..0x628].iter().all(|&byte| byte == 0));
    let descriptors: Vec<_> = PeFile::parse(&out)
        .unwrap()
        .imports()
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(descriptors.len(), 1);
    assert_eq!(descriptors[0].name.to_bytes(), b"KERNEL32.dll");
}

#[test]
fn removes_every_package_module_descriptor() {
    let mut bytes = image(Options::default());
    let package = bytes[0x614..0x628].to_vec();
    bytes[0x600..0x614].copy_from_slice(&package);
    bytes[0x614..0x628].fill(0);

    let (_, out) = redirect(&bytes, PACKAGE_MODULES).unwrap();
    assert_eq!(PeFile::parse(&out).unwrap().imports().unwrap().count(), 0);
    assert!(out[0x600..0x628].iter().all(|&byte| byte == 0));
}

#[test]
fn an_entry_without_package_imports_gets_vlmn_alone() {
    let (plan, out) = redirect(&image(Options::default()), &["other"]).unwrap();
    assert_eq!(plan.sections().len(), 1);
    assert_eq!(PeFile::parse(&out).unwrap().imports().unwrap().count(), 2);
}

#[test]
fn an_entry_with_tls_callbacks_starts_the_runtime_before_them() {
    let bytes = image(Options {
        tls: true,
        ..Options::default()
    });
    // Without imports to redirect, `.vlmn` alone takes the first callback's slot.
    let mut cramped = bytes.clone();
    let slot = PeFile::parse(&cramped)
        .unwrap()
        .header_offsets()
        .section_table_end;
    cramped[slot + 40] = 1;
    let guarded = image(Options {
        tls: true,
        guarded: true,
        ..Options::default()
    });
    for (entry, modules) in [
        (&bytes, &[][..]),
        (&bytes, &["other"]),
        (&cramped, &[]),
        (&guarded, &[]),
    ] {
        let (plan, out) = redirect(entry, modules).unwrap();
        assert_eq!(inconsistencies(&out), []);
        assert_eq!(plan.sections().len(), 1);
        assert_eq!(plan.descriptor().flags, descriptor_flags::TLS_ENTRY);
        assert_eq!(plan.descriptor().tls_callback, 0x1010);
        let pe = PeFile::parse(&out).unwrap();
        assert_eq!(pe.optional_header().address_of_entry_point, 0x1000);
        // The import directory stays as it was.
        assert_eq!(out[0x600..0x63C], entry[0x600..0x63C]);
        assert_eq!(read_redirected_imports(&pe), Ok(None));
        let tls = pe.tls().unwrap().unwrap();
        assert_eq!(tls.address_of_callbacks, IMAGE_BASE + 0x2240);
        let callbacks: Vec<u64> = tls.callbacks().unwrap().map(Result::unwrap).collect();
        let preloader = plan.descriptor().runtime_rva + PRELOADER;
        assert_eq!(callbacks, [IMAGE_BASE + u64::from(preloader)]);
        if let Some(config) = pe.load_config().unwrap() {
            let table = config.guard_cf_functions().unwrap();
            assert!(
                table
                    .as_bytes()
                    .as_chunks::<4>()
                    .0
                    .contains(&preloader.to_le_bytes())
            );
        }
    }
    // Without a preloader, the entry point starts it after them.
    let (plan, out) = product(&bytes, &[], runtime(false)).unwrap();
    assert_eq!(plan.sections().len(), 1);
    assert_eq!(plan.descriptor().flags, descriptor_flags::RUNTIME_ENTRY);
    assert_eq!(out[0x840..0x848], bytes[0x840..0x848]);
}

#[test]
fn redirection_needs_three_free_section_slots() {
    let mut bytes = image(Options::default());
    let slot = PeFile::parse(&bytes)
        .unwrap()
        .header_offsets()
        .section_table_end;
    bytes[slot + 2 * 40] = 1;
    assert_eq!(
        redirect(&bytes, PACKAGE_MODULES).unwrap_err(),
        PlanError::NoFreeSectionSlot
    );
    // A product without redirection needs one.
    product(&bytes, &[], runtime(false)).unwrap();
}

#[test]
fn rejects_a_non_x64_entry() {
    let mut bytes = image(Options::default());
    bytes[FILE_HEADER..FILE_HEADER + 2].copy_from_slice(&0xAA64_u16.to_le_bytes());
    assert_eq!(redirect_error(&bytes), ImportRedirectError::NotX64);
}

#[test]
fn only_an_extension_needs_an_x64_image() {
    let arm64 = |bytes: &mut [u8]| {
        bytes[FILE_HEADER..FILE_HEADER + 2].copy_from_slice(&0xAA64_u16.to_le_bytes());
    };
    let mut entry = image(Options::default());
    arm64(&mut entry);
    assert_eq!(
        read_redirected_imports(&PeFile::parse(&entry).unwrap()),
        Ok(None)
    );
    let (_, unredirected) = product(&entry, &[], runtime(false)).unwrap();
    assert_eq!(inconsistencies(&unredirected), []);

    let (plan, mut redirected) = redirect(&image(Options::default()), PACKAGE_MODULES).unwrap();
    arm64(&mut redirected);
    assert_eq!(
        read_redirected_imports(&PeFile::parse(&redirected).unwrap()),
        Err(RedirectedImportsError::NotX64)
    );
    // Locating the product needs the descriptor to name the same machine.
    change_descriptor(&plan, &mut redirected, |descriptor| {
        descriptor.machine = 0xAA64;
    });
    assert_eq!(
        inconsistencies(&redirected),
        [Inconsistency::Imports(RedirectedImportsError::NotX64)]
    );
}

#[test]
fn checking_reads_only_what_the_product_changed() {
    let options = Options {
        tls: true,
        guarded: true,
        ..Options::default()
    };
    for modules in [PACKAGE_MODULES, &[]] {
        // An overlay such as a .NET single-file bundle, which the added sections follow.
        let mut entry = image(options);
        let overlay = entry.len() as u64..entry.len() as u64 + 0x8000;
        entry.resize(entry.len() + 0x8000, 0xAB);
        let (_, out) = redirect(&entry, modules).unwrap();
        let (found, reads) = checked_reads(&out);
        assert_eq!(found, []);
        let text = 0x400..0x600;
        for read in reads {
            for skipped in [&text, &overlay] {
                assert!(
                    read.end <= skipped.start || skipped.end <= read.start,
                    "{modules:?}: read {read:x?} covers {skipped:x?}"
                );
            }
        }
    }
}

#[test]
fn a_tls_entry_needs_the_preloader_first() {
    let (plan, mut out) = product(&image(Options::default()), &[], runtime(false)).unwrap();
    change_descriptor(&plan, &mut out, |descriptor| {
        descriptor.flags = descriptor_flags::TLS_ENTRY;
    });
    // A TLS entry keeps the original entry point.
    let entry_point = OPTIONAL_HEADER + 16;
    out[entry_point..entry_point + 4].copy_from_slice(&0x1000_u32.to_le_bytes());
    assert_eq!(
        inconsistencies(&out),
        [Inconsistency::PreloaderOutsideRuntime]
    );
}

#[test]
fn the_preloader_slot_must_be_readable_as_windows_maps_it() {
    let tls = image(Options {
        tls: true,
        ..Options::default()
    });
    // Without `.vlmnt`, the preloader takes the entry's first slot, in `.data`.
    let (_, mut out) = product(&tls, &[], runtime(true)).unwrap();
    assert_eq!(inconsistencies(&out), []);
    let pe = PeFile::parse(&out).unwrap();
    let (index, _) = pe.section_for_rva(0x2240).unwrap();
    let characteristics = pe.header_offsets().section_table + index * 40 + 36;
    // Mapped no-access, where Windows ends its walk before the preloader runs.
    out[characteristics..characteristics + 4].copy_from_slice(&0x40_u32.to_le_bytes());
    assert_eq!(
        inconsistencies(&out),
        [Inconsistency::UnreadablePreloaderSlot]
    );
}

#[test]
fn the_descriptor_must_save_the_callback_whose_slot_the_preloader_took() {
    let tls = image(Options {
        tls: true,
        ..Options::default()
    });
    // Without `.vlmnt`, the preloader takes only a slot that held a callback.
    let (plan, mut out) = product(&tls, &[], runtime(true)).unwrap();
    assert_eq!(plan.descriptor().tls_callback, 0x1010);
    assert_eq!(inconsistencies(&out), []);
    change_descriptor(&plan, &mut out, |descriptor| descriptor.tls_callback = 0);
    assert_eq!(inconsistencies(&out), [Inconsistency::TlsCallback]);
    // A slot of `.vlmnt`'s own array held nothing.
    let (plan, mut out) = redirect(&image(Options::default()), PACKAGE_MODULES).unwrap();
    change_descriptor(&plan, &mut out, |descriptor| {
        descriptor.tls_callback = 0x1010;
    });
    assert_eq!(inconsistencies(&out), [Inconsistency::TlsCallback]);
    // So did one taken without the flag that says it was empty, which a product without
    // `.vlmnt` never takes.
    let (plan, mut out) = redirect(&image(Options::default()), PACKAGE_MODULES).unwrap();
    change_descriptor(&plan, &mut out, |descriptor| {
        descriptor.flags |= descriptor_flags::EMPTY_TLS_SLOT;
    });
    assert_eq!(inconsistencies(&out), [Inconsistency::TlsCallback]);
    let (plan, mut out) = product(&tls, &[], runtime(true)).unwrap();
    change_descriptor(&plan, &mut out, |descriptor| {
        descriptor.flags |= descriptor_flags::EMPTY_TLS_SLOT;
        descriptor.tls_callback = 0;
    });
    assert_eq!(inconsistencies(&out), [Inconsistency::TlsCallback]);
    // A callback the entry's slot held lies in the entry's sections, and only a slot with the
    // flag held none.
    let (plan, mut out) = redirect(&tls, PACKAGE_MODULES).unwrap();
    for saved in [0, 1, IMAGE_END] {
        change_descriptor(&plan, &mut out, |descriptor| {
            descriptor.tls_callback = saved;
        });
        assert_eq!(
            inconsistencies(&out),
            [Inconsistency::TlsCallback],
            "{saved:#x}"
        );
    }
    let mut empty = tls;
    empty[0x840..0x848].fill(0);
    empty[0xE20..0xE22].fill(0);
    let (plan, mut out) = redirect(&empty, PACKAGE_MODULES).unwrap();
    assert_eq!(inconsistencies(&out), []);
    change_descriptor(&plan, &mut out, |descriptor| {
        descriptor.flags = descriptor_flags::TLS_ENTRY;
    });
    assert_eq!(inconsistencies(&out), [Inconsistency::TlsCallback]);
}

#[test]
fn the_tls_preloader_must_be_inside_the_runtime_code() {
    let (plan, mut out) = redirect(&image(Options::default()), PACKAGE_MODULES).unwrap();
    let pe = PeFile::parse(&out).unwrap();
    let callbacks = rva(pe.tls().unwrap().unwrap().address_of_callbacks);
    let at = pe.rva_to_offset(callbacks).unwrap();
    // The descriptor, in `.vlmn` but before the runtime code.
    let descriptor = IMAGE_BASE + u64::from(plan.sections()[2].virtual_address);
    out[at..at + 8].copy_from_slice(&descriptor.to_le_bytes());
    assert_eq!(
        inconsistencies(&out),
        [Inconsistency::PreloaderOutsideRuntime]
    );
}

#[test]
fn rejects_relocations_stripped() {
    let mut bytes = image(Options::default());
    let characteristics = u16::from_le_bytes(*bytes[FILE_HEADER + 18..].first_chunk().unwrap());
    let stripped = characteristics | 0x0001;
    bytes[FILE_HEADER + 18..FILE_HEADER + 20].copy_from_slice(&stripped.to_le_bytes());
    assert_eq!(redirect_error(&bytes), ImportRedirectError::RelocsStripped);
}

#[test]
fn rejects_an_optional_header_without_a_tls_entry() {
    let bytes = image_with(Options::default(), |image| image.number_of_rva_and_sizes(9));
    assert_eq!(
        redirect_error(&bytes),
        ImportRedirectError::NoTlsDirectoryEntry
    );
}

#[test]
fn rejects_relocations_and_cfg_targets_outside_the_image() {
    let mut bytes = image(Options::default());
    // A third block, for page 0x9000, after the two the `.reloc` section holds.
    bytes[0xE24..0xE28].copy_from_slice(&0x9000_u32.to_le_bytes());
    bytes[0xE28..0xE2C].copy_from_slice(&12_u32.to_le_bytes());
    bytes[0xE2C..0xE2E].copy_from_slice(&0xA008_u16.to_le_bytes());
    let size = OPTIONAL_HEADER + 112 + 5 * 8 + 4;
    bytes[size..size + 4].copy_from_slice(&48_u32.to_le_bytes());
    assert_eq!(
        redirect_error(&bytes),
        ImportRedirectError::RelocationOutsideImage(0x9008)
    );

    let mut bytes = image(Options {
        guarded: true,
        ..Options::default()
    });
    bytes[0xA08..0xA0C].copy_from_slice(&0x9000_u32.to_le_bytes());
    let outside = PlanError::GuardCfg(GuardCfgError::TargetOutsideImage(0x9000));
    assert_eq!(redirect(&bytes, PACKAGE_MODULES).unwrap_err(), outside);
    assert_eq!(product(&bytes, &[], runtime(false)).unwrap_err(), outside);
}

#[test]
fn rejects_a_missing_import_directory() {
    let mut bytes = image(Options::default());
    bytes[OPTIONAL_HEADER + 112 + 8..OPTIONAL_HEADER + 112 + 16].fill(0);
    assert_eq!(
        redirect_error(&bytes),
        ImportRedirectError::NoImportDirectory
    );
}

#[test]
fn leaves_the_cfg_table_of_an_unguarded_entry_alone() {
    let options = Options {
        guarded: true,
        ..Options::default()
    };
    let mut bytes = image_with(options, |image| image.dll_characteristics(0x8160));
    // The table address points outside the image.
    bytes[0x980..0x988].copy_from_slice(&u64::MAX.to_le_bytes());
    let (_, out) = redirect(&bytes, PACKAGE_MODULES).unwrap();
    assert_eq!(inconsistencies(&out), []);
    assert_eq!(out[0x980..0x990], bytes[0x980..0x990]);
}

#[test]
fn rejects_a_malformed_cfg_table() {
    let mut bytes = image(Options {
        guarded: true,
        ..Options::default()
    });
    // The table address points outside the image.
    bytes[0x980..0x988].copy_from_slice(&u64::MAX.to_le_bytes());
    for modules in [PACKAGE_MODULES, &[]] {
        assert!(matches!(
            product(&bytes, modules, runtime(true)),
            Err(PlanError::GuardCfg(GuardCfgError::FunctionTable(_)))
        ));
    }
}
