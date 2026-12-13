//! The x64 runtime image is a header that locates the entry stub and the preloader, then the
//! code: the outer bootstrap flattened to its own image layout with the entry stub in place of
//! its headers, the `BootstrapArgs` template both copy to their stacks, the inner runtime DLL's
//! logical name, the inner DLL as data, and the preloader, a TLS callback. Each calls the
//! bootstrap export, which maps the inner DLL with the loader and calls `velamen_runtime_main`;
//! then the entry stub jumps to the entry EXE's original entry point, and the preloader
//! continues to the callback in the first slot of the loader's callback array.

#[cfg(not(all(windows, target_arch = "x86_64")))]
use anyhow::{Result, bail};

#[cfg(all(windows, target_arch = "x86_64"))]
mod build {
    use std::env;
    use std::fs;
    use std::mem::offset_of;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use anyhow::{Context as _, Result, bail, ensure};
    use velamen_bootstrap::BootstrapArgs;
    use velamen_format::DESCRIPTOR_ORIGINAL_ENTRY_POINT;
    use velamen_pack::{Arch, RUNTIME_CODE_OFFSET, RuntimeImage, encode_runtime_image};
    use velamen_pe::{ExportTarget, PeFile, SectionCharacteristics};

    use crate::target_dir;

    const TARGET: &str = "x86_64-pc-windows-msvc";
    const LOGICAL_NAME: &str = "velamen-runtime.dll";
    const BOOTSTRAP_SECTIONS: [&[u8]; 3] = [b".text", b".rdata", b".pdata"];

    pub(crate) fn run(root: &Path, release: bool, locked: bool) -> Result<()> {
        let layout = Layout::new(root)?;
        let bootstrap = build_bootstrap(&layout)?;
        let runtime = build_runtime(&layout, release, locked)?;
        let (code, preloader) = compose(&bootstrap, &runtime)?;
        let image = encode(&code, preloader)?;
        layout.write_image(&image)?;
        let cli = build_cli(&layout, release, locked)?;
        println!("runtime image written to {}", layout.image().display());
        println!("CLI built at {}", cli.display());
        Ok(())
    }

    struct Layout {
        bootstrap: PathBuf,
        target: PathBuf,
        runtime: PathBuf,
    }

    impl Layout {
        fn new(root: &Path) -> Result<Self> {
            let target = target_dir(root)?;
            Ok(Self {
                bootstrap: root
                    .join("crates")
                    .join("velamen-bootstrap")
                    .join("src")
                    .join("lib.rs"),
                runtime: target.join("runtime"),
                target,
            })
        }

        fn profile(release: bool) -> &'static str {
            if release { "release" } else { "debug" }
        }

        fn bootstrap_dll(&self) -> PathBuf {
            self.runtime
                .join("obj")
                .join("x64")
                .join("velamen_bootstrap.dll")
        }

        fn runtime_dll(&self, release: bool) -> PathBuf {
            self.target
                .join(Self::profile(release))
                .join("velamen_runtime.dll")
        }

        fn cli(&self, release: bool) -> PathBuf {
            self.target.join(Self::profile(release)).join("velamen.exe")
        }

        fn image(&self) -> PathBuf {
            self.runtime.join("x64").join("velamen-runtime.bin")
        }

        fn write_image(&self, image: &[u8]) -> Result<()> {
            let path = self.image();
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("creating {}", parent.display()))?;
            }
            fs::write(&path, image).with_context(|| format!("writing {}", path.display()))
        }
    }

    fn build_bootstrap(layout: &Layout) -> Result<Vec<u8>> {
        let out = layout.bootstrap_dll();
        if let Some(parent) = out.parent() {
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        crate::run(
            Command::new(env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
                .args([
                    "--edition",
                    "2024",
                    "--crate-type",
                    "cdylib",
                    "--crate-name",
                    "velamen_bootstrap",
                    "--target",
                    TARGET,
                    "-C",
                    "panic=abort",
                    "-C",
                    "opt-level=2",
                    "-C",
                    "debuginfo=0",
                    "--cfg",
                    "feature=\"cdylib-nocrt\"",
                    "-C",
                    "link-arg=/NODEFAULTLIB",
                    "-C",
                    "link-arg=/NOENTRY",
                ])
                .arg(&layout.bootstrap)
                .arg("-o")
                .arg(&out),
        )?;
        fs::read(&out).with_context(|| format!("reading {}", out.display()))
    }

    fn build_runtime(layout: &Layout, release: bool, locked: bool) -> Result<Vec<u8>> {
        crate::run(&mut cargo_build(layout, "velamen-runtime", release, locked))?;
        let dll = layout.runtime_dll(release);
        fs::read(&dll).with_context(|| format!("reading {}", dll.display()))
    }

    fn build_cli(layout: &Layout, release: bool, locked: bool) -> Result<PathBuf> {
        // The image path is absolute because the target directory is.
        crate::run(
            cargo_build(layout, "velamen", release, locked)
                .env("VELAMEN_RUNTIME_X64", layout.image()),
        )?;
        let cli = layout.cli(release);
        ensure!(
            cli.is_file(),
            "cargo reported success but {} does not exist",
            cli.display()
        );
        Ok(cli)
    }

    fn cargo_build(layout: &Layout, package: &str, release: bool, locked: bool) -> Command {
        let mut command = crate::cargo();
        command
            .args(["build", "-p", package])
            .args(release.then_some("--release"))
            .args(locked.then_some("--locked"))
            .env("CARGO_TARGET_DIR", &layout.target);
        // Cargo reads `CARGO_ENCODED_RUSTFLAGS` in preference to `RUSTFLAGS`; append to
        // whichever is in use so the caller's flags survive.
        if let Some(encoded) = env::var_os("CARGO_ENCODED_RUSTFLAGS") {
            let mut encoded = encoded.to_string_lossy().into_owned();
            if !encoded.is_empty() {
                encoded.push('\x1f');
            }
            encoded.push_str("-C\x1ftarget-feature=+crt-static");
            command.env("CARGO_ENCODED_RUSTFLAGS", encoded);
        } else {
            let mut flags = env::var("RUSTFLAGS").unwrap_or_default();
            if !flags.is_empty() {
                flags.push(' ');
            }
            flags.push_str("-C target-feature=+crt-static");
            command.env("RUSTFLAGS", flags);
        }
        command
    }

    /// Returns the position-independent code and the preloader's offset in it.
    fn compose(bootstrap: &[u8], runtime: &[u8]) -> Result<(Vec<u8>, u32)> {
        let pe = PeFile::parse(bootstrap).context("parsing the bootstrap DLL")?;
        let bootstrap_entry = check_bootstrap(&pe)?;
        let mut code = flatten_bootstrap(bootstrap, &pe)?;

        let args_offset = pad(&mut code, 16)?;
        let logical_name_len = LOGICAL_NAME.encode_utf16().count();
        code.extend_from_slice(&args_template(runtime.len(), logical_name_len)?);
        let logical_offset = pad(&mut code, 2)?;
        code.extend(LOGICAL_NAME.encode_utf16().flat_map(u16::to_le_bytes));
        let inner_offset = pad(&mut code, 16)?;
        code.extend_from_slice(runtime);
        let placement = Placement {
            args_offset,
            logical_offset,
            inner_offset,
            bootstrap_entry,
        };

        // The entry stub takes the place of the bootstrap's headers, which flattening left zero.
        let stub = build_entry_stub(placement)?;
        verify_entry_stub(&stub, bootstrap_entry)?;
        code.get_mut(..stub.bytes.len())
            .context("the bootstrap image is smaller than the entry stub")?
            .copy_from_slice(&stub.bytes);

        let preloader_offset = pad(&mut code, 16)?;
        let preloader = build_preloader(preloader_offset, placement)?;
        verify_preloader(&preloader, preloader_offset, bootstrap_entry)?;
        code.extend_from_slice(&preloader.bytes);
        let preloader_offset =
            u32::try_from(preloader_offset).context("the preloader offset overflows")?;
        Ok((code, preloader_offset))
    }

    fn pad(code: &mut Vec<u8>, alignment: usize) -> Result<usize> {
        let len = align_up(code.len(), alignment)?;
        code.resize(len, 0);
        Ok(len)
    }

    /// Returns `velamen_bootstrap_main`'s RVA.
    fn check_bootstrap(pe: &PeFile<'_>) -> Result<usize> {
        ensure!(
            pe.imports()?.next().is_none() && pe.delay_imports()?.next().is_none(),
            "the bootstrap DLL must not import any module"
        );
        ensure!(
            pe.tls()?.is_none(),
            "the bootstrap DLL must not carry a TLS directory"
        );
        ensure!(
            pe.base_relocations()?.next().is_none(),
            "the bootstrap DLL must not carry base relocations"
        );
        for section in pe.sections() {
            ensure!(
                !section
                    .characteristics
                    .contains(SectionCharacteristics::WRITE),
                "bootstrap section {:?} is writable",
                section.name_bytes()
            );
            ensure!(
                BOOTSTRAP_SECTIONS.contains(&section.name_bytes()),
                "unexpected bootstrap section {:?}",
                section.name_bytes()
            );
        }
        ensure!(
            pe.sections()
                .any(|section| section.name_bytes() == b".text"),
            "the bootstrap DLL has no .text section"
        );

        let exports = pe
            .exports()
            .context("reading the bootstrap exports")?
            .context("the bootstrap DLL exports nothing")?;
        let export = exports
            .by_name(b"velamen_bootstrap_main")
            .context("looking up velamen_bootstrap_main")?
            .context("the bootstrap DLL does not export velamen_bootstrap_main")?;
        let ExportTarget::Rva(entry_rva) = export.target else {
            bail!("velamen_bootstrap_main is forwarded instead of defined");
        };
        let entry = usize::try_from(entry_rva).context("bootstrap entry RVA overflows")?;
        let size_of_image = usize::try_from(pe.optional_header().size_of_image)
            .context("bootstrap SizeOfImage overflows")?;
        ensure!(
            entry < size_of_image,
            "velamen_bootstrap_main at {entry:#x} lies outside the image"
        );
        ensure!(
            pe.section_for_rva(entry_rva)
                .is_some_and(|(_, section)| section
                    .characteristics
                    .contains(SectionCharacteristics::EXECUTE)),
            "velamen_bootstrap_main does not lie in executable code"
        );
        Ok(entry)
    }

    fn flatten_bootstrap(bootstrap: &[u8], pe: &PeFile<'_>) -> Result<Vec<u8>> {
        let size_of_image = usize::try_from(pe.optional_header().size_of_image)
            .context("bootstrap SizeOfImage overflows")?;
        let mut code = vec![0u8; size_of_image];
        for section in pe.sections() {
            let start = usize::try_from(section.virtual_address)
                .context("bootstrap section RVA overflows")?;
            let len = usize::try_from(section.file_backed_size())
                .context("bootstrap section size overflows")?;
            if len == 0 {
                continue;
            }
            let raw_start = usize::try_from(section.pointer_to_raw_data)
                .context("bootstrap raw offset overflows")?;
            let raw_end = raw_start
                .checked_add(len)
                .context("bootstrap raw range overflows")?;
            let source = bootstrap
                .get(raw_start..raw_end)
                .context("bootstrap raw data lies outside the file")?;
            let end = start
                .checked_add(len)
                .context("bootstrap virtual range overflows")?;
            let destination = code
                .get_mut(start..end)
                .context("bootstrap section lies outside SizeOfImage")?;
            destination.copy_from_slice(source);
        }
        Ok(code)
    }

    /// Runtime-only fields stay zero: the entry stub and the preloader fill the pointers, and
    /// the bootstrap fills a zero `main_image_base` from the process environment block.
    fn args_template(inner_length: usize, logical_name_len: usize) -> Result<Vec<u8>> {
        let mut template = vec![0u8; ARGS_SIZE];
        put(
            &mut template,
            offset_of!(BootstrapArgs, size),
            u32::try_from(ARGS_SIZE)?.to_le_bytes(),
        )?;
        put(
            &mut template,
            offset_of!(BootstrapArgs, inner_length),
            u64::try_from(inner_length)?.to_le_bytes(),
        )?;
        put(
            &mut template,
            offset_of!(BootstrapArgs, logical_name_len),
            u64::try_from(logical_name_len)?.to_le_bytes(),
        )?;
        Ok(template)
    }

    const ARGS_SIZE: usize = size_of::<BootstrapArgs>();
    // The entry stub and the preloader copy the template with `rep movsq`.
    const _: () = assert!(ARGS_SIZE.is_multiple_of(8));

    /// `push rbp; push rsi; push rdi; mov rbp, rsp; mov [rbp + 32], rcx; mov [rbp + 40], rdx;
    /// mov [rbp + 48], r8`: the preloader keeps the loader's arguments in their home space,
    /// above its return address and the three pushes.
    const SAVE_ARGUMENTS: [u8; 18] = [
        0x55, 0x56, 0x57, 0x48, 0x89, 0xE5, 0x48, 0x89, 0x4D, 0x20, 0x48, 0x89, 0x55, 0x28, 0x4C,
        0x89, 0x45, 0x30,
    ];
    /// `mov eax, [rcx + 0x3C]; mov eax, [rcx + rax + 0xD0]; mov rax, [rcx + rax + 0x18];
    /// mov [rbp + 56], rax`: with `rcx` the image base, the preloader keeps the loader's callback
    /// array, through `e_lfanew`, the PE32+ TLS directory entry and its `AddressOfCallBacks`,
    /// in the last home slot, before any package module can change the directory.
    const KEEP_ARRAY: [u8; 19] = [
        0x8B, 0x41, 0x3C, 0x8B, 0x84, 0x01, 0xD0, 0x00, 0x00, 0x00, 0x48, 0x8B, 0x44, 0x01, 0x18,
        0x48, 0x89, 0x45, 0x38,
    ];
    /// `cmp edx, 1; jne rel32`: the preloader starts the runtime only for `DLL_PROCESS_ATTACH`.
    const ON_PROCESS_ATTACH: [u8; 5] = [0x83, 0xFA, 0x01, 0x0F, 0x85];
    /// `lea rax, [rbp + 56]`: where the preloader keeps the address of the first slot, which it
    /// passes in `BootstrapArgs::first_tls_slot`.
    const KEPT_FIRST_SLOT: [u8; 4] = [0x48, 0x8D, 0x45, 0x38];
    /// `mov rax, [rbp + 56]; mov r10, [rax]`: `r10` is what the first slot of the kept array
    /// holds, or what the runtime pointed the kept address at instead.
    const READ_FIRST_SLOT: [u8; 7] = [0x48, 0x8B, 0x45, 0x38, 0x4C, 0x8B, 0x10];
    /// `cmp r10, r11; jne +3; xor r10d, r10d; mov rcx, [rbp + 32]; mov rdx, [rbp + 40];
    /// mov r8, [rbp + 48]; mov rsp, rbp; pop rdi; pop rsi; pop rbp; test r10, r10; jz +3;
    /// jmp r10; xor eax, eax; ret`: with `r10` what the first slot holds and `r11` the
    /// preloader, the preloader leaves to the slot's callback with the loader's arguments, as
    /// the loader would call it, or returns to the loader when the slot is empty or holds the
    /// preloader.
    const CONTINUE_TO_CALLBACK: [u8; 37] = [
        0x4D, 0x39, 0xDA, 0x75, 0x03, 0x45, 0x31, 0xD2, 0x48, 0x8B, 0x4D, 0x20, 0x48, 0x8B, 0x55,
        0x28, 0x4C, 0x8B, 0x45, 0x30, 0x48, 0x89, 0xEC, 0x5F, 0x5E, 0x5D, 0x4D, 0x85, 0xD2, 0x74,
        0x03, 0x41, 0xFF, 0xE2, 0x31, 0xC0, 0xC3,
    ];
    /// `and rsp, -16`.
    const ALIGN_STACK: [u8; 4] = [0x48, 0x83, 0xE4, 0xF0];
    /// `pop rdi; pop rsi; jmp rax`: the entry stub's jump to the original entry point.
    const JUMP_TO_ENTRY: [u8; 4] = [0x5F, 0x5E, 0xFF, 0xE0];

    /// The entry stub or the preloader, and where its bootstrap call sits, relative to its
    /// first byte.
    struct Routine {
        bytes: Vec<u8>,
        call_offset: usize,
    }

    /// Offsets in the runtime code.
    #[derive(Clone, Copy)]
    struct Placement {
        args_offset: usize,
        logical_offset: usize,
        inner_offset: usize,
        bootstrap_entry: usize,
    }

    /// At entry `rsp` is 8 modulo 16 and the loader's return address is at `[rsp]`. The entry
    /// stub adds the descriptor's `original_entry_point`, before the code, to the main image
    /// base from the PEB and keeps that jump target on its own stack across the bootstrap
    /// call. It preserves `rsi` and `rdi` around the `rep movsq` that copies the argument
    /// template, so the original entry point sees the nonvolatile registers unchanged.
    fn build_entry_stub(placement: Placement) -> Result<Routine> {
        // The argument block lies above the call's shadow space, the jump target above it.
        const ARGS_AT: usize = 32;
        let field = |offset: usize| -> Result<u32> {
            u32::try_from(ARGS_AT + offset).context("entry stub frame overflows")
        };
        let jump_slot = field(ARGS_SIZE)?;
        // After the return address and two pushes, a frame of 8 modulo 16 aligns the call.
        let frame = align_up(ARGS_AT + ARGS_SIZE + 8, 8)?;
        let frame = if frame % 16 == 8 { frame } else { frame + 8 };
        let frame = u32::try_from(frame).context("entry stub frame overflows")?;

        let mut emitter = Emitter::default();
        emitter.load_entry_context()?;
        emitter.mov_ecx_rdx_disp(descriptor_field(DESCRIPTOR_ORIGINAL_ENTRY_POINT)?);
        // rax += the original entry point
        emitter.bytes(&[0x48, 0x01, 0xC8]);
        // push rsi; push rdi
        emitter.bytes(&[0x56, 0x57]);
        emitter.sub_rsp(frame);
        emitter.mov_rsp_rax(jump_slot);
        emitter.copy_template(placement.args_offset, field(0)?)?;
        emitter.rip_lea(0x05, placement.inner_offset)?;
        emitter.mov_rsp_rax(field(offset_of!(BootstrapArgs, inner_bytes))?);
        emitter.rip_lea(0x05, placement.logical_offset)?;
        emitter.mov_rsp_rax(field(offset_of!(BootstrapArgs, logical_name))?);
        emitter.lea_rsp(0x8C, field(0)?);
        let call_offset = emitter.call_bootstrap(placement.bootstrap_entry)?;
        emitter.mov_rax_rsp(jump_slot);
        emitter.add_rsp(frame);
        emitter.bytes(&JUMP_TO_ENTRY);
        Ok(Routine {
            bytes: emitter.code,
            call_offset,
        })
    }

    /// The loader calls every TLS callback with `(dll, reason, reserved)` in `rcx`, `edx`
    /// and `r8`; only `DLL_PROCESS_ATTACH` starts the runtime. The callback's stack alignment
    /// is not fixed, so the preloader, whose first byte lies at `base`, aligns `rsp` itself and
    /// makes the same `BootstrapArgs` call as the entry stub. Then, for every reason, it leaves
    /// to the callback the first slot of the loader's callback array holds, if any and not the
    /// preloader, with the loader's arguments and the loader's return address, so that callback
    /// runs as the loader would run it: the runtime gives the slot back what it held before the
    /// package modules initialize, and their `DllMain` may then change it. The array is the one
    /// the TLS directory named on entry, which the loader keeps reading whatever a package
    /// module later writes to the directory. The runtime reads the slot once the package
    /// modules have initialized, as the loader would, and points where the preloader keeps its
    /// address at what it found, so the preloader never reads a slot a module made unreadable.
    /// It preserves the nonvolatile registers it uses.
    fn build_preloader(base: usize, placement: Placement) -> Result<Routine> {
        let frame = u32::try_from(align_up(ARGS_SIZE, 16)?).context("preloader frame overflows")?;
        let field = |offset: usize| -> Result<u32> {
            u32::try_from(offset).context("argument field offset overflows")
        };

        let mut emitter = Emitter::new(base);
        emitter.bytes(&SAVE_ARGUMENTS);
        emitter.bytes(&KEEP_ARRAY);
        emitter.bytes(&ON_PROCESS_ATTACH);
        let skip = emitter.position();
        emitter.bytes(&[0; 4]);
        emitter.load_entry_context()?;
        emitter.bytes(&ALIGN_STACK);
        emitter.sub_rsp(frame);
        emitter.copy_template(placement.args_offset, 0)?;
        emitter.mov_rsp_rax(field(offset_of!(BootstrapArgs, main_image_base))?);
        emitter.lea_rax_rdx_disp(
            u32::try_from(placement.inner_offset).context("inner DLL offset overflows")?,
        );
        emitter.mov_rsp_rax(field(offset_of!(BootstrapArgs, inner_bytes))?);
        emitter.lea_rax_rdx_disp(
            u32::try_from(placement.logical_offset).context("logical name offset overflows")?,
        );
        emitter.mov_rsp_rax(field(offset_of!(BootstrapArgs, logical_name))?);
        emitter.bytes(&KEPT_FIRST_SLOT);
        emitter.mov_rsp_rax(field(offset_of!(BootstrapArgs, first_tls_slot))?);
        // lea rcx, [rsp]
        emitter.bytes(&[0x48, 0x8D, 0x0C, 0x24]);
        let call_offset = emitter.call_bootstrap(placement.bootstrap_entry)?;
        let continued = emitter.position();
        emitter.patch_relative(skip, i64::try_from(continued)?)?;
        emitter.load_entry_context()?;
        emitter.bytes(&READ_FIRST_SLOT);
        emitter.bytes(&lea_r11_rdx(
            u32::try_from(base).context("preloader offset overflows")?,
        ));
        emitter.bytes(&CONTINUE_TO_CALLBACK);
        Ok(Routine {
            bytes: emitter.code,
            call_offset,
        })
    }

    /// `lea r11, [rdx + displacement]`: with `rdx` the code's first byte, the preloader's own.
    fn lea_r11_rdx(displacement: u32) -> [u8; 7] {
        let [a, b, c, d] = displacement.to_le_bytes();
        [0x4C, 0x8D, 0x9A, a, b, c, d]
    }

    /// The displacement from the code's first byte to the descriptor field at `offset`: the
    /// descriptor starts the added section, the code lies at `RUNTIME_CODE_OFFSET` in it.
    fn descriptor_field(offset: usize) -> Result<i32> {
        let displacement = i64::try_from(offset)? - i64::from(RUNTIME_CODE_OFFSET);
        i32::try_from(displacement).context("descriptor field offset overflows")
    }

    fn verify_entry_stub(stub: &Routine, bootstrap_entry: usize) -> Result<()> {
        verify_call(stub, 0, bootstrap_entry, "the entry stub")?;
        ensure!(
            stub.bytes.ends_with(&JUMP_TO_ENTRY),
            "the entry stub does not jump back to the original entry point"
        );
        Ok(())
    }

    fn verify_preloader(preloader: &Routine, base: usize, bootstrap_entry: usize) -> Result<()> {
        let kept = SAVE_ARGUMENTS.len() + KEEP_ARRAY.len();
        let attach = kept + ON_PROCESS_ATTACH.len();
        ensure!(
            preloader.bytes.starts_with(&SAVE_ARGUMENTS)
                && preloader.bytes.get(SAVE_ARGUMENTS.len()..kept) == Some(&KEEP_ARRAY[..]),
            "the preloader does not keep the loader's callback array on entry"
        );
        ensure!(
            preloader.bytes.get(kept..attach) == Some(&ON_PROCESS_ATTACH[..]),
            "the preloader does not start the runtime only on DLL_PROCESS_ATTACH"
        );
        // The other reasons skip to where the call returns.
        let skip = preloader
            .bytes
            .get(attach..)
            .and_then(<[u8]>::first_chunk)
            .map(|displacement| i32::from_le_bytes(*displacement))
            .context("the preloader's jump is truncated")?;
        ensure!(
            i64::try_from(attach + 4)? + i64::from(skip)
                == i64::try_from(preloader.call_offset + 11)?,
            "the preloader does not skip the bootstrap call for other reasons"
        );
        ensure!(
            contains(&preloader.bytes, &ALIGN_STACK),
            "the preloader does not align the stack"
        );
        let passes_first_slot = [
            &KEPT_FIRST_SLOT[..],
            &[0x48, 0x89, 0x84, 0x24],
            &u32::try_from(offset_of!(BootstrapArgs, first_tls_slot))?.to_le_bytes(),
        ]
        .concat();
        ensure!(
            contains(&preloader.bytes, &passes_first_slot),
            "the preloader does not pass where it keeps the first slot's address"
        );
        verify_call(preloader, base, bootstrap_entry, "the preloader")?;
        let continued = preloader
            .bytes
            .len()
            .saturating_sub(CONTINUE_TO_CALLBACK.len());
        let self_lea = continued.saturating_sub(7);
        ensure!(
            preloader.bytes.ends_with(&CONTINUE_TO_CALLBACK)
                && preloader
                    .bytes
                    .get(self_lea.saturating_sub(READ_FIRST_SLOT.len())..self_lea)
                    == Some(&READ_FIRST_SLOT[..])
                && preloader.bytes.get(self_lea..continued)
                    == Some(&lea_r11_rdx(u32::try_from(base)?)[..]),
            "the preloader does not continue to the callback in the first slot"
        );
        Ok(())
    }

    fn contains(code: &[u8], sequence: &[u8]) -> bool {
        code.windows(sequence.len())
            .any(|window| window == sequence)
    }

    fn verify_call(
        routine: &Routine,
        base: usize,
        bootstrap_entry: usize,
        name: &str,
    ) -> Result<()> {
        let at = routine.call_offset;
        ensure!(
            routine.bytes.get(at) == Some(&0xE8),
            "{name} does not call the bootstrap"
        );
        let displacement = i32::from_le_bytes(
            *routine
                .bytes
                .get(at + 1..)
                .and_then(<[u8]>::first_chunk)
                .with_context(|| format!("{name}'s call is truncated"))?,
        );
        let target = i64::try_from(base + at + 5)? + i64::from(displacement);
        ensure!(
            target == i64::try_from(bootstrap_entry)?,
            "{name} calls {target:#x}, not velamen_bootstrap_main at {bootstrap_entry:#x}"
        );
        Ok(())
    }

    /// `base` is where the first byte will lie in the runtime code, so RIP-relative targets
    /// are code offsets.
    #[derive(Default)]
    struct Emitter {
        code: Vec<u8>,
        base: usize,
    }

    impl Emitter {
        fn new(base: usize) -> Self {
            Self {
                code: Vec::new(),
                base,
            }
        }

        fn position(&self) -> usize {
            self.base + self.code.len()
        }

        fn bytes(&mut self, bytes: &[u8]) {
            self.code.extend_from_slice(bytes);
        }

        /// `rax` = the main image base from the PEB, `rdx` = the code's first byte.
        fn load_entry_context(&mut self) -> Result<()> {
            // mov rax, gs:[0x60]; mov rax, [rax + 0x10]
            self.bytes(&[0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00]);
            self.bytes(&[0x48, 0x8B, 0x40, 0x10]);
            self.rip_lea(0x15, 0)
        }

        /// Copies the argument template at the code offset `template` to `[rsp + at]`.
        fn copy_template(&mut self, template: usize, at: u32) -> Result<()> {
            self.rip_lea(0x35, template)?;
            self.lea_rsp(0xBC, at);
            self.mov_ecx_imm(u32::try_from(ARGS_SIZE / 8)?);
            // rep movsq
            self.bytes(&[0xF3, 0x48, 0xA5]);
            Ok(())
        }

        /// Returns the call's offset in the routine. A nonzero bootstrap return traps: the
        /// program never continues without the runtime.
        fn call_bootstrap(&mut self, target: usize) -> Result<usize> {
            let at = self.position();
            self.bytes(&[0xE8]);
            let displacement = self.position();
            self.bytes(&[0; 4]);
            self.patch_relative(displacement, i64::try_from(target)?)?;
            // test eax, eax; jz +2; ud2
            self.bytes(&[0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B]);
            Ok(at - self.base)
        }

        fn rip_lea(&mut self, modrm: u8, target: usize) -> Result<()> {
            self.bytes(&[0x48, 0x8D, modrm]);
            let at = self.position();
            self.bytes(&[0; 4]);
            self.patch_relative(at, i64::try_from(target)?)
        }

        fn lea_rax_rdx_disp(&mut self, displacement: u32) {
            self.bytes(&[0x48, 0x8D, 0x82]);
            self.bytes(&displacement.to_le_bytes());
        }

        fn mov_ecx_rdx_disp(&mut self, displacement: i32) {
            self.bytes(&[0x8B, 0x8A]);
            self.bytes(&displacement.to_le_bytes());
        }

        fn mov_ecx_imm(&mut self, value: u32) {
            self.bytes(&[0xB9]);
            self.bytes(&value.to_le_bytes());
        }

        fn sub_rsp(&mut self, value: u32) {
            self.bytes(&[0x48, 0x81, 0xEC]);
            self.bytes(&value.to_le_bytes());
        }

        fn add_rsp(&mut self, value: u32) {
            self.bytes(&[0x48, 0x81, 0xC4]);
            self.bytes(&value.to_le_bytes());
        }

        fn mov_rsp_rax(&mut self, displacement: u32) {
            self.bytes(&[0x48, 0x89, 0x84, 0x24]);
            self.bytes(&displacement.to_le_bytes());
        }

        fn mov_rax_rsp(&mut self, displacement: u32) {
            self.bytes(&[0x48, 0x8B, 0x84, 0x24]);
            self.bytes(&displacement.to_le_bytes());
        }

        fn lea_rsp(&mut self, modrm: u8, displacement: u32) {
            self.bytes(&[0x48, 0x8D, modrm, 0x24]);
            self.bytes(&displacement.to_le_bytes());
        }

        fn patch_relative(&mut self, at: usize, target: i64) -> Result<()> {
            let from_end = at.checked_add(4).context("displacement overflows")?;
            let displacement = target
                .checked_sub(i64::try_from(from_end)?)
                .context("displacement overflows")?;
            let displacement = i32::try_from(displacement).context("displacement overflows")?;
            let start = at
                .checked_sub(self.base)
                .context("displacement precedes the code")?;
            let end = from_end
                .checked_sub(self.base)
                .context("displacement precedes the code")?;
            let slot = self
                .code
                .get_mut(start..end)
                .context("displacement lies outside the code")?;
            slot.copy_from_slice(&displacement.to_le_bytes());
            Ok(())
        }
    }

    fn put<const N: usize>(buffer: &mut [u8], at: usize, bytes: [u8; N]) -> Result<()> {
        *buffer
            .get_mut(at..)
            .and_then(<[u8]>::first_chunk_mut)
            .context("field lies outside BootstrapArgs")? = bytes;
        Ok(())
    }

    fn align_up(value: usize, alignment: usize) -> Result<usize> {
        ensure!(
            alignment.is_power_of_two(),
            "alignment is not a power of two"
        );
        value
            .checked_next_multiple_of(alignment)
            .context("alignment overflows")
    }

    /// Checks that the packer reads back what was encoded, so a header it would reject ends
    /// the build instead of producing an unusable file.
    fn encode(code: &[u8], preloader: u32) -> Result<Vec<u8>> {
        let image = encode_runtime_image(Arch::X64, Some(0), Some(preloader), code)
            .context("encoding the runtime image")?;
        let parsed = RuntimeImage::parse(&image).context("parsing the generated runtime image")?;
        ensure!(
            parsed.arch() == Arch::X64
                && parsed.entry() == Some(0)
                && parsed.preloader() == Some(preloader)
                && parsed.code() == code,
            "the runtime image does not round-trip"
        );
        Ok(image)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const PLACEMENT: Placement = Placement {
            args_offset: 0x9000,
            logical_offset: 0x9100,
            inner_offset: 0x9200,
            bootstrap_entry: 0x75D0,
        };

        /// `mov ecx, [rdx - 64]`: the descriptor's original entry point, 64 bytes before the
        /// code.
        const READ_ORIGINAL_ENTRY: [u8; 6] = [0x8B, 0x8A, 0xC0, 0xFF, 0xFF, 0xFF];

        #[test]
        fn the_entry_stub_calls_the_bootstrap_and_jumps_through_rax() {
            let stub = build_entry_stub(PLACEMENT).unwrap();
            verify_entry_stub(&stub, 0x75D0).unwrap();
            assert!(
                contains(&stub.bytes, &READ_ORIGINAL_ENTRY),
                "{:02X?}",
                stub.bytes
            );
        }

        #[test]
        fn the_code_base_lea_points_at_the_first_byte() {
            let stub = build_entry_stub(PLACEMENT).unwrap();
            // The `lea rdx, [rip+disp32]` sits after the two PEB instructions.
            let at = 9 + 4 + 3;
            assert_eq!(
                stub.bytes.get(..at),
                Some(
                    [
                        0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00, 0x48, 0x8B, 0x40,
                        0x10, 0x48, 0x8D, 0x15
                    ]
                    .as_slice()
                )
            );
            let displacement = i32::from_le_bytes(*stub.bytes[at..].first_chunk().unwrap());
            let target = i64::try_from(at).unwrap() + 4 + i64::from(displacement);
            assert_eq!(target, 0);
        }

        #[test]
        fn the_preloader_calls_the_bootstrap_on_process_attach() {
            let base = 0x9A00;
            let preloader = build_preloader(base, PLACEMENT).unwrap();
            verify_preloader(&preloader, base, 0x75D0).unwrap();
            // A product started by its TLS callback keeps its entry point, and continues to
            // the callback in the first slot unless the slot holds the preloader:
            // `lea r11, [rdx + 0x9A00]`.
            assert!(
                !contains(&preloader.bytes, &READ_ORIGINAL_ENTRY),
                "{:02X?}",
                preloader.bytes
            );
            let continued = preloader.bytes.len() - CONTINUE_TO_CALLBACK.len();
            assert_eq!(
                preloader.bytes[continued - 7..continued],
                [0x4C, 0x8D, 0x9A, 0x00, 0x9A, 0x00, 0x00]
            );
            // lea rax, [rdx + 0x9200], the inner DLL
            assert!(contains(
                &preloader.bytes,
                &[0x48, 0x8D, 0x82, 0x00, 0x92, 0x00, 0x00]
            ));
        }

        #[test]
        fn the_template_only_carries_sizes_and_zeroes() {
            let template = args_template(1234, 17).unwrap();
            assert_eq!(template.len(), size_of::<BootstrapArgs>());
            let at = |offset: usize| &template[offset..];
            assert_eq!(
                u32::from_le_bytes(*at(offset_of!(BootstrapArgs, size)).first_chunk().unwrap()),
                u32::try_from(size_of::<BootstrapArgs>()).unwrap()
            );
            assert_eq!(
                u64::from_le_bytes(
                    *at(offset_of!(BootstrapArgs, inner_length))
                        .first_chunk()
                        .unwrap()
                ),
                1234
            );
            assert_eq!(
                u64::from_le_bytes(
                    *at(offset_of!(BootstrapArgs, logical_name_len))
                        .first_chunk()
                        .unwrap()
                ),
                17
            );
            assert_eq!(
                *at(offset_of!(BootstrapArgs, flags)).first_chunk().unwrap(),
                [0; 4]
            );
            for field in [
                offset_of!(BootstrapArgs, main_image_base),
                offset_of!(BootstrapArgs, inner_bytes),
                offset_of!(BootstrapArgs, logical_name),
                offset_of!(BootstrapArgs, inner_base_out),
                offset_of!(BootstrapArgs, last_error_out),
                offset_of!(BootstrapArgs, first_tls_slot),
            ] {
                assert_eq!(template.get(field..field + 8).unwrap(), [0; 8]);
            }
        }
    }
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
pub(crate) fn run(_: &std::path::Path, _: bool, _: bool) -> Result<()> {
    bail!("building the x64 runtime image requires a Windows x64 host")
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) use build::run;
