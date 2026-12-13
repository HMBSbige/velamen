//! Failures before the inner module is reached; it reports its own.

use core::ffi::CStr;
use core::ptr;

use crate::api::{self, CoreApis};
use crate::args::BootstrapArgs;
use crate::error::BootstrapError;
use crate::nt::{Bool, GetCurrentProcessFn, Handle};
use crate::pe::{DOS_HEADER_LEN, E_LFANEW, NT_HEADERS_FIXED_LEN, optional_header, to_usize};
use crate::view::ImageView;
use crate::wide;

const EXIT_UNUSABLE: u32 = 220;
const SUBSYSTEM_WINDOWS_GUI: u16 = 2;
const STD_ERROR_HANDLE: u32 = 0xFFFF_FFF4;
const MB_ICONERROR: u32 = 0x0000_0010;
/// Longest message, including the NUL.
const MESSAGE_UNITS: usize = 96;

type GetStdHandleFn = unsafe extern "system" fn(u32) -> Handle;
type MessageBoxWFn = unsafe extern "system" fn(Handle, *const u16, *const u16, u32) -> i32;
type TerminateProcessFn = unsafe extern "system" fn(Handle, u32) -> Bool;

/// A channel that cannot be resolved is skipped rather than replaced by the other one. The
/// process then ends at once, as the runtime ends it on its own failures: `ExitProcess` would
/// run the entry's TLS callbacks and the `DllMain` of its imports for the detach.
pub(crate) fn fail(error: BootstrapError, args: *const BootstrapArgs) -> ! {
    let declared = if args.is_null() {
        0
    } else {
        // SAFETY: the entry stub passes the argument block it built in its own frame.
        unsafe { (*args).main_image_base }
    };
    let base = if declared == 0 {
        crate::run::current_image_base()
    } else {
        declared
    };
    end(error, base, true)
}

/// As [`fail`] on a thread where Windows is loading modules, with the report on stderr whatever
/// the subsystem. An error box cannot be shown under the loader lock, where it would load
/// modules inside a load and block every other load until closed; a GUI program whose stderr
/// goes nowhere ends without the report.
pub(crate) fn fail_while_loading(error: BootstrapError) -> ! {
    end(error, crate::run::current_image_base(), false)
}

fn end(error: BootstrapError, base: usize, boxed: bool) -> ! {
    let code = error.code();
    let Ok(apis) = api::core() else { trap() };
    let quit = Quit::resolve(&apis);
    if boxed && subsystem(base) == SUBSYSTEM_WINDOWS_GUI {
        if let Some(message_box) = quit.message_box {
            let text = utf16(&message(code));
            let title = utf16(b"Velamen\0");
            // SAFETY: both strings are NUL-terminated and live for the call.
            unsafe { message_box(ptr::null_mut(), text.as_ptr(), title.as_ptr(), MB_ICONERROR) };
        }
    } else if let (Some(get_std_handle), Some(write_file)) = (quit.get_std_handle, quit.write_file)
    {
        // SAFETY: GetStdHandle has no preconditions.
        let handle = unsafe { get_std_handle(STD_ERROR_HANDLE) };
        if !handle.is_null() && handle.addr() != usize::MAX {
            let text = message(code);
            let length = text.iter().position(|byte| *byte == 0).unwrap_or(0);
            let length = u32::try_from(length).unwrap_or(0);
            let mut written = 0u32;
            // SAFETY: `text` is readable for `length` bytes and `written` is writable.
            unsafe {
                write_file(
                    handle,
                    text.as_ptr(),
                    length,
                    &raw mut written,
                    ptr::null_mut(),
                );
            }
        }
    }
    if let (Some(current_process), Some(terminate_process)) =
        (quit.get_current_process, quit.terminate_process)
    {
        // SAFETY: GetCurrentProcess has no preconditions.
        let process = unsafe { current_process() };
        // SAFETY: the pseudo handle names this process, which may end itself.
        unsafe { terminate_process(process, EXIT_UNUSABLE) };
    }
    trap()
}

struct Quit {
    get_std_handle: Option<GetStdHandleFn>,
    write_file: Option<crate::nt::WriteFileFn>,
    message_box: Option<MessageBoxWFn>,
    get_current_process: Option<GetCurrentProcessFn>,
    terminate_process: Option<TerminateProcessFn>,
}

impl Quit {
    /// A minimal process may lack user32 or even kernel32.
    fn resolve(core: &CoreApis) -> Self {
        let kernel32 = api::module(core, b"kernel32.dll");
        let user32 = api::module(core, b"user32.dll");
        let kernel32_export = |name: &CStr| match kernel32 {
            Some(module) => api::lookup(core, module, name),
            None => ptr::null_mut(),
        };
        Self {
            get_std_handle: api::function(kernel32_export(c"GetStdHandle")),
            write_file: api::function(kernel32_export(c"WriteFile")),
            get_current_process: api::function(kernel32_export(c"GetCurrentProcess")),
            terminate_process: api::function(kernel32_export(c"TerminateProcess")),
            message_box: user32
                .and_then(|module| api::function(api::lookup(core, module, c"MessageBoxW"))),
        }
    }
}

fn subsystem(base: usize) -> u16 {
    let Some(header) = ImageView::new(base, 0x1000) else {
        return 0;
    };
    let Some(nt_offset) = header
        .u32(E_LFANEW)
        .map(to_usize)
        .filter(|&offset| offset >= DOS_HEADER_LEN)
    else {
        return 0;
    };
    let optional = nt_offset + NT_HEADERS_FIXED_LEN;
    header
        .u16(optional + optional_header::SUBSYSTEM)
        .unwrap_or(0)
}

fn message(code: u32) -> [u8; MESSAGE_UNITS] {
    const PREFIX: &[u8] = b"Velamen: the product could not start its runtime (0x";
    const SUFFIX: &[u8] = b"). The product cannot be used.";
    let hex = hex(code);
    let bytes = PREFIX.iter().chain(&hex).chain(SUFFIX).copied();
    let mut text = [0u8; MESSAGE_UNITS];
    for (slot, byte) in text.iter_mut().take(MESSAGE_UNITS - 1).zip(bytes) {
        *slot = byte;
    }
    text
}

fn hex(mut value: u32) -> [u8; 8] {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    core::array::from_fn(|_| {
        value = value.rotate_left(4);
        DIGITS.get(to_usize(value & 0xF)).copied().unwrap_or(b'0')
    })
}

/// `text` fits: it is a message or the title.
fn utf16(text: &[u8]) -> [u16; MESSAGE_UNITS] {
    let mut units = [0u16; MESSAGE_UNITS];
    let _ = wide::ascii(&mut units, 0, text);
    units
}

pub(crate) fn trap() -> ! {
    // SAFETY: `ud2` raises an illegal-instruction exception; there is no continuation.
    unsafe { core::arch::asm!("ud2", options(noreturn)) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_message_names_the_failing_stage() {
        let text = message(0xE1B0_000A);
        let end = text
            .iter()
            .position(|byte| *byte == 0)
            .expect("a terminator");
        assert_eq!(
            &text[..end],
            b"Velamen: the product could not start its runtime (0xE1B0000A). The product cannot be used."
        );
    }
}
