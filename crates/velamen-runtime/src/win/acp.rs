//! Conversions use the default flags, as the `A` functions do, so a character the code page
//! cannot represent becomes its default character instead of failing the conversion.

use std::ptr;

use velamen_status::Win32Error;
use windows_sys::Win32::Foundation::ERROR_NO_UNICODE_TRANSLATION;
use windows_sys::Win32::Globalization::{CP_ACP, MultiByteToWideChar, WideCharToMultiByte};

use super::hook::abi::last_error;

pub(crate) fn to_wide(bytes: &[u8]) -> Result<Vec<u16>, Win32Error> {
    convert(bytes.len(), |length, wide| {
        // SAFETY: `bytes` holds `length` bytes, and `wide` holds as many units as its length
        // passes; with zero the call only returns the number it needs.
        unsafe {
            MultiByteToWideChar(
                CP_ACP,
                0,
                bytes.as_ptr(),
                length,
                wide.as_mut_ptr(),
                len_i32(wide),
            )
        }
    })
}

pub(crate) fn to_ansi(units: &[u16]) -> Result<Vec<u8>, Win32Error> {
    convert(units.len(), |length, ansi| {
        // SAFETY: `units` holds `length` units, and `ansi` holds as many bytes as its length
        // passes; with zero the call only returns the number it needs.
        unsafe {
            WideCharToMultiByte(
                CP_ACP,
                0,
                units.as_ptr(),
                length,
                ansi.as_mut_ptr(),
                len_i32(ansi),
                ptr::null(),
                ptr::null_mut(),
            )
        }
    })
}

/// Sizes the output of `call(length, output)`, a conversion of `input_len` elements, with an
/// empty output, then converts into one of that size.
fn convert<T: Copy + Default>(
    input_len: usize,
    call: impl Fn(i32, &mut [T]) -> i32,
) -> Result<Vec<T>, Win32Error> {
    if input_len == 0 {
        return Ok(Vec::new());
    }
    let length = i32::try_from(input_len).map_err(|_| Win32Error::INVALID_PARAMETER)?;
    let needed = call(length, &mut []);
    let size = usize::try_from(needed)
        .ok()
        .filter(|&size| size != 0)
        .ok_or_else(failure)?;
    let mut output = vec![T::default(); size];
    if call(length, &mut output) != needed {
        return Err(failure());
    }
    Ok(output)
}

fn len_i32<T>(buffer: &[T]) -> i32 {
    i32::try_from(buffer.len()).unwrap_or(i32::MAX)
}

fn failure() -> Win32Error {
    match last_error() {
        0 => Win32Error(ERROR_NO_UNICODE_TRANSLATION),
        code => Win32Error(code),
    }
}
