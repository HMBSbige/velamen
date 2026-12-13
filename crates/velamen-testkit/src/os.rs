use std::io;

/// The calling thread's `GetLastError` value.
pub fn last_error() -> u32 {
    io::Error::last_os_error()
        .raw_os_error()
        .map_or(0, i32::cast_unsigned)
}
