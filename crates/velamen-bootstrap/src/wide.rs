//! ASCII text written as UTF-16 into the fixed buffers of names that Windows functions take.
//! Each function writes at `at` and returns where the text ends, or `None` where it does not
//! fit.

pub(crate) fn ascii(buffer: &mut [u16], at: usize, text: &[u8]) -> Option<usize> {
    let end = at.checked_add(text.len())?;
    for (slot, byte) in buffer.get_mut(at..end)?.iter_mut().zip(text) {
        *slot = u16::from(*byte);
    }
    Some(end)
}

/// `value` in decimal, without leading zeros.
pub(crate) fn decimal(buffer: &mut [u16], at: usize, mut value: u32) -> Option<usize> {
    let mut digits = [0u8; 10];
    let mut start = digits.len();
    for slot in digits.iter_mut().rev() {
        *slot = b'0' + u8::try_from(value % 10).ok()?;
        start -= 1;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    ascii(buffer, at, digits.get(start..)?)
}

/// `value` as sixteen lowercase hexadecimal digits.
pub(crate) fn hex(buffer: &mut [u16], at: usize, mut value: u64) -> Option<usize> {
    let end = at.checked_add(16)?;
    for slot in buffer.get_mut(at..end)? {
        value = value.rotate_left(4);
        let digit = u8::try_from(value & 0xF).ok()?;
        *slot = u16::from(if digit < 10 {
            b'0' + digit
        } else {
            b'a' - 10 + digit
        });
    }
    Some(end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_are_written_after_the_text() {
        let mut buffer = [0u16; 40];
        let mut end = ascii(&mut buffer, 0, b"a-").unwrap();
        end = decimal(&mut buffer, end, 0).unwrap();
        end = ascii(&mut buffer, end, b"-").unwrap();
        end = decimal(&mut buffer, end, u32::MAX).unwrap();
        end = ascii(&mut buffer, end, b"-").unwrap();
        end = hex(&mut buffer, end, 0x0123_4567_89AB_CDEF).unwrap();
        let expected = "a-0-4294967295-0123456789abcdef";
        assert!(buffer[..end].iter().copied().eq(expected.encode_utf16()));
        assert_eq!(buffer[end], 0);
    }

    #[test]
    fn text_that_does_not_fit_is_refused() {
        let mut buffer = [0u16; 4];
        assert_eq!(ascii(&mut buffer, 2, b"ab"), Some(4));
        assert_eq!(ascii(&mut buffer, 3, b"ab"), None);
        assert_eq!(decimal(&mut buffer, 0, 12_345), None);
        assert_eq!(hex(&mut buffer, 0, 0), None);
    }
}
