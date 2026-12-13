//! Matching follows `FsRtlIsNameInExpression`, including its treatment of a final period:
//! a `DOS_STAR` that may not consume the last `.` of a name, or an expression that runs
//! out while a name character is pending, still lets the character count as matched
//! (`>` matches `.`, `<` matches `a.`).

use velamen_path::units::{COLON, DOT, QUESTION, STAR, is_invalid_in_name};
use velamen_path::{upcase, upcase_units};

use crate::status::Error;

/// `DOS_STAR` (`<`): any characters up to, but not including, the last `.` of a name.
const DOS_STAR: u16 = 0x3C;
/// `DOS_QM` (`>`): any one character, or nothing at a `.` or at the end of the name.
const DOS_QM: u16 = 0x3E;
/// `DOS_DOT` (`"`): a `.`, or nothing at the end of the name.
const DOS_DOT: u16 = 0x22;

fn is_wildcard(unit: u16) -> bool {
    matches!(unit, STAR | QUESTION | DOS_STAR | DOS_QM | DOS_DOT)
}

/// A validated name filter in NT form, matched without regard to case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expression {
    /// Uppercased; empty matches everything.
    units: Vec<u16>,
}

impl Expression {
    /// The filter that matches every name.
    #[must_use]
    pub(crate) fn all() -> Self {
        Self { units: Vec::new() }
    }

    /// Validates the `FileName` argument of `NtQueryDirectoryFile`.
    ///
    /// # Errors
    ///
    /// [`Error::ObjectNameInvalid`] for `.`, `..`, or a filter containing a control
    /// character or one of `/ : \ |`, which NTFS rejects even among wildcards.
    pub fn nt(filter: &[u16]) -> Result<Self, Error> {
        if matches!(filter, [DOT] | [DOT, DOT]) {
            return Err(Error::ObjectNameInvalid);
        }
        if filter
            .iter()
            .any(|&unit| unit == COLON || (is_invalid_in_name(unit) && !is_wildcard(unit)))
        {
            return Err(Error::ObjectNameInvalid);
        }
        let units = if filter == [STAR] {
            Vec::new()
        } else {
            filter.iter().map(|&unit| upcase(unit)).collect()
        };
        Ok(Self { units })
    }

    /// Translates the last component of a resolved `FindFirstFile` path the way
    /// `FindFirstFileExW` does:
    ///
    /// - `*.*` becomes `*`;
    /// - `?` becomes `DOS_QM`, a `.` directly before `?` or `*` becomes `DOS_DOT`, and a
    ///   `*` directly before `.` becomes `DOS_STAR`;
    /// - if the original path ended with `.` (which resolution strips) and the component
    ///   now ends with `*`, that `*` becomes `DOS_STAR`, so `*.` finds names without an
    ///   extension.
    ///
    /// # Errors
    ///
    /// As [`Self::nt`] for the translated filter.
    pub(crate) fn win32(file_part: &[u16], path_ends_with_dot: bool) -> Result<Self, Error> {
        if file_part == [STAR, DOT, STAR] {
            return Ok(Self::all());
        }
        let mut units: Vec<u16> = file_part
            .iter()
            .enumerate()
            .map(|(i, &unit)| match (unit, file_part.get(i + 1)) {
                (QUESTION, _) => DOS_QM,
                (STAR, Some(&DOT)) => DOS_STAR,
                (DOT, Some(&(QUESTION | STAR))) => DOS_DOT,
                _ => unit,
            })
            .collect();
        if path_ends_with_dot && let Some(last @ &mut STAR) = units.last_mut() {
            *last = DOS_STAR;
        }
        Self::nt(&units)
    }

    #[must_use]
    pub(crate) fn matches_all(&self) -> bool {
        self.units.is_empty()
    }

    /// Whether `name` matches, ignoring case.
    #[must_use]
    pub fn matches(&self, name: &[u16]) -> bool {
        self.units.is_empty() || is_name_in_expression(&self.units, name)
    }
}

/// `FsRtlIsNameInExpression` with an uppercased expression and `IgnoreCase`.
fn is_name_in_expression(expression: &[u16], name: &[u16]) -> bool {
    match (expression, name) {
        ([], []) => return true,
        ([], _) | (_, []) => return false,
        ([STAR], _) => return true,
        ([STAR, suffix @ ..], _) if !suffix.iter().any(|&unit| is_wildcard(unit)) => {
            return name
                .len()
                .checked_sub(suffix.len())
                .and_then(|start| name.get(start..))
                .is_some_and(|tail| upcase_units(tail).eq(suffix.iter().copied()));
        }
        _ => {}
    }
    Matcher::new(expression).run(name)
}

/// An NFA over expression positions `0..=len`; `len` means the expression is exhausted.
struct Matcher<'a> {
    expression: &'a [u16],
    current: Vec<bool>,
    next: Vec<bool>,
}

impl<'a> Matcher<'a> {
    fn new(expression: &'a [u16]) -> Self {
        let states = expression.len() + 1;
        let mut current = vec![false; states];
        if let Some(first) = current.first_mut() {
            *first = true;
        }
        Self {
            expression,
            current,
            next: vec![false; states],
        }
    }

    fn run(mut self, name: &[u16]) -> bool {
        let end = self.expression.len();
        let last_dot = name.iter().rposition(|&unit| unit == DOT);
        for (i, &unit) in name.iter().enumerate() {
            let dot_follows = last_dot.is_some_and(|last| last > i);
            if !self.step(Some(unit), dot_follows) {
                return false;
            }
        }
        if self.current.get(end) == Some(&true) {
            return true;
        }
        self.step(None, false);
        self.current.get(end) == Some(&true)
    }

    /// `unit` is `None` once the name is exhausted; returns whether any position survives.
    fn step(&mut self, unit: Option<u16>, dot_follows: bool) -> bool {
        self.next.fill(false);
        let end = self.expression.len();
        for start in 0..end {
            if self.current.get(start) == Some(&true) {
                self.walk(start, unit, dot_follows);
            }
        }
        std::mem::swap(&mut self.current, &mut self.next);
        self.current.contains(&true)
    }

    fn walk(&mut self, start: usize, unit: Option<u16>, dot_follows: bool) {
        let end = self.expression.len();
        let mut position = start;
        while let Some(&expected) = self.expression.get(position) {
            let epsilon = match expected {
                STAR => {
                    self.set(position);
                    self.set(position + 1);
                    true
                }
                DOS_STAR => {
                    if unit.is_none_or(|unit| unit != DOT || dot_follows) {
                        self.set(position);
                    }
                    self.set(position + 1);
                    true
                }
                DOS_QM => match unit {
                    None | Some(DOT) => true,
                    Some(_) => {
                        self.set(position + 1);
                        false
                    }
                },
                DOS_DOT if unit.is_none() => true,
                DOS_DOT if unit == Some(DOT) => {
                    self.set(position + 1);
                    false
                }
                QUESTION => {
                    if unit.is_some() {
                        self.set(position + 1);
                    }
                    false
                }
                _ => {
                    if unit.is_some_and(|unit| upcase(unit) == expected) {
                        self.set(position + 1);
                    }
                    false
                }
            };
            if !epsilon {
                return;
            }
            position += 1;
            if position == end {
                self.set(end);
                return;
            }
        }
    }

    fn set(&mut self, position: usize) {
        if let Some(state) = self.next.get_mut(position) {
            *state = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use velamen_testkit::utf16;

    use super::*;

    fn nt(expression: &str, name: &str) -> bool {
        Expression::nt(&utf16(expression))
            .unwrap()
            .matches(&utf16(name))
    }

    #[test]
    fn literal_and_simple_wildcards() {
        assert!(nt("A.TXT", "a.txt"));
        assert!(nt("a.txt", "A.TXT"));
        assert!(!nt("A.TXT", "a.txtx"));
        assert!(nt("*", ""));
        assert!(nt("", "anything"));
        assert!(nt("*.TXT", "abc.txt"));
        assert!(!nt("*.TXT", "abc.txt.bak"));
        assert!(nt("A?C", "abc"));
        assert!(!nt("A?C", "ac"));
        assert!(nt("Σ*", "σίσυφοσ"));
    }

    // Values read from RtlIsNameInExpression(IgnoreCase = TRUE) on Windows 11 build 26300.
    #[test]
    fn final_period_quirks() {
        assert!(nt(">", "."));
        assert!(!nt(">", ".."));
        assert!(nt("<", "a."));
        assert!(nt("A<", "a.b."));
        assert!(!nt("<", "a.b"));
        assert!(nt("<.TXT", "a.b.txt"));
        assert!(nt("A\"", "a"));
        assert!(nt("A\"", "a."));
        assert!(nt("A>>", "a"));
        assert!(!nt("*.*", "abc"));
    }

    #[test]
    fn nt_filters_are_validated() {
        for filter in [".", "..", "a:b", "*:*", r"a\b", "a/b", "a|b", "a\u{1}"] {
            assert_eq!(
                Expression::nt(&utf16(filter)),
                Err(Error::ObjectNameInvalid),
                "{filter}"
            );
        }
        for filter in ["", "*", "a<b", "\"", "...", "x."] {
            assert!(Expression::nt(&utf16(filter)).is_ok(), "{filter}");
        }
    }

    #[test]
    fn win32_translation() {
        let cases = [
            ("*.*", false, ""),
            ("*", true, "<"),
            ("*", false, ""),
            ("a*", true, "A<"),
            ("*.txt", false, "<.TXT"),
            ("a.*", false, "A\"*"),
            ("?.?", false, ">\">"),
            ("*.?", false, "<\">"),
            ("..*", false, ".\"*"),
            ("a.b", true, "A.B"),
            ("a??", false, "A>>"),
        ];
        for (pattern, ends_with_dot, expected) in cases {
            assert_eq!(
                Expression::win32(&utf16(pattern), ends_with_dot).unwrap(),
                Expression::nt(&utf16(expected)).unwrap(),
                "{pattern}"
            );
        }
        assert_eq!(
            Expression::win32(&utf16("a.txt::$DATA"), false),
            Err(Error::ObjectNameInvalid)
        );
    }
}
