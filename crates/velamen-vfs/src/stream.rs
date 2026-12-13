use velamen_path::units::COLON;
use velamen_path::upcase_units;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stream {
    None,
    /// `name::$DATA`, the same object as `name`.
    DefaultData,
    /// `name:stream` or `name:stream:$DATA`.
    Named,
    /// `name::$INDEX_ALLOCATION` or `name:$I30:$INDEX_ALLOCATION`, a directory's own index.
    DirectoryIndex,
    /// An index attribute (`$INDEX_ALLOCATION`, `$BITMAP`) named other than `$I30`, which NTFS
    /// rejects as an invalid parameter once the entry exists.
    InvalidIndex,
    /// An attribute type an entry may lack, which NTFS opens only to read attributes.
    Optional,
    /// An attribute type NTFS never opens.
    Protected,
}

#[derive(Debug, Clone, Copy)]
enum Type {
    Data,
    IndexAllocation,
    Bitmap,
    Optional,
    Protected,
}

/// Attribute type names NTFS accepts after a second colon, and how it opens them (measured
/// with `NtCreateFile` on NTFS, Windows 11 build 26300).
const ATTRIBUTE_TYPES: [(&str, Type); 15] = [
    ("$ATTRIBUTE_LIST", Type::Optional),
    ("$BITMAP", Type::Bitmap),
    ("$DATA", Type::Data),
    ("$EA", Type::Optional),
    ("$EA_INFORMATION", Type::Protected),
    ("$FILE_NAME", Type::Protected),
    ("$INDEX_ALLOCATION", Type::IndexAllocation),
    ("$INDEX_ROOT", Type::Protected),
    ("$LOGGED_UTILITY_STREAM", Type::Optional),
    ("$OBJECT_ID", Type::Protected),
    ("$REPARSE_POINT", Type::Optional),
    ("$SECURITY_DESCRIPTOR", Type::Protected),
    ("$STANDARD_INFORMATION", Type::Protected),
    ("$VOLUME_INFORMATION", Type::Protected),
    ("$VOLUME_NAME", Type::Protected),
];

fn is(units: &[u16], name: &str) -> bool {
    upcase_units(units).eq(name.encode_utf16())
}

/// `None` when NTFS rejects the syntax as an invalid name.
pub(crate) fn split(component: &[u16]) -> Option<(&[u16], Stream)> {
    let Some(colon) = component.iter().position(|&unit| unit == COLON) else {
        return Some((component, Stream::None));
    };
    let base = component.get(..colon).unwrap_or_default();
    if base.is_empty() {
        return None;
    }
    designate(component.get(colon + 1..).unwrap_or_default()).map(|stream| (base, stream))
}

/// What `stream` or `stream:type`, the part of a name after its first colon, designates;
/// `None` when NTFS rejects the syntax as an invalid name.
pub(crate) fn designate(suffix: &[u16]) -> Option<Stream> {
    let mut parts = suffix.splitn(2, |&unit| unit == COLON);
    let stream = parts.next().unwrap_or_default();
    let Some(kind) = parts.next() else {
        return (!stream.is_empty()).then_some(Stream::Named);
    };
    let (_, kind) = ATTRIBUTE_TYPES.iter().find(|(name, _)| is(kind, name))?;
    let index_name = stream.is_empty() || is(stream, "$I30");
    Some(match kind {
        Type::Data if stream.is_empty() => Stream::DefaultData,
        Type::Data => Stream::Named,
        Type::IndexAllocation | Type::Bitmap if !index_name => Stream::InvalidIndex,
        Type::IndexAllocation => Stream::DirectoryIndex,
        Type::Bitmap | Type::Optional => Stream::Optional,
        Type::Protected => Stream::Protected,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(component: &str) -> Option<(String, Stream)> {
        let units: Vec<u16> = component.encode_utf16().collect();
        split(&units).map(|(base, stream)| (String::from_utf16_lossy(base), stream))
    }

    // The accepted and rejected forms follow CreateFileW on NTFS, Windows 11 build 26300.
    #[test]
    fn classifies_stream_syntax() {
        let ok = [
            ("a.txt", Stream::None),
            ("a.txt::$DATA", Stream::DefaultData),
            ("a.txt::$data", Stream::DefaultData),
            ("a.txt:s", Stream::Named),
            ("a.txt:s:$DATA", Stream::Named),
            ("a.txt:$I30", Stream::Named),
            ("a.txt:$I30:$DATA", Stream::Named),
            ("dir::$INDEX_ALLOCATION", Stream::DirectoryIndex),
            ("dir:$i30:$index_allocation", Stream::DirectoryIndex),
            ("dir:x:$INDEX_ALLOCATION", Stream::InvalidIndex),
            ("dir:x:$BITMAP", Stream::InvalidIndex),
            ("a.txt::$BITMAP", Stream::Optional),
            ("dir:$I30:$BITMAP", Stream::Optional),
            ("a.txt:x:$EA", Stream::Optional),
            ("a.txt::$REPARSE_POINT", Stream::Optional),
            ("dir::$INDEX_ROOT", Stream::Protected),
            ("dir:x:$INDEX_ROOT", Stream::Protected),
            ("a.txt::$STANDARD_INFORMATION", Stream::Protected),
        ];
        for (component, stream) in ok {
            let (_, actual) = check(component).unwrap();
            assert_eq!(actual, stream, "{component}");
        }
        assert_eq!(check("a.txt:s").unwrap().0, "a.txt");
        for component in [
            "a.txt:",
            "a.txt::",
            "a.txt:s:",
            "a.txt:s:$BOGUS",
            "a:b:c",
            ":s",
        ] {
            assert_eq!(check(component), None, "{component}");
        }
    }
}
