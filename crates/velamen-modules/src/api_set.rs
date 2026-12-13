use std::fmt;

// Field offsets in `API_SET_NAMESPACE`, `API_SET_NAMESPACE_ENTRY` and `API_SET_VALUE_ENTRY`.
const COUNT: usize = 12;
const ENTRY_OFFSET: usize = 16;
const ENTRY_SIZE: usize = 24;
const NAME_OFFSET: usize = 4;
const HASHED_LENGTH: usize = 12;
const VALUE_OFFSET: usize = 16;
const VALUE_COUNT: usize = 20;
const HOST_OFFSET: usize = 12;
const HOST_LENGTH: usize = 16;

/// A version 6 API set namespace, read in place. The loader compares only the part of an entry's
/// name before its last hyphen (`HashedLength` bytes).
#[derive(Debug, Clone, Copy)]
pub struct ApiSetSchema<'a> {
    bytes: &'a [u8],
    count: usize,
    entries: usize,
}

/// One contract of an [`ApiSetSchema`] and its default host.
#[derive(Debug, Clone, Copy)]
pub struct ApiSetEntry<'a> {
    contract: &'a [[u8; 2]],
    default_host: &'a [[u8; 2]],
}

/// Why bytes are not a version 6 API set namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiSetSchemaError {
    /// The namespace has this version.
    UnsupportedVersion(u32),
    /// A field or name lies outside the namespace, or a name has an odd byte length.
    Truncated,
}

impl fmt::Display for ApiSetSchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported API set schema version {version}")
            }
            Self::Truncated => f.write_str("the API set schema is truncated"),
        }
    }
}

impl std::error::Error for ApiSetSchemaError {}

impl<'a> ApiSetSchema<'a> {
    /// The `API_SET_NAMESPACE` version of Windows 10 and 11, the only one read.
    pub const VERSION: u32 = 6;

    /// Reads only the header; entries are read on demand.
    ///
    /// # Errors
    ///
    /// The version is not [`Self::VERSION`] or the header is truncated.
    pub fn new(bytes: &'a [u8]) -> Result<Self, ApiSetSchemaError> {
        let version = u32_at(bytes, 0).ok_or(ApiSetSchemaError::Truncated)?;
        if version != Self::VERSION {
            return Err(ApiSetSchemaError::UnsupportedVersion(version));
        }
        let field = |offset| usize_at(bytes, offset).ok_or(ApiSetSchemaError::Truncated);
        Ok(Self {
            bytes,
            count: field(COUNT)?,
            entries: field(ENTRY_OFFSET)?,
        })
    }

    /// The entries in schema order; one that lies outside the namespace is
    /// [`ApiSetSchemaError::Truncated`].
    pub fn entries(self) -> impl Iterator<Item = Result<ApiSetEntry<'a>, ApiSetSchemaError>> {
        (0..self.count).map(move |index| self.entry(index).ok_or(ApiSetSchemaError::Truncated))
    }

    /// The entry of `contract` (as [`ModuleName::api_set_contract`] returns it), ignoring ASCII
    /// case as the loader does. Entries outside the namespace match nothing.
    ///
    /// [`ModuleName::api_set_contract`]: crate::ModuleName::api_set_contract
    #[must_use]
    pub fn find(self, contract: &[u16]) -> Option<ApiSetEntry<'a>> {
        self.entries().filter_map(Result::ok).find(|entry| {
            entry.contract.len() == contract.len()
                && entry
                    .contract
                    .iter()
                    .zip(contract)
                    .all(|(&unit, &wanted)| eq_ignore_ascii_case(u16::from_le_bytes(unit), wanted))
        })
    }

    fn entry(self, index: usize) -> Option<ApiSetEntry<'a>> {
        let field = |base: usize, offset| usize_at(self.bytes, base.checked_add(offset)?);
        let entry = self.entries.checked_add(index.checked_mul(ENTRY_SIZE)?)?;
        let contract = self.name(field(entry, NAME_OFFSET)?, field(entry, HASHED_LENGTH)?)?;
        // The first value names no importer: it is the host for every other importer.
        let default_host = if field(entry, VALUE_COUNT)? == 0 {
            &[]
        } else {
            let value = field(entry, VALUE_OFFSET)?;
            self.name(field(value, HOST_OFFSET)?, field(value, HOST_LENGTH)?)?
        };
        Some(ApiSetEntry {
            contract,
            default_host,
        })
    }

    fn name(self, offset: usize, len: usize) -> Option<&'a [[u8; 2]]> {
        let bytes = self.bytes.get(offset..offset.checked_add(len)?)?;
        match bytes.as_chunks() {
            (units, []) => Some(units),
            _ => None,
        }
    }
}

impl<'a> ApiSetEntry<'a> {
    /// The entry's name up to its last hyphen.
    pub fn contract(self) -> impl Iterator<Item = u16> + 'a {
        units(self.contract)
    }

    /// The host for importers without a host of their own; empty when the contract has none.
    pub fn default_host(self) -> impl Iterator<Item = u16> + 'a {
        units(self.default_host)
    }
}

fn units(name: &[[u8; 2]]) -> impl Iterator<Item = u16> + '_ {
    name.iter().map(|&unit| u16::from_le_bytes(unit))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let field = bytes.get(offset..)?.first_chunk()?;
    Some(u32::from_le_bytes(*field))
}

fn usize_at(bytes: &[u8], offset: usize) -> Option<usize> {
    usize::try_from(u32_at(bytes, offset)?).ok()
}

fn eq_ignore_ascii_case(a: u16, b: u16) -> bool {
    match (u8::try_from(a), u8::try_from(b)) {
        (Ok(a), Ok(b)) => a.eq_ignore_ascii_case(&b),
        _ => a == b,
    }
}

#[cfg(test)]
mod tests {
    use velamen_testkit::utf16;

    use super::*;

    const HEADER_SIZE: usize = 28;
    const VALUE_SIZE: usize = 20;

    fn text(units: impl Iterator<Item = u16>) -> String {
        char::decode_utf16(units).map(Result::unwrap).collect()
    }

    // Entries are `(name, contract length, default host)`.
    fn namespace(entries: &[(&str, usize, Option<&str>)]) -> Vec<u8> {
        let values = HEADER_SIZE + entries.len() * ENTRY_SIZE;
        let mut bytes = vec![0u8; values + entries.len() * VALUE_SIZE];
        let put = |bytes: &mut Vec<u8>, at: usize, value: usize| {
            bytes[at..at + 4].copy_from_slice(&u32::try_from(value).unwrap().to_le_bytes());
        };
        let append = |bytes: &mut Vec<u8>, name: &str| {
            let at = bytes.len();
            bytes.extend(name.encode_utf16().flat_map(u16::to_le_bytes));
            at
        };
        put(&mut bytes, 0, 6);
        put(&mut bytes, COUNT, entries.len());
        put(&mut bytes, ENTRY_OFFSET, HEADER_SIZE);
        for (index, &(name, contract, host)) in entries.iter().enumerate() {
            let entry = HEADER_SIZE + index * ENTRY_SIZE;
            let name = append(&mut bytes, name);
            put(&mut bytes, entry + NAME_OFFSET, name);
            put(&mut bytes, entry + HASHED_LENGTH, contract * 2);
            if let Some(host) = host {
                let value = values + index * VALUE_SIZE;
                put(&mut bytes, entry + VALUE_OFFSET, value);
                put(&mut bytes, entry + VALUE_COUNT, 1);
                let at = append(&mut bytes, host);
                put(&mut bytes, value + HOST_OFFSET, at);
                put(&mut bytes, value + HOST_LENGTH, host.len() * 2);
            }
        }
        bytes
    }

    #[test]
    fn contracts_match_up_to_the_last_hyphen_in_any_ascii_case() {
        let contract = "api-ms-win-core-synch-l1-2";
        let bytes = namespace(&[(
            "api-ms-win-core-synch-l1-2-1",
            contract.len(),
            Some("kernelbase.dll"),
        )]);
        let schema = ApiSetSchema::new(&bytes).unwrap();
        let find = |name: &str| schema.find(&utf16(name));

        assert_eq!(
            text(find(contract).unwrap().default_host()),
            "kernelbase.dll"
        );
        assert!(find("API-MS-WIN-CORE-SYNCH-L1-2").is_some());
        assert!(find("api-ms-win-core-synch-l1").is_none());
        assert!(find("api-ms-win-core-synch-l1-2-1").is_none());
        // Cuts into the host.
        let truncated = ApiSetSchema::new(&bytes[..bytes.len() - 4]).unwrap();
        assert!(truncated.find(&utf16(contract)).is_none());
    }

    #[test]
    fn entries_have_their_default_host() {
        let bytes = namespace(&[
            ("api-ms-win-core-file-l1-1-0", 25, Some("kernelbase.dll")),
            ("api-ms-win-deprecated-apis-legacy-l1-1-0", 38, None),
        ]);
        let entries: Vec<_> = ApiSetSchema::new(&bytes)
            .unwrap()
            .entries()
            .map(|entry| entry.map(|e| (text(e.contract()), text(e.default_host()))))
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            entries,
            [
                ("api-ms-win-core-file-l1-1".into(), "kernelbase.dll".into()),
                (
                    "api-ms-win-deprecated-apis-legacy-l1-1".into(),
                    String::new()
                ),
            ]
        );

        // Cuts into the last contract.
        let truncated = ApiSetSchema::new(&bytes[..bytes.len() - 6]).unwrap();
        assert_eq!(
            truncated.entries().last().unwrap().unwrap_err(),
            ApiSetSchemaError::Truncated
        );
        let mut other = bytes.clone();
        other[0] = 2;
        assert_eq!(
            ApiSetSchema::new(&other).unwrap_err(),
            ApiSetSchemaError::UnsupportedVersion(2)
        );
        assert_eq!(
            ApiSetSchema::new(&bytes[..COUNT]).unwrap_err(),
            ApiSetSchemaError::Truncated
        );
    }
}
