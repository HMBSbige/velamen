//! The modules Windows provides on the target, never the build machine, generated from the
//! reference installation that the header of `data.rs` names. The same lists serve x64 and
//! ARM64: the registry lists the ARM64-only known DLLs (the emulation modules) on both.

use velamen_modules::{ModuleKey, ModuleName, ShippedModules, SystemModules};

mod data;

#[derive(Debug)]
pub(crate) struct BuiltinSystemModules;

/// The longest name the built-in lists could hold; a longer request cannot match one.
const NAME_MAX: usize = 256;

/// Lowercases an ASCII module name into `buffer`; any other name is not a Windows module.
fn ascii_lowercase<'a>(name: &[u16], buffer: &'a mut [u8; NAME_MAX]) -> Option<&'a str> {
    let bytes = buffer.get_mut(..name.len())?;
    for (slot, &unit) in bytes.iter_mut().zip(name) {
        *slot = u8::try_from(unit)
            .ok()
            .filter(u8::is_ascii)?
            .to_ascii_lowercase();
    }
    str::from_utf8(bytes).ok()
}

fn contains(list: &[&str], name: &str) -> bool {
    list.binary_search(&name).is_ok()
}

impl SystemModules for BuiltinSystemModules {
    fn is_api_set(&self, name: &ModuleName<'_>) -> bool {
        let mut buffer = [0; NAME_MAX];
        name.api_set_contract()
            .and_then(|contract| ascii_lowercase(contract, &mut buffer))
            .is_some_and(|contract| contains(data::API_SETS, contract))
    }

    fn is_known_dll(&self, name: ModuleKey<'_>) -> bool {
        let mut buffer = [0; NAME_MAX];
        ascii_lowercase(name.as_units(), &mut buffer)
            .is_some_and(|name| contains(data::KNOWN_DLLS, name))
    }
}

impl ShippedModules for BuiltinSystemModules {
    fn is_shipped(&self, name: ModuleKey<'_>) -> bool {
        let mut buffer = [0; NAME_MAX];
        ascii_lowercase(name.as_units(), &mut buffer).is_some_and(|name| {
            contains(data::KNOWN_DLLS, name) || contains(data::SYSTEM_MODULES, name)
        })
    }
}

#[cfg(test)]
mod tests {
    use velamen_testkit::utf16;

    use super::*;

    #[test]
    fn lists_are_sorted_for_binary_search() {
        for list in [data::KNOWN_DLLS, data::API_SETS, data::SYSTEM_MODULES] {
            assert!(list.is_sorted(), "unsorted list");
            assert!(list.iter().all(|name| name.to_ascii_lowercase() == *name));
        }
    }

    #[test]
    fn classifies_reference_names() {
        let system = BuiltinSystemModules;
        let known_dll = |name: &str| system.is_known_dll(ModuleName::new(&utf16(name)).key());
        let shipped = |name: &str| system.is_shipped(ModuleName::new(&utf16(name)).key());
        let api_set = |name: &str| system.is_api_set(&ModuleName::new(&utf16(name)));
        assert!(known_dll("KERNEL32.DLL"));
        assert!(known_dll("ntdll.dll"));
        assert!(known_dll("xtajit64.dll"));
        assert!(!known_dll("opengl32.dll"));
        assert!(shipped("OpenGL32.dll"));
        assert!(shipped("winspool.drv"));
        assert!(shipped("user32.dll"));
        assert!(!shipped("vcruntime140.dll"));
        assert!(!shipped("libSkiaSharp.dll"));
        assert!(api_set("api-ms-win-core-file-l1-2-0.dll"));
        assert!(api_set("API-MS-WIN-CRT-RUNTIME-L1-1-0.DLL"));
        assert!(api_set("api-ms-win-core-synch-l1-2-99"));
        assert!(!api_set("api-ms-win-core-file-l1-2-0.dll."));
        assert!(!api_set("api-ms-win-core-file-l1-2-0x.dll"));
        assert!(!api_set("api-ms-win-fake-l1-1-0.dll"));
        assert!(!api_set("kernel32.dll"));
        assert!(!shipped("kérnel32.dll"));
    }
}
