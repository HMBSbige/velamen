//! Static imports by name whose hint finds a name the loader's search misses. Expectations
//! reproduce the same DLLs loaded from disk on Windows 11 build 26300.

use velamen_runtime::hooks::RuntimeHooks;
use velamen_testkit::Scratch;
use velamen_testkit::package::{module, write_package};
use velamen_testkit::pe::{Pe, Sym};

use crate::common::{assert_unloaded, load_searching_user_directories};
use crate::loader::{free, module_handle, proc};
use crate::service::service;

pub(crate) fn run() {
    // `Bravo` is stored third of `Alpha`, `Charlie`, `Bravo` and `Delta`, where a search misses
    // it. Hint 2 names it; past hint 0, which names `Alpha`, the loader searches only the names
    // after `Alpha`, and finds it. In wide.dll it is ordinal 65537, which no import by ordinal
    // names.
    let provider = |base| {
        Pe::dll()
            .exports(&["Alpha", "Charlie", "Bravo", "Delta"])
            .unsorted_names()
            .ordinal_base(base)
            .build()
    };
    let pairs = [
        (
            "provider.dll",
            provider(1),
            "consumer.dll",
            Pe::dll()
                .import("provider.dll", &[Sym::Hinted("Bravo", 2)])
                .build(),
        ),
        (
            "wide.dll",
            provider(65535),
            "wideuser.dll",
            Pe::dll()
                .import("wide.dll", &[Sym::Hinted("Bravo", 2)])
                .build(),
        ),
        (
            "after.dll",
            provider(1),
            "afteruser.dll",
            Pe::dll()
                .import("after.dll", &[Sym::Hinted("Bravo", 0)])
                .build(),
        ),
    ];
    let scratch = Scratch::new("hints");
    let mut items = Vec::new();
    for (provider, provider_bytes, consumer, consumer_bytes) in &pairs {
        scratch.write(format!(r"disk\{provider}"), provider_bytes);
        scratch.write(format!(r"disk\{consumer}"), consumer_bytes);
        items.extend([
            module(provider, provider_bytes),
            module(consumer, consumer_bytes),
        ]);
    }
    let product = scratch.path("hints.pkg");
    write_package(&product, &items);
    let service = service(&product, &scratch);
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");

    for (provider, _, consumer, _) in &pairs {
        for path in [format!(r"disk\{consumer}"), (*consumer).to_owned()] {
            let loaded = load_searching_user_directories(scratch.path(&path).to_str().unwrap());
            assert!(
                proc(module_handle(provider), c"Bravo").is_null(),
                "GetProcAddress finds Bravo in {provider}"
            );
            free(loaded);
            assert_unloaded(&[consumer, provider]);
        }
    }
    hooks.restore().expect("restoring the hooks failed");
}
