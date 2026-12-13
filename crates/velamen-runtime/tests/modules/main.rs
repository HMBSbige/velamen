//! Hooks are process-wide, so each case runs in a child process of its own. Cases that need the
//! built samples are ignored unless asked for; their ignore reasons name the build command.

#![cfg(all(windows, target_arch = "x86_64"))]

#[cfg(test)]
mod api_sets;
#[cfg(test)]
mod attach;
#[cfg(test)]
mod cfg;
#[cfg(test)]
mod common;
#[cfg(test)]
mod directories;
#[cfg(test)]
mod early_defaults;
#[cfg(test)]
mod environment;
#[cfg(test)]
#[path = "../support/events.rs"]
mod events;
#[cfg(test)]
mod failure;
#[cfg(test)]
mod forwarders;
#[cfg(test)]
mod hints;
#[cfg(test)]
mod lifetime;
#[cfg(test)]
mod load;
#[cfg(test)]
#[path = "../support/loader.rs"]
#[expect(
    dead_code,
    reason = "these tests load by wide name and release each reference with `free`"
)]
mod loader;
#[cfg(test)]
mod long_path;
#[cfg(test)]
mod managed;
#[cfg(test)]
mod mixed_mode;
#[cfg(test)]
mod mui;
#[cfg(test)]
mod mui_calls;
#[cfg(test)]
mod mui_choices;
#[cfg(test)]
mod mui_main;
#[cfg(test)]
mod mui_paths;
#[cfg(test)]
mod mui_sdk;
#[cfg(test)]
mod notification;
#[cfg(test)]
#[path = "../support/product.rs"]
mod product;
#[cfg(test)]
mod references;
#[cfg(test)]
#[path = "../support/rustc.rs"]
mod rustc;
#[cfg(test)]
mod section_alignment;
#[cfg(test)]
#[path = "../support/service.rs"]
mod service;
#[cfg(test)]
mod startup_directory;
#[cfg(test)]
mod system_callers;
#[cfg(test)]
mod thread_exit;
#[cfg(test)]
#[path = "../support/tls.rs"]
mod tls;
#[cfg(test)]
mod tls_slots;
#[cfg(test)]
mod unfinished;
#[cfg(test)]
mod version;
#[cfg(test)]
mod version_info;
#[cfg(test)]
mod version_search;
#[cfg(test)]
#[path = "../support/volume.rs"]
mod volume;
#[cfg(test)]
mod windows_temp;

#[cfg(test)]
velamen_testkit::child_tests! {
    child = child_process;
    #[ignore = "needs the built x64 driver sample: cargo xtask samples build --arch x64 --sample driver --dotnet 10"]
    load => load::load();
    #[ignore = "needs the built x64 driver sample: cargo xtask samples build --arch x64 --sample driver --dotnet 10"]
    pin => load::pin();
    #[ignore = "needs the built x64 Avalonia sample: cargo xtask samples build --arch x64 --sample avalonia --dotnet 10"]
    managed => managed::run();
    #[ignore = "needs the built x64 interop sample: cargo xtask samples build --arch x64 --sample interop --dotnet 10"]
    mixed_mode_dependencies => mixed_mode::dependencies_in_load_order();
    #[ignore = "needs the built x64 Avalonia sample: cargo xtask samples build --arch x64 --sample avalonia --dotnet 10"]
    version => version::run();
    version_layout => version_info::layout();
    version_mui => version_info::mui();
    version_search => version_search::like_disk();
    early_defaults => early_defaults::like_disk();
    mui_resources => mui::resources_like_disk();
    mui_lookups => mui::lookups_like_disk();
    mui_choices => mui_choices::like_disk();
    mui_main => mui_main::main_image_like_disk();
    mui_paths => mui_paths::like_disk();
    mui_sdk => mui_sdk::like_disk();
    #[ignore = "needs the built x64 driver sample: cargo xtask samples build --arch x64 --sample driver --dotnet 10"]
    exit_thread_keeps_the_remaining_reference => lifetime::exit_thread_keeps_the_remaining_reference();
    #[ignore = "needs the built x64 driver sample: cargo xtask samples build --arch x64 --sample driver --dotnet 10"]
    from_address_references => lifetime::from_address_references();
    #[ignore = "needs the built x64 driver sample: cargo xtask samples build --arch x64 --sample driver --dotnet 10"]
    tls_threads_keep_the_image => lifetime::tls_threads_keep_the_image();
    #[ignore = "needs the built x64 driver sample: cargo xtask samples build --arch x64 --sample driver --dotnet 10"]
    missing_dependency => failure::missing_dependency();
    #[ignore = "needs the built x64 driver sample: cargo xtask samples build --arch x64 --sample driver --dotnet 10"]
    missing_export => failure::missing_export();
    #[ignore = "needs the built x64 driver sample: cargo xtask samples build --arch x64 --sample driver --dotnet 10"]
    environment => environment::run();
    long_initial_dll_directory => environment::long_initial_dll_directory();
    attach => attach::run();
    forwarders => forwarders::run();
    forwarder_cycles => forwarders::cycles();
    forwarder_search_context => forwarders::search_context();
    image_forwarders => forwarders::image_forwarders();
    static_import_hints => hints::run();
    forwarder_from_own_dll_main => unfinished::own_forwarder();
    failed_load_siblings => unfinished::failed_siblings();
    found_in_a_failed_load => unfinished::found_then_failed();
    sibling_load_from_dll_main => unfinished::sibling_load();
    sibling_load_across_directories => unfinished::sibling_load_across();
    sibling_load_mixed_mode => unfinished::sibling_load_mixed_mode();
    load_across_directories => directories::across();
    load_with_a_semicolon_directory => directories::semicolon_directory();
    semicolon_user_directories => directories::semicolon_user_directories();
    same_names_in_directories => directories::same_names();
    package_only_user_directory => directories::package_only_user_directory();
    cfg_kept_by_reference => cfg::kept_by_reference();
    cfg_held_through_failed_root => cfg::held_through_failed_root();
    long_path => long_path::run();
    long_path_loaded_before_the_hooks => long_path::loaded_before_the_hooks();
    long_temp => long_path::long_temp();
    section_alignment => section_alignment::like_disk();
    references => references::run();
    module_handle_names => references::names();
    unload_dll => references::unload();
    api_sets => api_sets::run();
    windows_temp => windows_temp::run();
    system_callers => system_callers::run(false);
    system_callers_multi_file_net => system_callers::run(true);
    notification => notification::run();
    thread_exit => thread_exit::run();
}

#[cfg(test)]
fn child_process(case: &str) -> velamen_testkit::child::Child {
    if case.starts_with("cfg_") {
        velamen_testkit::child::Child::with_guard(case, true)
    } else {
        velamen_testkit::child::Child::new(case)
    }
}
