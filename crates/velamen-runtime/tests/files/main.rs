//! Hooks and the service are process-wide, so each case runs in a child process of its own.

#![cfg(windows)]

#[cfg(test)]
mod abi;
#[cfg(test)]
mod binary_type;
#[cfg(test)]
mod common;
#[cfg(test)]
mod controls;
#[cfg(test)]
mod copy;
#[cfg(test)]
mod directory;
#[cfg(test)]
mod duplicates;
#[cfg(test)]
mod enumerate;
#[cfg(test)]
mod find;
#[cfg(test)]
mod from_app;
#[cfg(test)]
mod handle_info;
#[cfg(test)]
mod handle_io;
#[cfg(test)]
mod layout;
#[cfg(test)]
mod links;
#[cfg(test)]
mod mapping;
#[cfg(test)]
mod materialized;
#[cfg(test)]
mod metadata;
#[cfg(test)]
mod missing;
#[cfg(test)]
mod modify;
#[cfg(test)]
mod newer_functions;
#[cfg(test)]
mod nul_names;
#[cfg(test)]
mod package_directories;
#[cfg(test)]
mod patched_modules;
#[cfg(test)]
mod path_queries;
#[cfg(test)]
mod positions;
#[cfg(test)]
mod priority;
#[cfg(test)]
mod reads;
#[cfg(test)]
mod real_roots;
#[cfg(test)]
mod relative;
#[cfg(test)]
mod renames;
#[cfg(test)]
mod search;
#[cfg(test)]
mod sections;
#[cfg(test)]
mod set_information;
#[cfg(test)]
mod short_names;
#[cfg(test)]
mod streams;
#[cfg(test)]
mod system_imports;
#[cfg(test)]
mod thread_exit;
#[cfg(test)]
#[path = "../support/tls.rs"]
mod tls;
#[cfg(test)]
mod twins;
#[cfg(test)]
#[path = "../support/volume.rs"]
mod volume;
#[cfg(test)]
mod watching;
#[cfg(test)]
mod writes;

#[cfg(test)]
use common::hooked;

#[cfg(test)]
velamen_testkit::child_tests! {
    installation => abi::installation();
    basic_file => hooked(abi::basic_file);
    eof_modes => hooked(abi::eof_modes);
    independent_and_duplicate => hooked(abi::independent_and_duplicate);
    open_semantics => hooked(abi::open_semantics);
    pass_through => abi::pass_through();
    binary_type_like_disk => binary_type::like_disk();
    native_and_directory => hooked(abi::native_and_directory);
    handle_reuse => hooked(abi::handle_reuse);
    many_handles => hooked(abi::many_handles);
    share_release => hooked(abi::share_release);
    imported_calls => hooked(mapping::imported_calls);
    read_only_views => hooked(mapping::read_only_views);
    view_limits => hooked(mapping::view_limits);
    view_lifetime => hooked(mapping::view_lifetime);
    fixed_address => hooked(mapping::fixed_address);
    mapping_disk_files_pass_through => hooked(mapping::disk_files_pass_through);
    handle_modifications => modify::handle_modifications();
    path_modifications => modify::path_modifications();
    outside_modifications => modify::outside_modifications();
    merged_directory_modifications => modify::merged_directory();
    copy_like_disk => copy::like_disk();
    copy_package_only => copy::package_only();
    metadata_package_file => common::merged(metadata::package_file);
    metadata_package_directory => common::merged(metadata::package_directory);
    metadata_merged_directory => common::merged(metadata::merged_directory);
    metadata_short_names => common::merged(metadata::short_names);
    metadata_final_paths => common::merged(metadata::final_paths);
    metadata_outside_file => common::merged_and_outside(metadata::outside_file);
    enumerate_package_only => common::merged(enumerate::package_only);
    enumerate_batching => common::merged(enumerate::batching);
    enumerate_single_entry => common::merged(enumerate::single_entry);
    enumerate_small_and_classes => common::merged(enumerate::small_and_classes);
    enumerate_merged => common::merged(enumerate::merged);
    enumerate_merged_asynchronous => common::merged(enumerate::merged_asynchronous);
    enumerate_outside_listing => common::merged_and_outside(enumerate::outside_listing);
    enumerate_merged_filters => common::merged_and_disk_copy(enumerate::merged_filters);
    enumerate_package_only_filters => common::merged_and_disk_copy(enumerate::package_only_filters);
    directory_classes => directory::ordered(directory::classes);
    directory_order => directory::ordered(directory::order);
    directory_query_flags => directory::ordered(directory::query_flags);
    directory_interleaved => directory::ordered(directory::interleaved);
    directory_overflow => directory::ordered(directory::overflow);
    directory_by_handle => directory::ordered(directory::by_handle_classes);
    directory_find_on_disk => directory::ordered(directory::find_on_disk);
    directory_from_app => directory::ordered(directory::from_app);
    find_package_only => common::merged(find::package_only);
    find_merged => common::merged(find::merged);
    find_root_listing => common::merged(find::root_listing);
    find_outside_listing => common::merged_and_outside(find::outside_listing);
    find_merged_filters => common::merged_and_disk_copy(find::merged_filters);
    find_errors => common::merged(find::errors);
    find_close_separation => common::merged(find::close_separation);
    from_app_like_disk => from_app::like_disk();
    from_app_package_entries_like_plain => from_app::package_entries_like_plain();
    handle_io_profiles => handle_io::profiles();
    handle_io_locks => handle_io::byte_range_locks();
    handle_io_overlapped_read => handle_io::overlapped_read();
    handle_io_completion => handle_io::completion();
    handle_io_status_blocks => handle_io::status_block_rule();
    handle_io_queries => handle_io::handle_queries();
    path_queries_native => common::merged(path_queries::native);
    path_queries_system => path_queries::system();
    path_queries_short_names => path_queries::short_names();
    patched_modules_stay_loaded => patched_modules::stay_loaded();
    system_imports => system_imports::prebound();
    missing_names => missing::errors();
    missing_names_created => missing::creation();
    missing_names_created_concurrently => missing::concurrent_creation();
    missing_current_directory => missing::current_directory_in_package();
    newer_functions_like_plain => newer_functions::package_entries_like_plain();
    nul_names_like_disk => nul_names::like_disk();
    relative_like_disk => relative::like_disk();
    real_roots_like_disk => real_roots::like_disk();
    short_names_like_disk => short_names::like_disk();
    renames_like_disk => renames::like_disk();
    set_information_like_disk => set_information::like_disk();
    renames_ignore_read_only => renames::ignore_read_only();
    materialized_like_disk => materialized::like_disk();
    materialized_old_handles => materialized::old_handles_like_disk();
    materialized_longest_name => materialized::longest_name_like_disk();
    materialized_attributes => materialized::attributes_like_disk();
    watching_root => watching::root_watcher();
    watching_package_directory => watching::package_directory_like_disk();
    watching_refused_package_directory => watching::refused_package_directory();
    package_directories_like_disk => package_directories::like_disk();
    package_directories_empty => package_directories::empty();
    sections_like_disk => sections::like_disk();
    sections_package_refusals => sections::package_refusals();
    sections_mapping_errors => sections::mapping_errors_like_disk();
    sections_extended => sections::extended_like_disk();
    streams_like_disk => streams::like_disk();
    streams_modified_like_disk => streams::modified_like_disk();
    streams_no_bitmap => streams::package_directories_have_no_bitmap();
    search_like_disk => search::like_disk();
    handle_info_like_disk => handle_info::like_disk();
    handle_info_alternate_names => handle_info::no_alternate_names();
    duplicates_like_disk => duplicates::like_disk();
    duplicates_stay_in_process => hooked(duplicates::stays_in_process);
    controls_like_disk => controls::like_disk();
    writes_like_disk => writes::like_disk();
    links_like_disk => links::like_disk();
    positions_like_disk => positions::like_disk();
    reads_failed_like_disk => reads::failed_reads_like_disk();
    reads_unbuffered_like_disk => reads::unbuffered_like_disk();
    reads_scatter_gather_like_disk => reads::scatter_gather_like_disk();
    priority_like_disk => priority::like_disk();
    layout_like_disk => layout::like_disk();
    thread_exit_calls => hooked(thread_exit::calls_without_tls_reach_the_system);
    thread_exit_files => hooked(thread_exit::packaged_files_keep_working_without_tls);
}
