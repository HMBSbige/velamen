//! Hooks are process-wide, so each case runs in a child process of its own.

#![cfg(all(windows, target_arch = "x86_64"))]

#[cfg(test)]
#[path = "../support/events.rs"]
mod events;
#[cfg(test)]
#[path = "../support/loader.rs"]
#[expect(
    dead_code,
    reason = "the views load and free modules but call into none"
)]
mod loader;
#[cfg(test)]
mod named;
#[cfg(test)]
#[path = "../support/service.rs"]
mod service;
#[cfg(test)]
mod views;
#[cfg(test)]
#[path = "../support/volume.rs"]
mod volume;

#[cfg(test)]
velamen_testkit::child_tests! {
    #[ignore = "needs the built x64 driver sample: cargo xtask samples build --arch x64 --sample driver --dotnet 10"]
    data_views => views::hooked(|_| views::data_views());
    named_resources => views::named_resources();
    numeric_resource_names => views::numeric_resource_names();
    strings_in_place => views::strings_in_place();
    resource_handles => views::resource_handles();
    foreign_resource_handles => views::foreign_resource_handles();
    load_string_results => views::load_string_results();
    #[ignore = "needs the built x64 driver sample: cargo xtask samples build --arch x64 --sample driver --dotnet 10"]
    language_and_directory => views::hooked(|plugin| views::language_and_directory(&plugin.disk));
    #[ignore = "needs the built x64 driver sample: cargo xtask samples build --arch x64 --sample driver --dotnet 10"]
    loaded_image_resources => views::hooked(|plugin| views::loaded_image_resources(&plugin.disk));
    #[ignore = "needs the built x64 driver sample: cargo xtask samples build --arch x64 --sample driver --dotnet 10"]
    views_have_no_identity => views::hooked(|plugin| views::views_have_no_identity(&plugin.deployed));
    #[ignore = "needs the built x64 driver sample: cargo xtask samples build --arch x64 --sample driver --dotnet 10"]
    image_identity => views::hooked(|_| views::image_identity());
    #[ignore = "needs the built x64 driver sample: cargo xtask samples build --arch x64 --sample driver --dotnet 10"]
    view_then_image_identity => views::hooked(|_| views::view_then_image_identity());
}
