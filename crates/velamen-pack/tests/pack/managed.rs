use velamen_pack::{inspect, verify};
use velamen_testkit::Scratch;
use velamen_testkit::pe::{I386, Pe};

use crate::common::{file_info, manifest, pack, package_characteristics, read};

const IMAGE_FILE_DLL: u16 = 0x2000;

#[test]
fn only_managed_assemblies_without_the_dll_flag_change_in_the_package() {
    let scratch = Scratch::new("managed-dll-flag");
    let managed_exe = Pe::dll().managed(true).machine(I386).exe_flags().build();
    let managed_dll = Pe::dll().managed(true).machine(I386).build();
    let native_exe = Pe::exe().build();
    scratch.write("app/app.exe", &Pe::exe().build());
    scratch.write("app/app.dll", &managed_exe);
    scratch.write("app/lib.dll", &managed_dll);
    scratch.write("app/tool.exe", &native_exe);
    scratch.write("app/data.txt", b"not a PE image");
    manifest(&scratch, "app.exe", &["."]);

    pack(&scratch).unwrap();
    assert!(
        read(&scratch.path("app/app.dll")) == managed_exe,
        "the input assembly changed"
    );

    let product = read(&scratch.path("dist/app.exe"));
    let inspection = inspect(&product, "app.exe").unwrap();
    assert!(inspection.problems.is_empty(), "{:?}", inspection.problems);
    let file = |path: &str| file_info(&inspection, path);

    assert!(file("app.dll").dll_flag_added);
    assert!(!file("lib.dll").dll_flag_added);
    assert!(!file("tool.exe").dll_flag_added);
    assert!(!file("data.txt").dll_flag_added);

    let json = serde_json::to_value(&inspection).unwrap();
    let json_file = |path: &str| {
        json["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|file| file["path"] == path)
            .unwrap()
    };
    assert_eq!(json_file("app.dll")["dll_flag_added"], true);
    assert!(json_file("lib.dll").get("dll_flag_added").is_none());

    assert_eq!(
        package_characteristics(&product, &inspection, "app.dll"),
        0x0022 | IMAGE_FILE_DLL
    );
    assert_eq!(
        package_characteristics(&product, &inspection, "lib.dll"),
        0x2022
    );
    assert_eq!(
        package_characteristics(&product, &inspection, "tool.exe"),
        0x0022
    );

    let verification = verify(&scratch.path("dist/app.exe")).unwrap();
    assert!(verification.ok, "{:?}", verification.findings);
}
