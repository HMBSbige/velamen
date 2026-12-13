use std::fs;
use std::path::Path;

use velamen_host::FileId;
use velamen_testkit::{Scratch, link_dir};

fn scratch(test: &str) -> Scratch {
    Scratch::new_in(Path::new(env!("CARGO_TARGET_TMPDIR")), test)
}

fn id(path: &Path) -> FileId {
    FileId::of_path(path).unwrap()
}

#[test]
fn hard_links_share_an_identity() {
    let dir = scratch("hard-links");
    let file = dir.join("file");
    fs::write(&file, b"bytes").unwrap();
    let link = dir.join("link");
    fs::hard_link(&file, &link).unwrap();
    let copy = dir.join("copy");
    fs::copy(&file, &copy).unwrap();

    assert_eq!(id(&file), id(&link));
    assert_ne!(id(&file), id(&copy));
    assert_ne!(id(&file), id(&dir));
    let metadata = fs::symlink_metadata(&file).unwrap();
    if cfg!(unix) {
        assert_eq!(FileId::from_metadata(&metadata), Some(id(&file)));
    } else {
        assert_eq!(FileId::from_metadata(&metadata), None);
    }
}

#[test]
fn links_are_not_followed() {
    let dir = scratch("links");
    let target = dir.join("target %PATH% with spaces");
    fs::create_dir(&target).unwrap();
    let link = dir.join("link");
    link_dir(&target, &link);
    assert_eq!(
        fs::canonicalize(&link).unwrap(),
        fs::canonicalize(&target).unwrap()
    );
    assert_ne!(id(&link), id(&target));
}
