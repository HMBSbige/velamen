use velamen_format::{Directory, Lookup};
use velamen_testkit::utf16;
use velamen_vfs::{
    Base, Error, OpenRequest, Opened, Target, Verdict, Vfs, access, creation, flags, options, share,
};

use crate::common::{decided, resolve, twin_vfs, vfs};

fn directory<'a>(vfs: &Vfs<'a>, path: &str) -> Directory<'a> {
    match vfs.index().find(&utf16(path)) {
        Lookup::Entry(entry) => entry.as_directory().unwrap(),
        Lookup::Root(root) => root,
        _ => panic!("{path}"),
    }
}

#[test]
fn targets_of_another_view_are_refused() {
    let vfs = vfs();
    let twin = twin_vfs();
    let request = OpenRequest::from_create_file(
        access::GENERIC_READ,
        share::READ,
        creation::OPEN_EXISTING,
        flags::BACKUP_SEMANTICS,
    )
    .unwrap();
    // An exclusive open of our file must not decide anything for the twin's entry with
    // the same id.
    let Verdict::Package(own) = resolve(&vfs, "ten.bin") else {
        panic!("ten.bin");
    };
    let exclusive =
        OpenRequest::from_create_file(access::GENERIC_READ, 0, creation::OPEN_EXISTING, 0).unwrap();
    let _exclusive = vfs.open(own, &exclusive).unwrap();
    for path in [
        "ten.bin",
        "libnative.dll",
        r"data\sub",
        "only",
        r"D:\Tools",
        "ten.bin:x",
    ] {
        let Verdict::Package(theirs) = resolve(&twin, path) else {
            panic!("{path}");
        };
        if let Target::File(entry) = theirs {
            let own = vfs.index().entry(entry.id()).unwrap();
            assert_eq!(own.name(), entry.name());
            assert_eq!(own.data_range(), entry.data_range());
        }
        let result = vfs.open(theirs, &request).map(|_| ());
        assert_eq!(result, Err(Error::InvalidParameter), "{path}");
    }
    let Verdict::Package(theirs) = resolve(&twin, "ten.bin") else {
        panic!("ten.bin");
    };
    assert!(matches!(twin.open(theirs, &request), Ok(Opened::File(_))));
}

#[test]
fn bases_of_another_view_are_refused() {
    let vfs = vfs();
    let twin = twin_vfs();
    let request = OpenRequest::new(
        access::GENERIC_READ | access::SYNCHRONIZE,
        share::READ,
        1,
        options::SYNCHRONOUS_IO_NONALERT,
    )
    .unwrap();
    let their_root = directory(&twin, "");
    let their_only = directory(&twin, "only");
    for (base, name) in [
        (Base::Merged(their_root), ""),
        (Base::Merged(their_root), "ten.bin"),
        (Base::Merged(their_root), "missing.txt"),
        (Base::Merged(directory(&twin, "data")), r"sub\deep.txt"),
        (Base::PackageOnly(their_only), "inner"),
        (Base::PackageOnly(their_only), "missing"),
    ] {
        assert!(
            matches!(
                decided(vfs.resolve_relative(base, &utf16(name))),
                Verdict::Fail(Error::InvalidParameter)
            ),
            "{name}"
        );
        assert!(
            matches!(
                decided(vfs.open_relative(base, &utf16(name), &request)),
                Verdict::Fail(Error::InvalidParameter)
            ),
            "{name}"
        );
    }
    let their_file = their_root.find(&utf16("ten.bin")).unwrap();
    assert!(matches!(
        decided(vfs.resolve_relative(Base::File(their_file), &[])),
        Verdict::Fail(Error::InvalidParameter)
    ));
    assert!(matches!(
        decided(vfs.open_relative(
            Base::Merged(directory(&vfs, "")),
            &utf16("ten.bin"),
            &request
        )),
        Verdict::Package(Opened::File(_))
    ));
    assert!(matches!(
        decided(vfs.resolve_relative(Base::Merged(directory(&vfs, "")), &utf16("missing.txt"))),
        Verdict::PassThrough
    ));
}
