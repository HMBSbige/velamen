use std::path::Path;

use velamen_runtime::file_service::FileService;
use velamen_runtime::{PackageFile, Region, open_backing};
use velamen_testkit::virtual_root;

use crate::volume::VOLUME;

pub(crate) fn service(path: &Path, root: &Path) -> &'static FileService {
    let package = PackageFile::load(open_backing(path).unwrap(), Region::At(0)).unwrap();
    FileService::mount(package, virtual_root(root.to_str().unwrap()), VOLUME).unwrap()
}
