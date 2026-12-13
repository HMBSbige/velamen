use std::fs;
use std::io;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

/// A directory this process created, removed with its contents when dropped.
#[derive(Debug)]
#[must_use]
pub struct Scratch(PathBuf);

impl Scratch {
    /// A new directory for the test `name` in `velamen-tests` in the temporary directory.
    pub fn new(name: &str) -> Self {
        let parent = std::env::temp_dir().join("velamen-tests");
        fs::create_dir_all(&parent).unwrap();
        Self::new_in(&parent, name)
    }

    /// A new directory in `parent` named after `name`, this process and a counter.
    pub fn new_in(parent: &Path, name: &str) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let unique = NEXT.fetch_add(1, Ordering::Relaxed);
        Self::create(parent, &format!("{name}-{}-{unique}", std::process::id()))
    }

    /// Creates `parent\stem`, or `stem-1`, `stem-2`, … while the name is taken by anything;
    /// never adopts an existing entry.
    fn create(parent: &Path, stem: &str) -> Self {
        for attempt in 0..100_u32 {
            let path = match attempt {
                0 => parent.join(stem),
                _ => parent.join(format!("{stem}-{attempt}")),
            };
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("creating {}: {error}", path.display()),
            }
        }
        panic!("no free name for {stem} in {}", parent.display());
    }

    /// `relative` inside the directory.
    pub fn path(&self, relative: impl AsRef<Path>) -> PathBuf {
        self.0.join(relative)
    }

    /// The directory as a string.
    pub fn str(&self) -> &str {
        self.0.to_str().unwrap()
    }

    /// Writes a file at `relative`, creating its directories.
    pub fn write(&self, relative: impl AsRef<Path>, bytes: &[u8]) -> PathBuf {
        let path = self.path(relative);
        write(&path, bytes);
        path
    }

    /// Creates the directory `relative` and its parents.
    pub fn dir(&self, relative: impl AsRef<Path>) -> PathBuf {
        let path = self.path(relative);
        fs::create_dir_all(&path).unwrap();
        path
    }
}

impl Deref for Scratch {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Writes a file at `path`, creating its directories.
pub fn write(path: &Path, bytes: &[u8]) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

/// Makes `link` an alias of the directory `target`: a symbolic link on Unix, a junction on
/// Windows, which needs no symlink privilege.
pub fn link_dir(target: &Path, link: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).unwrap();
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        use std::process::Command;

        // Keep paths out of the command text so cmd cannot reinterpret them, including
        // percent signs in checkout paths.
        let output = Command::new("cmd.exe")
            .raw_arg(r#"/d /v:off /c mklink /J "%VELAMEN_TEST_LINK%" "%VELAMEN_TEST_TARGET%""#)
            .env("VELAMEN_TEST_LINK", link)
            .env("VELAMEN_TEST_TARGET", target)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::Scratch;

    #[test]
    fn a_scratch_never_adopts_or_removes_existing_entries() {
        let parent = Scratch::new("scratch");
        let earlier = parent.write("run/marker.txt", b"earlier");
        let file = parent.write("run-1", b"file");

        let owned = Scratch::create(&parent, "run");
        assert_eq!(&*owned, parent.path("run-2"));
        assert_eq!(fs::read_dir(&*owned).unwrap().count(), 0);
        owned.write("mine.txt", b"mine");
        drop(owned);

        assert!(!parent.path("run-2").exists());
        assert_eq!(fs::read(&earlier).unwrap(), b"earlier");
        assert_eq!(fs::read_dir(parent.path("run")).unwrap().count(), 1);
        assert_eq!(fs::read(&file).unwrap(), b"file");
    }
}
