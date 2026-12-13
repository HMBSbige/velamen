//! A placeholder file cannot be deleted while it is mapped, so a normal exit leaves its
//! directory behind; every runtime start removes the directories of processes that are gone.

use std::fs;
use std::path::Path;

use velamen_bootstrap::protocol::DIRECTORY_PREFIX;
use windows_sys::Win32::Foundation::{ERROR_INVALID_PARAMETER, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
};

use super::hook::abi::last_error;
use super::sys::files::CloseHandle;

const MAX_ENTRIES: usize = 65_536;

pub(crate) fn sweep() {
    sweep_in(&super::load::placeholder_parent());
}

fn sweep_in(temp: &Path) {
    let Ok(entries) = fs::read_dir(temp) else {
        return;
    };
    let own = std::process::id();
    for entry in entries.flatten().take(MAX_ENTRIES) {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(pid) = owner(name) else {
            continue;
        };
        if pid == own || running(pid) {
            continue;
        }
        let path = entry.path();
        if path.is_dir() {
            let _ = fs::remove_dir_all(&path);
        }
    }
}

/// Names are `velamen-<pid>-<nonce>`.
fn owner(name: &str) -> Option<u32> {
    let rest = name.strip_prefix(DIRECTORY_PREFIX)?;
    let (pid, nonce) = rest.split_once('-')?;
    if pid.is_empty() || nonce.is_empty() || !pid.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    if !nonce.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    pid.parse().ok()
}

/// Unless shown to have exited: a process this account may not open or wait for counts as
/// running. So does a later process with the same id, which keeps the directory until it exits
/// too; the name records no more of its owner.
fn running(pid: u32) -> bool {
    // SAFETY: no inherited handle is requested and the access is wait-only.
    let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
    if handle.is_null() {
        // No process has the id, or it is 0, the System Idle Process's, which runs no product.
        return last_error() != ERROR_INVALID_PARAMETER;
    }
    // A process that has exited can still be opened while anyone holds a handle to it; its
    // handle is signaled. Its exit code cannot tell, as a process may exit with STILL_ACTIVE.
    // SAFETY: the handle was opened with SYNCHRONIZE and is not waited for.
    let wait = unsafe { WaitForSingleObject(handle, 0) };
    // SAFETY: the handle came from OpenProcess and is closed exactly once here.
    let _ = unsafe { CloseHandle::call(handle) };
    wait != WAIT_OBJECT_0
}

#[cfg(test)]
mod tests {
    use std::process::{Command, Stdio};

    use super::*;

    #[test]
    fn reads_the_owner_of_a_placeholder_name() {
        assert_eq!(owner("velamen-1234-00000000000000ff"), Some(1234));
        assert_eq!(owner("velamen-1234-deadbeef"), Some(1234));
        assert_eq!(owner("velamen-1234"), None);
        assert_eq!(owner("velamen--1234"), None);
        assert_eq!(owner("velamen-12x4-abc"), None);
        assert_eq!(owner("velamen-1234-abcd-5"), None);
        assert_eq!(owner("other-1234-abcd"), None);
        assert_eq!(owner("velamen-"), None);
    }

    #[test]
    fn a_dead_owner_is_swept_and_a_live_one_is_kept() {
        let scratch = std::env::temp_dir().join(format!("velamen-sweep-{}", std::process::id()));
        let _ = fs::remove_dir_all(&scratch);
        fs::create_dir_all(&scratch).unwrap();
        // Windows never hands out this id, so OpenProcess reports it as invalid.
        let dead = scratch.join(format!("velamen-{}-00000000000000ab", u32::MAX - 3));
        fs::create_dir_all(dead.join("nested")).unwrap();
        fs::write(dead.join("module.dll"), b"placeholder").unwrap();

        let own = scratch.join(format!("velamen-{}-00000000000000cd", std::process::id()));
        fs::create_dir_all(&own).unwrap();

        sweep_in(&scratch);

        assert!(!dead.exists(), "a dead process's directory is removed");
        assert!(own.exists(), "the running process's directory stays");
        let _ = fs::remove_dir_all(&scratch);
    }

    /// A process that exited, here with the code of a running one, can be opened while its
    /// parent holds its handle, as `Child` does.
    #[test]
    fn an_owner_that_exited_is_swept_while_its_handle_is_open() {
        let scratch =
            std::env::temp_dir().join(format!("velamen-sweep-exited-{}", std::process::id()));
        let _ = fs::remove_dir_all(&scratch);
        fs::create_dir_all(&scratch).unwrap();
        let mut exited = Command::new("cmd")
            .args(["/c", "exit 259"])
            .spawn()
            .unwrap();
        assert_eq!(exited.wait().unwrap().code(), Some(259));
        let mut live = Command::new("cmd")
            .args(["/q", "/k"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let gone = scratch.join(format!("velamen-{}-00000000000000ab", exited.id()));
        let kept = scratch.join(format!("velamen-{}-00000000000000cd", live.id()));
        fs::create_dir_all(&gone).unwrap();
        fs::create_dir_all(&kept).unwrap();

        sweep_in(&scratch);

        let kept_exists = kept.exists();
        live.kill().unwrap();
        live.wait().unwrap();
        assert!(!gone.exists(), "the exited process's directory is removed");
        assert!(kept_exists, "the running process's directory stays");
        let _ = fs::remove_dir_all(&scratch);
    }
}
