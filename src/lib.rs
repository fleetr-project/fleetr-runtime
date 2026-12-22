//! Own OCI runtime: namespaces, cgroup v1/v2, pivot_root, overlayfs. No external runc/mount/ip commands.
//!
//! On Linux, [`Runtime`] starts a process as pid 1 of new PID, mount, UTS, IPC
//! and cgroup namespaces, inside a cgroup with [`Limits`], with its root
//! switched (pivot_root) to an overlay of a read-only rootfs directory, and
//! its stdout/stderr appended to a log file. Choices follow
//! docs/poc-runtime.md.
//!
//! On non-Linux targets the same public API compiles with a stub
//! [`Runtime`]: construction succeeds, `list` is empty, and `start` fails
//! with [`std::io::ErrorKind::Unsupported`], so dependents (dev mode, ctl,
//! fake agent) build natively on e.g. macOS without cfg of their own
//! (fleetr-runtime#13). Actually running containers there would need a VM
//! and is out of scope.
//!
//! This crate is the syscall boundary, so it does I/O; the decision logic that
//! can be pure (cgroup layout and limit plan) lives in [`cgroup`]. The OCI
//! layout code in [`oci`] and the registry pull in [`registry`] are
//! portable and compiled on every platform.
//!
//! Each container gets a persisted record (`<state_dir>/<id>/record.json`:
//! pid, the process start-time identity from `/proc/<pid>/stat`, and its
//! [`Spec`]), written before the container is released to run. A new
//! [`Runtime`] on the same state dir re-adopts those records, so containers
//! survive an agent restart instead of being orphaned (fleetr-runtime#12).
// shortcut: no network namespace (host networking) until Phase 2 networking.

pub mod cache;
pub mod cgroup;
pub mod oci;
pub mod registry;

pub use cgroup::{Layout, Limits};

use std::collections::BTreeMap;
use std::path::PathBuf;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::Runtime;

#[cfg(not(target_os = "linux"))]
mod stub;
#[cfg(not(target_os = "linux"))]
pub use stub::Runtime;

/// What to run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Spec {
    /// Directory used read-only as the container's root (an unpacked image).
    pub rootfs: PathBuf,
    /// `args[0]` is the executable's path inside the rootfs; no PATH lookup.
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    /// Working directory inside the rootfs (the image config's
    /// `WorkingDir`); empty means `/`. A non-empty value must be absolute.
    pub working_dir: PathBuf,
    pub limits: Limits,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Running,
    /// Exit code, or 128 + signal number if killed by a signal. `-1` means
    /// the exit status was never observed: an adopted container (see
    /// [`Runtime::new`]) is not our child, so it cannot be waited on.
    Exited(i32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    pub id: String,
    /// Host pid of the container's pid 1.
    pub pid: i32,
    pub state: State,
}

/// How the writable root is built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootfsMode {
    /// overlayfs: rootfs as lower, per-container upper and work dirs.
    Overlay,
    /// Fallback without overlayfs: copy the rootfs per container.
    Copy,
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && !id.contains(['/', '\0']) && !id.starts_with('.')
}

/// The error the non-Linux stub `Runtime::start` returns. Kept here (not in
/// the cfg-gated stub) so its kind and message are unit-tested on Linux too.
#[cfg(any(not(target_os = "linux"), test))]
pub(crate) fn unsupported_start_error(os: &str) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        format!(
            "fleetr-runtime: starting containers is only supported on Linux, \
             not on {os} (namespaces, cgroups and pivot_root have no equivalent there)"
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_start_error_is_unsupported_and_names_the_platform() {
        let e = unsupported_start_error("macos");
        assert_eq!(e.kind(), std::io::ErrorKind::Unsupported);
        assert!(e.to_string().contains("macos"), "{e}");
        assert!(e.to_string().contains("only supported on Linux"), "{e}");
    }

    #[test]
    fn valid_id_rejects_paths_and_dotfiles() {
        assert!(valid_id("web-1"));
        assert!(!valid_id(""));
        assert!(!valid_id("../escape"));
        assert!(!valid_id(".hidden"));
        assert!(!valid_id(&"x".repeat(65)));
    }
}
