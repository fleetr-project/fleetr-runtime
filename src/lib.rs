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
//! pid, the process start-time identity from `/proc/<pid>/stat`, its
//! [`Spec`], and the Pod grouping fields `pod`/`container`/`pod_ip`),
//! written before the container is released to run. A new [`Runtime`] on
//! the same state dir re-adopts those records, so containers survive an
//! agent restart instead of being orphaned (fleetr-runtime#12).
//!
//! Networking (fleetr-runtime#28, design in fleetr `docs/networking.md`):
//! a container's [`Spec::network`] is [`Network::Host`] (the historical
//! behaviour, still the default until fleetr-runtime#29 flips the agent),
//! [`Network::New`] (a fresh per-Pod netns with a veth to the
//! [`BRIDGE_NAME`] bridge, loopback and `eth0` up, the Pod IP assigned,
//! default route via the gateway), or [`Network::Join`] (share a live
//! sibling container's netns: one netns per Pod). The bridge is created
//! idempotently by `Runtime::ensure_bridge`; the runtime never deletes
//! it. There is no silent fallback: if netns/veth/bridge setup fails, the
//! start fails with that error.

pub mod cache;
pub mod cgroup;
pub mod oci;
pub mod registry;

pub use cgroup::{Layout, Limits};

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::PathBuf;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod netlink;
#[cfg(target_os = "linux")]
pub use linux::Runtime;

#[cfg(not(target_os = "linux"))]
mod stub;
#[cfg(not(target_os = "linux"))]
pub use stub::Runtime;

/// The host bridge every Pod veth attaches to (docs/networking.md). It
/// holds the Node slice's gateway address and is never deleted by the
/// runtime; removing it is an operator action on a drained Node.
pub const BRIDGE_NAME: &str = "fleetr0";

/// An IPv4 CIDR range, e.g. a Node's Pod slice `10.244.3.0/24`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Net {
    pub addr: Ipv4Addr,
    pub prefix_len: u8,
}

impl Ipv4Net {
    /// `None` when `prefix_len > 32`.
    pub fn new(addr: Ipv4Addr, prefix_len: u8) -> Option<Ipv4Net> {
        (prefix_len <= 32).then_some(Ipv4Net { addr, prefix_len })
    }

    fn mask(&self) -> u32 {
        if self.prefix_len == 0 {
            0
        } else {
            u32::MAX << (32 - self.prefix_len)
        }
    }

    /// The network (first) address of the range.
    pub fn network(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.addr) & self.mask())
    }

    /// The broadcast (last) address of the range.
    pub fn broadcast(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.network()) | !self.mask())
    }

    pub fn contains(&self, addr: Ipv4Addr) -> bool {
        u32::from(addr) & self.mask() == u32::from(self.network())
    }

    pub fn overlaps(&self, other: &Ipv4Net) -> bool {
        self.contains(other.network()) || other.contains(self.network())
    }
}

impl std::fmt::Display for Ipv4Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network(), self.prefix_len)
    }
}

/// How a container joins the network (docs/networking.md, Boundaries).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Network {
    /// Share the host network namespace (`hostNetwork` Pods, and every
    /// Pod until fleetr-runtime#29 flips the agent default). No Pod IP.
    #[default]
    Host,
    /// A fresh per-Pod netns: `CLONE_NEWNET`, a veth pair to
    /// [`BRIDGE_NAME`], `ip` on `eth0`, loopback up, default route via
    /// `gateway`. The agent allocates `ip` (fleetr-runtime#29); the
    /// runtime does not allocate. The bridge must already exist
    /// (`Runtime::ensure_bridge`); a missing bridge fails the start.
    New {
        ip: Ipv4Addr,
        gateway: Ipv4Addr,
        mtu: u32,
    },
    /// Share the netns of the live sibling container `sibling_id` (same
    /// Pod): the child `setns`es into it before `pivot_root` and does
    /// not reconfigure `eth0`, addresses or routes. Fails visibly if the
    /// sibling is not live; never falls back to [`Network::Host`].
    Join { sibling_id: String },
}

/// Deterministic host-side veth name for a Pod: `flv` plus 12 hex chars
/// of the SHA-256 of the Pod name, exactly the 15-byte interface-name
/// limit. Deterministic because the veth belongs to the Pod netns, not
/// to whichever container happened to run [`Network::New`]: cleanup and
/// re-adoption after an agent restart find it by Pod name alone.
pub fn host_veth_name(pod: &str) -> String {
    veth_name("flv", pod)
}

/// Temporary name of the Pod-side veth end before it moves into the Pod
/// netns and is renamed `eth0` there. Same hash as [`host_veth_name`]
/// under a different prefix, so the pair is recognisable in listings.
pub(crate) fn peer_veth_name(pod: &str) -> String {
    veth_name("flp", pod)
}

fn veth_name(prefix: &str, pod: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(pod.as_bytes());
    let mut name = String::with_capacity(15);
    name.push_str(prefix);
    for byte in &digest[..6] {
        name.push_str(&format!("{byte:02x}"));
    }
    name
}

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
    /// Network mode; [`Network::Host`] unless the caller asks for a
    /// per-Pod netns.
    pub network: Network,
    /// Pod this container belongs to, and its name within the Pod.
    /// Persisted in the container record so Pod grouping (shared netns,
    /// shared IP, last-container veth cleanup) survives an agent restart
    /// without parsing the container id, which is ambiguous when names
    /// contain dots. The agent fills these in (fleetr-runtime#29);
    /// `None` is a legacy/standalone container, grouped by its id.
    pub pod: Option<String>,
    pub container: Option<String>,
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
    fn ipv4net_contains_and_overlaps() {
        let slice = Ipv4Net::new("10.244.3.0".parse().unwrap(), 24).unwrap();
        assert!(slice.contains("10.244.3.1".parse().unwrap()));
        assert!(slice.contains("10.244.3.255".parse().unwrap()));
        assert!(!slice.contains("10.244.4.1".parse().unwrap()));
        // Host bits in the address are masked off.
        let host = Ipv4Net::new("10.244.3.7".parse().unwrap(), 24).unwrap();
        assert_eq!(host.network(), slice.network());
        assert_eq!(
            slice.broadcast(),
            "10.244.3.255".parse::<Ipv4Addr>().unwrap()
        );
        assert_eq!(host.to_string(), "10.244.3.0/24");
        let inside = Ipv4Net::new("10.244.3.128".parse().unwrap(), 25).unwrap();
        let beside = Ipv4Net::new("10.244.4.0".parse().unwrap(), 24).unwrap();
        let wider = Ipv4Net::new("10.244.0.0".parse().unwrap(), 16).unwrap();
        assert!(slice.overlaps(&inside));
        assert!(inside.overlaps(&slice));
        assert!(!slice.overlaps(&beside));
        assert!(slice.overlaps(&wider));
        assert!(Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 33).is_none());
        let all = Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 0).unwrap();
        assert!(all.contains("192.168.1.1".parse().unwrap()));
    }

    #[test]
    fn veth_names_are_deterministic_and_fit_the_ifname_limit() {
        let a = host_veth_name("web-abc123");
        assert_eq!(a, host_veth_name("web-abc123"));
        assert_ne!(a, host_veth_name("web-abc124"));
        assert_eq!(a.len(), 15, "{a}");
        assert!(a.starts_with("flv"), "{a}");
        let peer = peer_veth_name("web-abc123");
        assert_eq!(peer.len(), 15, "{peer}");
        assert!(peer.starts_with("flp"), "{peer}");
        assert_ne!(a, peer);
        // Long Pod names hash down to the same fixed length.
        assert_eq!(host_veth_name(&"x".repeat(253)).len(), 15);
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
