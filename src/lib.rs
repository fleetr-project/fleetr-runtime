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
//! Networking (fleetr-runtime#28/#29, design in fleetr
//! `docs/networking.md`): a container's [`Spec::network`] is
//! [`Network::Host`] (host networking, for `hostNetwork` Pods),
//! [`Network::New`] (a fresh per-Pod netns with a veth to the
//! [`BRIDGE_NAME`] bridge, loopback and `eth0` up, the Pod IP assigned
//! with the Node slice's prefix length, default route via the
//! gateway), or [`Network::Join`] (share a live sibling container's
//! netns: one netns per Pod). The bridge is created idempotently by
//! `Runtime::ensure_bridge`; the runtime never deletes it. There is no
//! silent fallback: if netns/veth/bridge setup fails, the start fails
//! with that error. Pod IP allocation is agent-local and derived from
//! the container records: see [`ipam`] and
//! `Runtime::record_allocations`. Service cluster IPs are held as `/32`
//! addresses on the bridge by `Runtime::sync_cluster_ips`, so the
//! agent's userspace proxy can listen on them (fleetr#121). Cross-Node Pod
//! routes (one per peer Node slice, via its host address, protocol
//! [`NODE_ROUTE_PROTOCOL`]) are reconciled by `Runtime::sync_node_routes`
//! (fleetr-runtime#38). NAT egress (the `ip fleetr` nftables table:
//! masquerade outside the Pod/Service CIDRs, forward accepts, and the
//! `--no-nat-egress` isolation variant) is reconciled by
//! `Runtime::sync_nat_egress` (fleetr-runtime#39). When
//! [`Spec::dns_server`] is set (the agent passes the bridge gateway for
//! non-`hostNetwork` Pods), the runtime writes `/etc/resolv.conf` into
//! the container's own writable rootfs before releasing the child, so
//! Service names resolve through the agent-local DNS (fleetr#122);
//! `hostNetwork` containers keep the host resolver untouched.
//!
//! Checkpoint/restore for live migration lives in [`checkpoint`]
//! (fleetr-runtime#40): CRIU via dynamically loaded `libcriu`, with
//! capability detection naming why it is unavailable on a host that
//! cannot do it. Orchestration is fleetr-migrate's, not this crate's.
//!
//! [`Spec::mounts`] bind-mounts host directories into the container
//! (fleetr-runtime#69): each [`Mount`] is validated before start
//! (absolute target inside the rootfs, no duplicates, existing source
//! directory, read-only only in this slice), its target directory is
//! created in the writable rootfs without following a symlink out of
//! the rootfs, and the child bind-mounts the source there and
//! remounts it read-only before `pivot_root`. This is the primitive
//! for delivering Pod/Service leaf certificate files: the agent keeps
//! a per-Pod directory on the host and renews by atomic rename inside
//! it, and a rename on the host side is visible through the bind
//! mount, so the container sees renewed files without a restart.
//!
//! `Runtime::exec` runs a short command inside a running container
//! (fleetr-runtime#61, for Exec probes): it `setns`es into the
//! container's mount/PID/net/UTS/IPC namespaces, chroots to the
//! container root, and execs the argv with the container's environment
//! and working directory, capturing bounded stdout/stderr under a
//! timeout. On a host where the agent cannot enter another
//! process's namespaces (no CAP_SYS_ADMIN in the container's user
//! namespace, or a seccomp/LSM policy refusing `setns` — the dev
//! VM's seccomp profile refuses it outright, observed 2026-12-30),
//! exec degrades to [`ExecError::NamespaceEntry`] instead of running
//! the command on the host. Real namespace entry is verified by the
//! root exec e2e workflow (`.github/workflows/exec-e2e.yml`), where
//! a skip is a failure.

pub mod cache;
pub mod cgroup;
pub mod checkpoint;
pub mod ipam;
pub mod oci;
pub mod registry;

pub use cgroup::{Layout, Limits, Stats};

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::PathBuf;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod log_capture;
#[cfg(target_os = "linux")]
mod netlink;
#[cfg(target_os = "linux")]
mod nft;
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

/// Bound on a container's log file (`<state_dir>/<id>/log`): the
/// reader thread that drains the container's stdout/stderr FIFO
/// drops the oldest undrained bytes rather than letting the file
/// grow past this, so sustained output rotates even if the caller
/// stops draining (fleetr-runtime#67). Matches the agent's total
/// per-container log retention, so the file can hold a full
/// retention window of undrained output.
pub const LOG_FILE_MAX_BYTES: u64 = 10 << 20;

/// rtnetlink protocol marking routes fleetr installed for cross-Node Pod
/// networking (docs/cross-node-networking.md in fleetr, fleetr#132): 196 is
/// unassigned in the kernel's `rt_prot` space. Reconciliation only ever
/// withdraws routes carrying it, never an operator's.
pub const NODE_ROUTE_PROTOCOL: u8 = 196;

/// An IPv4 CIDR range, e.g. a Node's Pod slice `10.244.3.0/24`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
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

    /// The slice gateway by convention: network + 1 (docs/networking.md,
    /// Addressing). `None` when the prefix leaves no usable address
    /// (`prefix_len > 30`).
    pub fn gateway(&self) -> Option<Ipv4Addr> {
        (self.prefix_len <= 30).then(|| Ipv4Addr::from(u32::from(self.network()) + 1))
    }
}

impl std::str::FromStr for Ipv4Net {
    type Err = String;

    /// Parse `"10.244.3.0/24"`. Host bits are masked off, so the result
    /// is always the network address and `to_string` round-trips.
    /// Rejects a bad address, a missing or repeated `/`, and a prefix
    /// length above 32.
    fn from_str(s: &str) -> Result<Ipv4Net, String> {
        let (addr, prefix) = s
            .split_once('/')
            .ok_or_else(|| format!("bad IPv4 CIDR {s:?}: missing '/'"))?;
        let addr: Ipv4Addr = addr
            .parse()
            .map_err(|_| format!("bad IPv4 CIDR {s:?}: bad address"))?;
        if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("bad IPv4 CIDR {s:?}: bad prefix length"));
        }
        let prefix_len: u8 = prefix
            .parse()
            .map_err(|_| format!("bad IPv4 CIDR {s:?}: bad prefix length"))?;
        let net = Ipv4Net::new(addr, prefix_len)
            .ok_or_else(|| format!("bad IPv4 CIDR {s:?}: prefix length above 32"))?;
        Ok(Ipv4Net {
            addr: net.network(),
            prefix_len,
        })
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
    /// Share the host network namespace (`hostNetwork` Pods). No Pod
    /// IP. Still the [`Spec`] default: callers opt into a per-Pod
    /// netns explicitly.
    #[default]
    Host,
    /// A fresh per-Pod netns: `CLONE_NEWNET`, a veth pair to
    /// [`BRIDGE_NAME`], `ip`/`prefix_len` on `eth0`, loopback up,
    /// default route via `gateway`. `prefix_len` is the Node slice's
    /// mask, so `eth0` carries the slice prefix rather than a hardcoded
    /// /24. The agent allocates `ip` (see [`ipam`]); the runtime does
    /// not allocate, but refuses an `ip` another Pod already holds. The
    /// bridge must already exist (`Runtime::ensure_bridge`); a missing
    /// bridge fails the start.
    New {
        ip: Ipv4Addr,
        gateway: Ipv4Addr,
        prefix_len: u8,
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

/// A host directory bind-mounted into the container at `target`
/// (fleetr-runtime#69), e.g. the per-Pod certificate directory the
/// agent renews by atomic rename: a rename inside `source` on the
/// host is visible through the bind mount, so renewed leaf files
/// reach the workload without a restart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    /// Host directory to bind-mount. Must exist and be a directory
    /// at start; a refused mount fails the start, never a silent
    /// skip.
    pub source: PathBuf,
    /// Absolute path inside the container rootfs where `source`
    /// appears. Must not be `/`, must not contain `..`, and must
    /// not duplicate or nest inside another mount's target. The
    /// target directory is created in the writable rootfs if the
    /// image does not have it; a symlink at or above the target is
    /// resolved inside the rootfs and never followed out of it.
    pub target: PathBuf,
    /// Mount read-only. Only `true` is supported in this slice:
    /// `false` is refused at start rather than silently mounting
    /// read-write or read-only. The field is named so read-write
    /// can be added later without changing the type.
    pub read_only: bool,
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
    /// contain dots. The agent fills these in; `None` is a
    /// legacy/standalone container, grouped by its id.
    pub pod: Option<String>,
    pub container: Option<String>,
    /// Cluster DNS server to inject as `/etc/resolv.conf`'s nameserver
    /// (fleetr#122): the agent sets the bridge gateway for
    /// [`Network::New`]/[`Network::Join`] starts and leaves it `None`
    /// for [`Network::Host`], whose resolver stays the host's. The
    /// write happens into this container's own writable rootfs (the
    /// overlay upper, or the copied tree) before the child is released,
    /// on every start, so a slice change cannot leave a stale
    /// nameserver; it never follows a symlink out of the rootfs.
    pub dns_server: Option<Ipv4Addr>,
    /// Host directories bind-mounted into the container, empty by
    /// default so existing callers and persisted records (which
    /// decode a missing field as no mounts) keep working. See
    /// [`Mount`].
    pub mounts: Vec<Mount>,
}

/// The mount targets' shape rules, checked the same way on every
/// platform and when decoding a persisted record: absolute, not
/// `/`, no `..` components (`.` is normalized away), no duplicates, no nesting, not
/// under the runtime-owned `/proc` or `/.fleetr-old`, and
/// read-only only. Source existence is *not* checked here: a
/// record being re-adopted must decode even if its source has
/// since been removed.
pub(crate) fn validate_mount_shapes(mounts: &[Mount]) -> std::io::Result<()> {
    use std::path::Component;
    let bad = |message: String| std::io::Error::new(std::io::ErrorKind::InvalidInput, message);
    let mut targets: Vec<Vec<std::ffi::OsString>> = Vec::new();
    for mount in mounts {
        if !mount.read_only {
            return Err(bad(format!(
                "mount {:?} -> {:?}: read-write mounts are not supported yet; \
                 only read_only: true mounts start",
                mount.source, mount.target
            )));
        }
        if !mount.target.is_absolute() {
            return Err(bad(format!(
                "mount target {:?} must be absolute",
                mount.target
            )));
        }
        let mut parts: Vec<std::ffi::OsString> = Vec::new();
        for component in mount.target.components() {
            match component {
                Component::RootDir => {}
                Component::Normal(name) => parts.push(name.to_os_string()),
                Component::ParentDir | Component::CurDir | Component::Prefix(_) => {
                    return Err(bad(format!(
                        "mount target {:?} must not contain `..` or `.` components",
                        mount.target
                    )));
                }
            }
        }
        if parts.is_empty() {
            return Err(bad(
                "mount target must not be `/` (the container root itself)".into(),
            ));
        }
        if parts[0] == "proc" || parts[0] == ".fleetr-old" {
            return Err(bad(format!(
                "mount target {:?} is under a runtime-owned path",
                mount.target
            )));
        }
        for seen in &targets {
            if *seen == parts {
                return Err(bad(format!("duplicate mount target {:?}", mount.target)));
            }
            // A mount nested inside another would resolve its target
            // through the outer (read-only) bind mount instead of
            // the writable rootfs, so it could never be created.
            if parts.starts_with(seen) || seen.starts_with(&parts) {
                return Err(bad(format!(
                    "mount target {:?} nests inside another mount target",
                    mount.target
                )));
            }
        }
        targets.push(parts);
    }
    Ok(())
}

/// Full mount validation before start, identical in the Linux
/// runtime and the non-Linux stub: the shape rules plus every
/// source existing as a directory.
pub(crate) fn validate_mounts(mounts: &[Mount]) -> std::io::Result<()> {
    validate_mount_shapes(mounts)?;
    for mount in mounts {
        match std::fs::metadata(&mount.source) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("mount source {:?} is not a directory", mount.source),
                ));
            }
            Err(e) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("mount source {:?} -> {:?}: {e}", mount.source, mount.target),
                ));
            }
        }
    }
    Ok(())
}

/// The `/etc/resolv.conf` the runtime injects for `dns_server`
/// (docs/networking.md, "DNS" in fleetr): the gateway nameserver, the
/// `svc.cluster.local` search domain so a bare Service name resolves,
/// and `ndots:1` so a dotted Service name is tried as-is first.
pub fn resolv_conf(dns_server: Ipv4Addr) -> String {
    format!(
        "nameserver {dns_server}\n\
         search svc.cluster.local\n\
         options ndots:1 timeout:2 attempts:2\n"
    )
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
    /// Pod grouping from the container's [`Spec`]: the Pod and the
    /// container's name within it, `None` for legacy/standalone
    /// containers.
    pub pod: Option<String>,
    pub container: Option<String>,
    /// The Pod IP the container holds, `None` for host networking.
    pub pod_ip: Option<Ipv4Addr>,
}

/// Most stdout (and, separately, stderr) bytes `Runtime::exec`
/// captures; anything beyond is drained and discarded so a chatty
/// command cannot block on a full pipe or exhaust the agent's memory,
/// and the matching `*_truncated` flag on [`ExecOutput`] is set.
pub const EXEC_MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// The result of a command that ran to completion inside a container
/// (`Runtime::exec`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecOutput {
    /// Exit code, or 128 + signal number if killed by a signal (the
    /// same convention as [`State::Exited`]).
    pub exit_code: i32,
    /// Captured stdout, at most [`EXEC_MAX_OUTPUT_BYTES`] bytes.
    pub stdout: Vec<u8>,
    /// Captured stderr, at most [`EXEC_MAX_OUTPUT_BYTES`] bytes.
    pub stderr: Vec<u8>,
    /// True when stdout produced more than the capture bound.
    pub stdout_truncated: bool,
    /// True when stderr produced more than the capture bound.
    pub stderr_truncated: bool,
}

/// Why `Runtime::exec` did not produce an [`ExecOutput`]. The variants
/// are distinguishable so a probe runner can tell "container gone"
/// from "command missing" from "timed out" without parsing messages.
#[derive(Debug)]
pub enum ExecError {
    /// No container with that id is running (unknown, exited, or its
    /// recorded pid is gone/recycled). Nothing was executed.
    NotRunning(String),
    /// Entering the container's namespaces was refused (typically
    /// EPERM: the agent lacks privilege over the container's user
    /// namespace). The command did not run anywhere; there is no
    /// host-side fallback.
    NamespaceEntry(String),
    /// The command does not exist inside the container: `argv[0]`
    /// (after the PATH search for a bare name) was not found there.
    CommandNotFound(String),
    /// The command exceeded its timeout and was killed (its whole
    /// process group, so children it spawned die with it unless they
    /// escaped into their own session). Carries the output captured
    /// up to the kill.
    Timeout {
        timeout: std::time::Duration,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        stdout_truncated: bool,
        stderr_truncated: bool,
    },
    /// Bad exec request: empty argv, a NUL byte in argv, or a zero
    /// timeout.
    InvalidInput(String),
    /// Any other I/O failure (fork, pipes, chroot, execve permission,
    /// cgroup join, ...), with the failing step named.
    Io(std::io::Error),
}

impl std::fmt::Display for ExecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExecError::NotRunning(id) => write!(f, "container {id:?} is not running"),
            ExecError::NamespaceEntry(msg) => {
                write!(f, "cannot enter container namespaces: {msg}")
            }
            ExecError::CommandNotFound(cmd) => {
                write!(f, "command {cmd:?} not found in container")
            }
            ExecError::Timeout { timeout, .. } => {
                write!(f, "exec timed out after {timeout:?}; command killed")
            }
            ExecError::InvalidInput(msg) => write!(f, "bad exec request: {msg}"),
            ExecError::Io(e) => write!(f, "exec failed: {e}"),
        }
    }
}

impl std::error::Error for ExecError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ExecError::Io(e) => Some(e),
            _ => None,
        }
    }
}

/// Validate an exec request the same way on every platform, before
/// any container lookup: argv must be non-empty without NUL bytes,
/// and the timeout must be non-zero (an unbounded exec could hang a
/// probe runner forever, so there is no "no timeout" form).
pub(crate) fn validate_exec(
    argv: &[String],
    timeout: std::time::Duration,
) -> Result<(), ExecError> {
    if argv.is_empty() || argv[0].is_empty() {
        return Err(ExecError::InvalidInput("empty argv".into()));
    }
    if argv.iter().any(|a| a.contains('\0')) {
        return Err(ExecError::InvalidInput("NUL byte in argv".into()));
    }
    if timeout.is_zero() {
        return Err(ExecError::InvalidInput("zero timeout".into()));
    }
    Ok(())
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
    fn ipv4net_from_str_round_trips_and_rejects_bad_cidrs() {
        let slice: Ipv4Net = "10.244.3.0/24".parse().unwrap();
        assert_eq!(slice.addr, "10.244.3.0".parse::<Ipv4Addr>().unwrap());
        assert_eq!(slice.prefix_len, 24);
        assert_eq!(slice.to_string(), "10.244.3.0/24");
        assert_eq!(slice.to_string().parse::<Ipv4Net>().unwrap(), slice);
        // Host bits are masked off: a CIDR names the network.
        assert_eq!(
            "10.244.3.7/24".parse::<Ipv4Net>().unwrap(),
            slice,
            "host bits must not survive parsing"
        );
        assert_eq!("0.0.0.0/0".parse::<Ipv4Net>().unwrap().prefix_len, 0);
        for bad in [
            "10.244.3.0",      // missing slash
            "10.244.3.0/",     // missing prefix
            "/24",             // missing address
            "999.244.3.0/24",  // bad address
            "10.244.3.0/33",   // prefix above 32
            "10.244.3.0/-1",   // negative prefix
            "10.244.3.0/+24",  // signed prefix
            "10.244.3.0/24/1", // repeated slash
            "10.244.3.0 /24",  // whitespace
            "10.244.3.0/ 24",
            "",
        ] {
            assert!(bad.parse::<Ipv4Net>().is_err(), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn ipv4net_gateway_is_network_plus_one() {
        let gw = |cidr: &str| cidr.parse::<Ipv4Net>().unwrap().gateway();
        assert_eq!(gw("10.244.3.0/24"), Some("10.244.3.1".parse().unwrap()));
        assert_eq!(gw("10.244.3.128/25"), Some("10.244.3.129".parse().unwrap()));
        assert_eq!(gw("10.244.3.0/30"), Some("10.244.3.1".parse().unwrap()));
        assert_eq!(gw("0.0.0.0/0"), Some("0.0.0.1".parse().unwrap()));
        // No usable address at /31 and beyond.
        assert_eq!(gw("10.244.3.0/31"), None);
        assert_eq!(gw("10.244.3.2/32"), None);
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
    fn validate_exec_rejects_empty_argv_nul_and_zero_timeout() {
        use std::time::Duration;
        let ok = vec!["/bin/true".to_string()];
        assert!(validate_exec(&ok, Duration::from_secs(1)).is_ok());
        for (argv, timeout) in [
            (vec![], Duration::from_secs(1)),
            (vec![String::new()], Duration::from_secs(1)),
            (vec!["/bin/true\0".to_string()], Duration::from_secs(1)),
            (
                vec!["/bin/true".to_string(), "a\0b".to_string()],
                Duration::from_secs(1),
            ),
            (ok.clone(), Duration::ZERO),
        ] {
            assert!(
                matches!(
                    validate_exec(&argv, timeout),
                    Err(ExecError::InvalidInput(_))
                ),
                "{argv:?} {timeout:?} must be rejected"
            );
        }
        // The variants stay distinguishable in their messages.
        assert!(ExecError::NotRunning("web".into())
            .to_string()
            .contains("not running"));
        assert!(ExecError::CommandNotFound("cat".into())
            .to_string()
            .contains("not found in container"));
        assert!(
            ExecError::NamespaceEntry("setns: Operation not permitted".into())
                .to_string()
                .contains("cannot enter container namespaces")
        );
    }

    #[test]
    fn validate_mounts_refuses_bad_targets_duplicates_and_missing_sources() {
        let dir = std::env::temp_dir().join(format!(
            "fleetr-runtime-mount-validate-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("file");
        std::fs::write(&file, "x").unwrap();
        let mount = |source: &PathBuf, target: &str, read_only: bool| Mount {
            source: source.clone(),
            target: PathBuf::from(target),
            read_only,
        };
        // A well-formed read-only mount of an existing directory passes,
        // and no mounts at all is the default.
        assert!(validate_mounts(&[]).is_ok());
        assert!(validate_mounts(&[mount(&dir, "/etc/ssl/fleetr", true)]).is_ok());
        for (mounts, why) in [
            (vec![mount(&dir, "etc/ssl", true)], "relative target"),
            (vec![mount(&dir, "/etc/../ssl", true)], "`..` in target"),
            (vec![mount(&dir, "/", true)], "target is /"),
            (vec![mount(&dir, "/proc/certs", true)], "target under /proc"),
            (
                vec![mount(&dir, "/certs", true), mount(&dir, "/certs/", true)],
                "duplicate target (trailing slash)",
            ),
            (
                vec![
                    mount(&dir, "/certs", true),
                    mount(&dir, "/certs/inner", true),
                ],
                "nested target",
            ),
            (
                vec![mount(&dir.join("missing"), "/certs", true)],
                "missing source",
            ),
            (vec![mount(&file, "/certs", true)], "source is a file"),
            (vec![mount(&dir, "/certs", false)], "read-write refused"),
        ] {
            let err = validate_mounts(&mounts).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{why}: {err}");
            assert!(
                err.to_string().contains("mount"),
                "{why} must name the mount: {err}"
            );
        }
        // The missing-source error names the source so the caller can
        // tell which directory the agent failed to create.
        let err = validate_mounts(&[mount(&dir.join("missing"), "/certs", true)]).unwrap_err();
        assert!(err.to_string().contains("missing"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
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
