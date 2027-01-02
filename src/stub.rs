//! Non-Linux stub [`Runtime`] (fleetr-runtime#13).
//!
//! Same public API as the Linux runtime so dependents need no cfg of their
//! own, but no container can ever start: namespaces, cgroups and pivot_root
//! have no equivalent on e.g. macOS. Construction succeeds (creating
//! `state_dir`), `list` is always empty, `start` fails with
//! [`io::ErrorKind::Unsupported`], `stop` with [`io::ErrorKind::NotFound`],
//! and `log_path`/`spec` return `None`. No panics, no `todo!()`.

use crate::ipam;
use crate::Mount;
use crate::{
    unsupported_start_error, validate_exec, validate_mounts, ExecError, ExecOutput, Info, Ipv4Net,
    Layout, RootfsMode, Spec, Stats,
};

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub struct Runtime {
    // Kept for API parity with the Linux runtime (and debugging); the stub
    // never registers a container under it.
    #[allow(dead_code)]
    state_dir: PathBuf,
    layout: Layout,
    /// Always [`RootfsMode::Copy`]: there is no overlayfs to detect, and the
    /// field is public on Linux so tests can force the copy fallback.
    pub rootfs_mode: RootfsMode,
    /// Always empty (`start` never succeeds); present so `spec` has the
    /// same shape as on Linux.
    containers: BTreeMap<String, Spec>,
}

impl Runtime {
    /// A stub runtime keeping per-container files under `state_dir`
    /// (created if missing). Unlike Linux it adopts nothing: records a
    /// Linux runtime wrote are left untouched.
    pub fn new(state_dir: impl Into<PathBuf>) -> io::Result<Runtime> {
        let state_dir = state_dir.into();
        std::fs::create_dir_all(&state_dir)?;
        Ok(Runtime {
            layout: Layout::detect(Path::new("/sys/fs/cgroup")),
            rootfs_mode: RootfsMode::Copy,
            state_dir,
            containers: BTreeMap::new(),
        })
    }

    /// Always fails: mount validation runs first (identical to the
    /// Linux runtime, fleetr-runtime#69), then
    /// [`io::ErrorKind::Unsupported`] naming the platform.
    pub fn start(&mut self, _id: &str, spec: &Spec) -> io::Result<()> {
        validate_mounts(&spec.mounts)?;
        Err(unsupported_start_error(std::env::consts::OS))
    }

    /// Always fails with [`io::ErrorKind::Unsupported`]: there is no
    /// bridge to ensure without Linux netlink (fleetr-runtime#28).
    pub fn ensure_bridge(&self, _slice: Ipv4Net, _gateway: Ipv4Addr, _mtu: u32) -> io::Result<()> {
        Err(unsupported_start_error(std::env::consts::OS))
    }

    /// Always fails with [`io::ErrorKind::Unsupported`]: there is no
    /// bridge to hold cluster IPs without Linux netlink (fleetr#121).
    pub fn sync_cluster_ips(
        &self,
        _desired: &BTreeSet<Ipv4Addr>,
    ) -> io::Result<BTreeSet<Ipv4Addr>> {
        Err(unsupported_start_error(std::env::consts::OS))
    }

    /// Always fails with [`io::ErrorKind::Unsupported`]: no netlink
    /// routes without Linux (fleetr-runtime#38).
    pub fn sync_node_routes(
        &self,
        _desired: &BTreeMap<Ipv4Net, Ipv4Addr>,
        _pod_cidr: Ipv4Net,
        _keep: &BTreeSet<Ipv4Net>,
    ) -> io::Result<Vec<String>> {
        Err(unsupported_start_error(std::env::consts::OS))
    }

    /// Always fails with [`io::ErrorKind::Unsupported`]: no nftables
    /// without Linux (fleetr-runtime#39).
    pub fn sync_nat_egress(
        &self,
        _pod_cidr: Ipv4Net,
        _service_cidr: Ipv4Net,
        _nat_enabled: bool,
    ) -> io::Result<()> {
        Err(unsupported_start_error(std::env::consts::OS))
    }

    /// Always fails with [`io::ErrorKind::Unsupported`] (fleetr#132).
    pub fn local_ipv4_addrs(&self) -> io::Result<Vec<(Ipv4Addr, u8)>> {
        Err(unsupported_start_error(std::env::consts::OS))
    }

    /// Always fails with [`io::ErrorKind::NotFound`]: nothing ever started.
    pub fn stop(&mut self, id: &str, _grace: Duration) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::NotFound, id.to_string()))
    }

    /// Always empty: the stub adopts no records, so no Pod IP is
    /// allocated through it (fleetr-runtime#29).
    pub fn record_allocations(&self) -> Result<Vec<ipam::RecordAllocation>, ipam::IpamError> {
        Ok(Vec::new())
    }

    /// Always [`ExecError::NotRunning`] (after request validation):
    /// nothing ever started, so there is no container to enter
    /// (fleetr-runtime#61).
    pub fn exec(
        &self,
        id: &str,
        argv: &[String],
        timeout: Duration,
    ) -> Result<ExecOutput, ExecError> {
        validate_exec(argv, timeout)?;
        Err(ExecError::NotRunning(id.to_string()))
    }

    /// Always empty.
    pub fn list(&self) -> Vec<Info> {
        Vec::new()
    }

    /// Always `None`: nothing ever started, so no usage exists.
    pub fn stats(&self, _id: &str) -> Option<Stats> {
        None
    }

    /// Always `None`.
    pub fn log_path(&self, _id: &str) -> Option<PathBuf> {
        None
    }

    /// Always fails with [`io::ErrorKind::NotFound`]: nothing ever
    /// started, so there is no output to drain (fleetr-runtime#67).
    pub fn take_log_output(&self, id: &str) -> io::Result<Vec<u8>> {
        Err(io::Error::new(io::ErrorKind::NotFound, id.to_string()))
    }

    /// Always `None`.
    pub fn spec(&self, id: &str) -> Option<&Spec> {
        self.containers.get(id)
    }

    /// Replace the detected cgroup layout (tests force a failing one).
    pub fn with_cgroup_layout(mut self, layout: Layout) -> Runtime {
        self.layout = layout;
        self
    }

    pub fn layout(&self) -> &Layout {
        &self.layout
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_state_dir() -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("fleetr-runtime-stub-{}-{n}", std::process::id()))
    }

    #[test]
    fn stub_runtime_never_starts_a_container() {
        let dir = temp_state_dir();
        let mut rt = Runtime::new(&dir).expect("stub construction succeeds");
        assert!(dir.is_dir(), "state_dir is created");
        assert_eq!(rt.rootfs_mode, RootfsMode::Copy);
        assert!(rt.list().is_empty());
        assert_eq!(rt.record_allocations().unwrap(), Vec::new());
        assert_eq!(rt.log_path("web"), None);
        assert_eq!(
            rt.take_log_output("web").unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(rt.stats("web"), None);
        assert_eq!(rt.spec("web"), None);

        let spec = Spec {
            args: vec!["/bin/true".to_string()],
            ..Spec::default()
        };
        let err = rt.start("web", &spec).expect_err("start must fail");
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        assert!(
            err.to_string().contains(std::env::consts::OS),
            "error names the platform: {err}"
        );
        // A failed start registers nothing.
        assert!(rt.list().is_empty());

        // Mount validation precedes the unsupported error, as on
        // Linux: a bad mount is InvalidInput everywhere.
        let bad_mount = Spec {
            mounts: vec![Mount {
                source: dir.clone(),
                target: PathBuf::from("relative"),
                read_only: true,
            }],
            ..spec.clone()
        };
        let err = rt.start("web", &bad_mount).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");

        let err = rt
            .stop("web", Duration::ZERO)
            .expect_err("stop of nothing must fail");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
