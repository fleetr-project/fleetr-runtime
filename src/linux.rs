//! The Linux implementation of [`Runtime`]: clone into new namespaces,
//! overlay/copy rootfs, pivot_root, cgroup limits, persisted container
//! records with re-adoption. Everything syscall-shaped lives here so the
//! crate root stays portable (fleetr-runtime#13).

use crate::cgroup;
use crate::ipam;
use crate::log_capture::{open_fifo_read_end, LogCapture};
use crate::netlink;
use crate::nft;
use crate::{
    host_veth_name, peer_veth_name, resolv_conf, valid_id, validate_exec, validate_mount_shapes,
    validate_mounts, ExecError, ExecOutput, Info, Ipv4Net, Layout, Limits, Mount, Network,
    RootfsMode, Spec, State, BRIDGE_NAME, EXEC_MAX_OUTPUT_BYTES, LOG_FILE_MAX_BYTES,
    NODE_ROUTE_PROTOCOL,
};

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CString, OsStr};
use std::io::{self, Read};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// cgroup group that holds all containers.
const CGROUP_PARENT: &str = "fleetr";
const STACK_SIZE: usize = 1 << 20;

/// Held while copy mode copies a rootfs and across `clone`, so no child
/// this crate forks inherits the writable fd of a staged copy (see
/// [`copy_file_staged`]) that a sibling is about to execve, which would
/// fail with ETXTBSY. fleetr-runtime#5, fleetr-runtime#65.
// shortcut: staging + rename means the destination path is never open for
// writing, so a fork elsewhere in the process (e.g. std::process::Command)
// can no longer race a copy in the common case. One window remains: a
// process forked while a staged temp file is open for writing, which has
// not exec'd yet (so O_CLOEXEC has not closed its inherited fd), still
// holds that inode open for writing after the rename; exec'ing the
// destination in that fork-to-exec gap can still fail with ETXTBSY. A
// fork that never execs would hold it indefinitely. Closing that needs
// the writable fd to never be inherited at all, which POSIX cannot
// guarantee for forks outside this crate.
static CLONE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn clone_lock() -> std::sync::MutexGuard<'static, ()> {
    CLONE_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

struct Container {
    pid: i32,
    /// Process start time from `/proc/<pid>/stat` at start/adoption. Together
    /// with the pid it identifies the process across pid reuse: a live pid
    /// whose start time differs is a different process and must never be
    /// signalled.
    start_time: u64,
    /// True when re-adopted from a persisted record after a restart: the pid
    /// is not our child, so `waitid`/`waitpid` fail with `ECHILD` and state
    /// and stop poll identity-checked liveness instead of reaping.
    adopted: bool,
    spec: Spec,
    /// The Pod's IP (docs/networking.md): from `Network::New`, copied
    /// from the sibling for `Network::Join`, `None` for host networking
    /// and legacy records. Persisted in the record; the agent's IPAM
    /// reads the allocated set from these (`Runtime::record_allocations`).
    pod_ip: Option<Ipv4Addr>,
    cgroup: cgroup::Plan,
    dir: PathBuf,
    /// Log capture for this container (fleetr-runtime#67): the
    /// reader thread draining its stdout/stderr FIFO into
    /// `<dir>/log`. `None` only for a container adopted from a
    /// record written before FIFO capture existed, whose stdout is
    /// still the log file itself; its output is drained by the
    /// legacy read-and-truncate path until it restarts.
    log: Option<std::sync::Arc<LogCapture>>,
    /// Set once the process has been reaped (or, for adopted containers,
    /// proven gone). The pid may be recycled after that, so it must never
    /// be signalled or waited on again.
    reaped: Option<State>,
}

/// Persisted per-container record file inside `<state_dir>/<id>/`.
const RECORD_FILE: &str = "record.json";

/// FIFO inside `<state_dir>/<id>/` carrying the container's
/// stdout/stderr to the reader thread (fleetr-runtime#67). Its
/// presence in an adopted container's directory is how adoption
/// knows the container writes to a FIFO rather than directly to
/// the log file (pre-capture records).
const LOG_FIFO_FILE: &str = "log.fifo";

/// What [`Runtime::new`] needs to re-adopt a container after a restart.
#[derive(Clone)]
struct Record {
    pid: i32,
    start_time: u64,
    spec: Spec,
    pod_ip: Option<Ipv4Addr>,
}

/// The Pod a container is grouped under for netns/veth cleanup: the
/// explicit `Spec::pod` when the agent filled it in, else the container
/// id (legacy/standalone containers are their own Pod of one).
fn effective_pod<'a>(id: &'a str, spec: &'a Spec) -> &'a str {
    spec.pod.as_deref().unwrap_or(id)
}

/// Parse `/proc/<pid>/stat`: the process state letter (field 3) and start
/// time in clock ticks since boot (field 22). `comm` (field 2) is in
/// parentheses and may itself contain spaces and parentheses, so fields are
/// counted from the last `)`.
fn parse_proc_stat(stat: &str) -> Option<(char, u64)> {
    let rest = stat.rsplit_once(')')?.1;
    let mut fields = rest.split_whitespace();
    let state = fields.next()?.chars().next()?;
    // Fields 4..=21 (18 fields) follow the state; field 22 (starttime) is next.
    let start_time = fields.nth(18)?.parse().ok()?;
    Some((state, start_time))
}

/// `(state, start_time)` of `pid` from `/proc`, or `None` if it is gone.
fn proc_identity(pid: i32) -> Option<(char, u64)> {
    parse_proc_stat(&std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

/// True only if `pid` is still the very process the record was written for:
/// alive, not a zombie, and with the recorded start time. A recycled pid
/// (identity mismatch) is never alive by this test, so it is never
/// signalled.
fn identity_alive(pid: i32, start_time: u64) -> bool {
    matches!(proc_identity(pid), Some((state, t)) if t == start_time && !matches!(state, 'Z' | 'X' | 'x'))
}

fn encode_path(path: &Path) -> serde_json::Value {
    match path.to_str() {
        Some(s) => serde_json::json!(s),
        // Non-UTF-8 paths round-trip as a byte array.
        None => serde_json::json!(path.as_os_str().as_bytes()),
    }
}

fn encode_record(record: &Record) -> Vec<u8> {
    let rootfs = encode_path(&record.spec.rootfs);
    let mounts: Vec<serde_json::Value> = record
        .spec
        .mounts
        .iter()
        .map(|mount| {
            serde_json::json!({
                "source": encode_path(&mount.source),
                "target": encode_path(&mount.target),
                "read_only": mount.read_only,
            })
        })
        .collect();
    let network = match &record.spec.network {
        Network::Host => serde_json::json!({"mode": "host"}),
        Network::New {
            ip,
            gateway,
            prefix_len,
            mtu,
        } => serde_json::json!({
            "mode": "new", "ip": ip.to_string(),
            "gateway": gateway.to_string(), "prefix_len": prefix_len,
            "mtu": mtu,
        }),
        Network::Join { sibling_id } => {
            serde_json::json!({"mode": "join", "sibling_id": sibling_id})
        }
    };
    serde_json::to_vec(&serde_json::json!({
        "pid": record.pid,
        "start_time": record.start_time,
        // Pod grouping beside pid/start_time/spec (docs/networking.md):
        // explicit fields, never parsed out of the container id.
        "pod": record.spec.pod,
        "container": record.spec.container,
        "pod_ip": record.pod_ip.map(|ip| ip.to_string()),
        "spec": {
            "rootfs": rootfs,
            "args": record.spec.args,
            "working_dir": record.spec.working_dir.to_string_lossy(),
            "env": record.spec.env,
            "limits": {
                "cpu_millis": record.spec.limits.cpu_millis,
                "memory_bytes": record.spec.limits.memory_bytes,
                "pids_max": record.spec.limits.pids_max,
            },
            "network": network,
            "dns_server": record.spec.dns_server.map(|ip| ip.to_string()),
            "mounts": mounts,
        },
    }))
    .expect("record is plain JSON data")
}

fn decode_record(bytes: &[u8]) -> io::Result<Record> {
    let bad = |what: &str| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("corrupt container record: {what}"),
        )
    };
    let v: serde_json::Value = serde_json::from_slice(bytes).map_err(|e| bad(&e.to_string()))?;
    let pid = v["pid"]
        .as_i64()
        .filter(|p| *p > 1 && *p <= i32::MAX as i64);
    let pid = pid.ok_or_else(|| bad("pid"))? as i32;
    let start_time = v["start_time"]
        .as_u64()
        .filter(|t| *t > 0)
        .ok_or_else(|| bad("start_time"))?;
    let spec = &v["spec"];
    let decode_path = |value: &serde_json::Value, what: &'static str| -> io::Result<PathBuf> {
        match value {
            serde_json::Value::String(s) => Ok(PathBuf::from(s)),
            serde_json::Value::Array(bytes) => {
                let bytes: Option<Vec<u8>> = bytes
                    .iter()
                    .map(|b| b.as_u64().and_then(|b| u8::try_from(b).ok()))
                    .collect();
                Ok(PathBuf::from(std::ffi::OsString::from_vec(
                    bytes.ok_or_else(|| bad(what))?,
                )))
            }
            _ => Err(bad(what)),
        }
    };
    let rootfs = decode_path(&spec["rootfs"], "spec.rootfs")?;
    let strings = |v: &serde_json::Value| -> Option<Vec<String>> {
        v.as_array()?
            .iter()
            .map(|s| s.as_str().map(str::to_string))
            .collect()
    };
    let args = strings(&spec["args"])
        .filter(|a| !a.is_empty())
        .ok_or_else(|| bad("spec.args"))?;
    let env_obj = spec["env"].as_object().ok_or_else(|| bad("spec.env"))?;
    let mut env = BTreeMap::new();
    for (k, val) in env_obj {
        env.insert(
            k.clone(),
            val.as_str().ok_or_else(|| bad("spec.env"))?.to_string(),
        );
    }
    let limit = |name: &str| -> io::Result<u64> {
        match &spec["limits"][name] {
            serde_json::Value::Null => Ok(0),
            v => v.as_u64().ok_or_else(|| bad("spec.limits")),
        }
    };
    // Records written before working_dir existed have no field: `/`.
    let working_dir = match &spec["working_dir"] {
        serde_json::Value::Null => PathBuf::new(),
        serde_json::Value::String(s) => PathBuf::from(s),
        _ => return Err(bad("spec.working_dir")),
    };
    // Records written before networking existed have no network/grouping
    // fields: legacy host-network containers, grouped by id.
    let opt_string = |v: &serde_json::Value| -> io::Result<Option<String>> {
        match v {
            serde_json::Value::Null => Ok(None),
            serde_json::Value::String(s) => Ok(Some(s.clone())),
            _ => Err(bad("pod/container")),
        }
    };
    let pod = opt_string(&v["pod"])?;
    let container = opt_string(&v["container"])?;
    let pod_ip = match &v["pod_ip"] {
        serde_json::Value::Null => None,
        serde_json::Value::String(s) => Some(s.parse::<Ipv4Addr>().map_err(|_| bad("pod_ip"))?),
        _ => return Err(bad("pod_ip")),
    };
    let network = match &spec["network"] {
        serde_json::Value::Null => Network::Host,
        net => {
            let ip = |name: &str| -> io::Result<Ipv4Addr> {
                net[name]
                    .as_str()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| bad("spec.network"))
            };
            match net["mode"].as_str() {
                Some("host") => Network::Host,
                Some("new") => Network::New {
                    ip: ip("ip")?,
                    gateway: ip("gateway")?,
                    // Records written before prefix_len existed used
                    // the design's /24 slice (fleetr-runtime#28).
                    prefix_len: match &net["prefix_len"] {
                        serde_json::Value::Null => 24,
                        v => v
                            .as_u64()
                            .and_then(|m| u8::try_from(m).ok())
                            .filter(|m| (1..=30).contains(m))
                            .ok_or_else(|| bad("spec.network.prefix_len"))?,
                    },
                    mtu: net["mtu"]
                        .as_u64()
                        .and_then(|m| u32::try_from(m).ok())
                        .filter(|m| *m > 0)
                        .ok_or_else(|| bad("spec.network.mtu"))?,
                },
                Some("join") => Network::Join {
                    sibling_id: net["sibling_id"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| bad("spec.network.sibling_id"))?
                        .to_string(),
                },
                _ => return Err(bad("spec.network.mode")),
            }
        }
    };
    // Records written before DNS injection existed have no dns_server.
    let dns_server = match &spec["dns_server"] {
        serde_json::Value::Null => None,
        serde_json::Value::String(s) => {
            Some(s.parse::<Ipv4Addr>().map_err(|_| bad("spec.dns_server"))?)
        }
        _ => return Err(bad("spec.dns_server")),
    };
    if dns_server.is_some_and(|ip| ip.is_unspecified()) {
        return Err(bad("spec.dns_server is unspecified"));
    }
    // Records written before bind mounts existed have no mounts
    // field: no mounts. A present field must decode exactly and
    // satisfy the target shape rules; source existence is not
    // re-checked, so adoption survives a removed source directory.
    let mounts = match &spec["mounts"] {
        serde_json::Value::Null => Vec::new(),
        serde_json::Value::Array(entries) => {
            let mut mounts = Vec::new();
            for entry in entries {
                mounts.push(Mount {
                    source: decode_path(&entry["source"], "spec.mounts.source")?,
                    target: decode_path(&entry["target"], "spec.mounts.target")?,
                    read_only: entry["read_only"]
                        .as_bool()
                        .ok_or_else(|| bad("spec.mounts.read_only"))?,
                });
            }
            validate_mount_shapes(&mounts).map_err(|_| bad("spec.mounts target shape"))?;
            mounts
        }
        _ => return Err(bad("spec.mounts")),
    };
    // Network/pod_ip consistency (docs/networking.md): the record is
    // the IPAM's allocated set, so a record whose mode and Pod IP
    // disagree must fail visibly instead of reserving the wrong thing
    // (or nothing). Legacy records decode as Host with no Pod IP.
    match &network {
        Network::Host if pod_ip.is_some() => {
            return Err(bad("pod_ip set on a host-network record"));
        }
        Network::New {
            ip,
            gateway,
            prefix_len,
            ..
        } => {
            if pod_ip != Some(*ip) {
                return Err(bad("pod_ip does not match spec.network.ip"));
            }
            let slice = Ipv4Net::new(*ip, *prefix_len).expect("prefix_len checked above");
            if !slice.contains(*gateway)
                || *ip == slice.network()
                || *ip == slice.broadcast()
                || *gateway == slice.network()
                || *gateway == slice.broadcast()
                || ip == gateway
            {
                return Err(bad("spec.network ip/gateway not usable in its prefix"));
            }
        }
        Network::Host if dns_server.is_some() => {
            // hostNetwork keeps the host resolver (docs/networking.md);
            // a record claiming both is corrupt, not a Pod to adopt.
            return Err(bad("dns_server set on a host-network record"));
        }
        Network::Join { .. } if pod_ip.is_none() => {
            // Join copies the sibling's Pod IP into the record; without
            // it the allocation would be invisible and reissuable.
            return Err(bad("pod_ip missing on a join record"));
        }
        _ => {}
    }
    Ok(Record {
        pid,
        start_time,
        pod_ip,
        spec: Spec {
            rootfs,
            args,
            env,
            working_dir,
            limits: Limits {
                cpu_millis: limit("cpu_millis")?,
                memory_bytes: limit("memory_bytes")?,
                pids_max: limit("pids_max")?,
            },
            network,
            pod,
            container,
            dns_server,
            mounts,
        },
    })
}

/// Write `record` to `<dir>/record.json` atomically: tmp file, fsync,
/// rename, fsync the directory, so a crash never leaves a torn record.
fn write_record(dir: &Path, record: &Record) -> io::Result<()> {
    use std::io::Write;
    let tmp = dir.join(format!("{RECORD_FILE}.tmp-{}", std::process::id()));
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(&encode_record(record))?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, dir.join(RECORD_FILE))?;
    std::fs::File::open(dir)?.sync_all()
}

/// The record in `dir`: `Ok(None)` if there is none, `Err` if one exists
/// but is corrupt (the caller must not treat that as proven dead).
fn read_record(dir: &Path) -> io::Result<Option<Record>> {
    match std::fs::read(dir.join(RECORD_FILE)) {
        Ok(bytes) => decode_record(&bytes).map(Some),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Re-adopt every container recorded under `state_dir`. A record whose pid
/// is alive with a matching identity is registered running; a dead or
/// recycled pid is registered exited (never signalled) so its logs and
/// state dir stay reachable until `stop`. Corrupt records are skipped with
/// a warning, leaving their directory in place, and never fail adoption of
/// the valid containers.
fn adopt(state_dir: &Path, layout: &Layout) -> BTreeMap<String, Container> {
    let mut containers = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(state_dir) else {
        return containers;
    };
    for entry in entries.flatten() {
        let id = entry.file_name().to_string_lossy().into_owned();
        let dir = entry.path();
        if !valid_id(&id) || !dir.is_dir() {
            continue;
        }
        let record = match read_record(&dir) {
            Ok(Some(record)) => record,
            Ok(None) => continue,
            Err(e) => {
                eprintln!("fleetr-runtime: skipping container {id:?}: {e}");
                continue;
            }
        };
        let alive = identity_alive(record.pid, record.start_time);
        // Resume log capture (fleetr-runtime#67): a container
        // started with FIFO capture holds the FIFO open as its
        // stdout/stderr across the agent's death (output buffers in
        // the pipe meanwhile), so a fresh reader picks up exactly
        // where the previous agent's stopped, buffered bytes
        // included. A record without a FIFO predates capture: its
        // stdout is the log file itself and there is nothing to
        // resume. A FIFO that cannot be opened is logged and the
        // container adopted without capture rather than not at all;
        // its output then buffers in the pipe until it stops.
        let fifo = dir.join(LOG_FIFO_FILE);
        let log = if fifo.exists() {
            match open_fifo_read_end(&fifo).and_then(|read_end| {
                LogCapture::spawn(
                    &id,
                    read_end,
                    &dir.join("log"),
                    LOG_FILE_MAX_BYTES,
                    std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
                )
            }) {
                Ok(capture) => Some(capture),
                Err(e) => {
                    eprintln!(
                        "fleetr-runtime: resuming log capture for {id:?} failed: {e}; \
                         adopting without it"
                    );
                    None
                }
            }
        } else {
            None
        };
        containers.insert(
            id.clone(),
            Container {
                pid: record.pid,
                start_time: record.start_time,
                adopted: true,
                cgroup: layout.plan(CGROUP_PARENT, &id, record.spec.limits),
                pod_ip: record.pod_ip,
                spec: record.spec,
                dir,
                log,
                reaped: if alive { None } else { Some(State::Exited(-1)) },
            },
        );
    }
    // Reclaim the host veth of a Pod whose last recorded container is
    // dead (docs/networking.md, agent crash): the pair normally dies
    // with the netns, but a netns held open by a stray fd would keep
    // the host end (and the bridge port) alive. The record itself
    // stays, listed exited, until `stop` — only the veth is reclaimed.
    let dead_last_pods: Vec<String> = containers
        .iter()
        .filter(|(_, c)| c.reaped.is_some() && c.pod_ip.is_some())
        .map(|(id, c)| effective_pod(id, &c.spec).to_string())
        .filter(|pod| {
            containers
                .iter()
                .all(|(id, c)| effective_pod(id, &c.spec) != pod || c.reaped.is_some())
        })
        .collect();
    for pod in dead_last_pods {
        let name = host_veth_name(&pod);
        if let Err(e) = netlink::delete_link(&name) {
            if e.kind() != io::ErrorKind::NotFound {
                eprintln!("fleetr-runtime: reclaiming veth {name} of dead Pod {pod:?}: {e}");
            }
        }
    }
    containers
}

/// Current state of a registered container.
fn container_state(c: &Container) -> State {
    if let Some(state) = c.reaped {
        return state;
    }
    if c.adopted {
        if identity_alive(c.pid, c.start_time) {
            State::Running
        } else {
            State::Exited(-1)
        }
    } else {
        exit_state(c.pid)
    }
}

/// Poll until the adopted container's process is gone (or its pid was
/// recycled, which also means our process is gone) or `deadline` passes.
fn wait_adopted_gone(c: &Container, deadline: Instant) -> bool {
    loop {
        if !identity_alive(c.pid, c.start_time) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

pub struct Runtime {
    state_dir: PathBuf,
    layout: Layout,
    /// Detected from /proc/filesystems; public so tests can force [`RootfsMode::Copy`].
    pub rootfs_mode: RootfsMode,
    containers: BTreeMap<String, Container>,
}

/// `statfs` f_type of overlayfs (`OVERLAYFS_SUPER_MAGIC`).
const OVERLAYFS_MAGIC: i64 = 0x794c_7630;

/// Pick the rootfs mode from what was detected. Overlay is used only when
/// the kernel lists it, `state_dir` is not itself on overlayfs (overlayfs
/// refuses an upper/work dir on overlayfs, fleetr-runtime#11), and a probe
/// overlay mount with upper/work under `state_dir` actually succeeded.
fn choose_rootfs_mode(
    overlay_listed: bool,
    state_fs_type: Option<i64>,
    probe_ok: bool,
) -> RootfsMode {
    if overlay_listed && state_fs_type != Some(OVERLAYFS_MAGIC) && probe_ok {
        RootfsMode::Overlay
    } else {
        RootfsMode::Copy
    }
}

/// `statfs` f_type of the filesystem holding `path`, if it can be read.
fn fs_type(path: &Path) -> Option<i64> {
    let cpath = cstr(path).ok()?;
    // SAFETY: syscall boundary; `buf` is a zeroed out-parameter and `cpath`
    // a live NUL-terminated string.
    let mut buf: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(cpath.as_ptr(), &mut buf) } != 0 {
        return None;
    }
    Some(buf.f_type as i64)
}

/// Remove a directory tree even when it contains mode-000 directories.
/// A failed overlay mount leaves `work/work` at mode 000; without DAC
/// override (restricted container, unprivileged user namespace) plain
/// `remove_dir_all` cannot traverse it and leaks the tree. The owner can
/// still chmod it back, so chmod each directory `u+rwx` on the way down.
/// Best effort: errors are ignored, as with the `remove_dir_all` calls
/// this replaces. Symlinks are unlinked, never followed.
fn remove_tree_force(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if !meta.is_dir() {
        let _ = std::fs::remove_file(path);
        return;
    }
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten() {
            remove_tree_force(&entry.path());
        }
    }
    let _ = std::fs::remove_dir(path);
}

/// Probe whether an overlay mount with upper/work under `state_dir` works,
/// in a forked child with its own mount namespace so nothing leaks into
/// this process's namespace. Any failure (no privilege, overlay-on-overlay,
/// restricted container) means the copy fallback should be used.
fn overlay_mount_works(state_dir: &Path) -> bool {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let probe = state_dir.join(format!(".overlay-probe-{}-{n}", std::process::id()));
    let dirs = ["lower", "upper", "work", "merged"];
    for d in dirs {
        if std::fs::create_dir_all(probe.join(d)).is_err() {
            remove_tree_force(&probe);
            return false;
        }
    }
    let opts = format!(
        "lowerdir={},upperdir={},workdir={}",
        probe.join("lower").display(),
        probe.join("upper").display(),
        probe.join("work").display()
    );
    let (Ok(opts), Ok(merged)) = (cstr(&opts), cstr(probe.join("merged"))) else {
        remove_tree_force(&probe);
        return false;
    };
    // Hold the clone lock across fork+wait so the child cannot inherit a
    // writable fd of an executable copy mode is about to execve (#5).
    let _guard = clone_lock();
    // SAFETY: syscall boundary. The child only makes raw syscalls on data
    // prepared here and `_exit`s, so it is safe after fork in a
    // multi-threaded process.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        // SAFETY: syscall boundary for all calls below; every pointer comes
        // from a CString prepared before the fork.
        unsafe {
            let empty = c"".as_ptr();
            let ok = libc::unshare(libc::CLONE_NEWNS) == 0
                && libc::mount(
                    empty,
                    c"/".as_ptr(),
                    empty,
                    libc::MS_REC | libc::MS_PRIVATE,
                    std::ptr::null(),
                ) == 0
                && libc::mount(
                    c"overlay".as_ptr(),
                    merged.as_ptr(),
                    c"overlay".as_ptr(),
                    0,
                    opts.as_ptr().cast(),
                ) == 0;
            libc::_exit(if ok { 0 } else { 1 })
        }
    }
    let mut status = 0;
    // Retry on EINTR so an interrupted wait neither reports a spurious
    // probe failure nor leaves the child unreaped.
    // SAFETY: syscall boundary; `pid` is our child and `status` a valid
    // out-parameter. A failed fork (pid < 0) is reported as probe failure.
    let waited = pid > 0
        && loop {
            if unsafe { libc::waitpid(pid, &mut status, 0) } == pid {
                break true;
            }
            if io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                break false;
            }
        };
    drop(_guard);
    remove_tree_force(&probe);
    waited && libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0
}

/// Why `slice` must not be used on this host, if it overlaps an address
/// or a non-default main-table route that is not fleetr's own bridge
/// (docs/networking.md, overlap with the host). Pure over the netlink
/// dumps so it is unit-tested without privileges. `bridge_index` is the
/// existing [`BRIDGE_NAME`] index, if any: its addresses and routes are
/// the slice itself and never count as overlap.
fn slice_overlap(
    slice: Ipv4Net,
    bridge_index: Option<u32>,
    addrs: &[netlink::AddrInfo],
    routes: &[netlink::RouteInfo],
) -> Option<String> {
    for a in addrs {
        if Some(a.ifindex) == bridge_index {
            continue;
        }
        if let Some(net) = Ipv4Net::new(a.addr, a.prefix_len) {
            if slice.overlaps(&net) {
                return Some(format!(
                    "Pod slice {slice} overlaps host address {}/{} on interface {}",
                    a.addr, a.prefix_len, a.ifindex
                ));
            }
        }
    }
    for r in routes {
        // Main table only; the default route overlaps everything by
        // design and never counts.
        if r.table != 254 || r.prefix_len == 0 || r.oif == bridge_index {
            continue;
        }
        if let Some(net) = Ipv4Net::new(r.dst, r.prefix_len) {
            if slice.overlaps(&net) {
                return Some(format!(
                    "Pod slice {slice} overlaps host route {net} (interface {:?});                      pick a different --pod-cidr",
                    r.oif
                ));
            }
        }
    }
    None
}

/// Configure the Pod side of a fresh netns from inside it: rename the
/// peer veth to `eth0`, assign `ip`/`prefix_len` (the Node slice's
/// mask), bring up `lo` and `eth0`, and install the default route via
/// `gateway` (docs/networking.md, Ordering). Runs on a
/// throwaway thread because `setns` is per-thread: the thread enters
/// the child's netns, configures it over netlink, and exits, leaving
/// this process's netns untouched.
fn configure_pod_netns(
    pid: i32,
    peer: &str,
    ip: Ipv4Addr,
    gateway: Ipv4Addr,
    prefix_len: u8,
    mtu: u32,
) -> io::Result<()> {
    let peer = peer.to_string();
    std::thread::spawn(move || -> io::Result<()> {
        let path = format!("/proc/{pid}/ns/net");
        let fd = std::fs::File::open(&path)
            .map_err(|e| io::Error::new(e.kind(), format!("open {path}: {e}")))?;
        // SAFETY: syscall boundary; `fd` is the child's netns handle and
        // this thread exists only to configure that netns.
        if unsafe { libc::setns(fd.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
            return Err(io::Error::new(
                io::Error::last_os_error().kind(),
                format!(
                    "setns into Pod netns (pid {pid}): {}",
                    io::Error::last_os_error()
                ),
            ));
        }
        netlink::rename_link(&peer, "eth0")?;
        netlink::set_mtu("eth0", mtu)?;
        // eth0 carries the Node slice's prefix, not a hardcoded /24:
        // slices are carved at the controller's mask (#29).
        netlink::add_addr("eth0", ip, prefix_len)?;
        netlink::set_link_up("lo")?;
        netlink::set_link_up("eth0")?;
        netlink::add_default_route("eth0", gateway)
    })
    .join()
    .map_err(|_| io::Error::other("Pod netns configuration thread panicked"))?
}

/// Create the veth pair for a [`Network::New`] start and wire it up:
/// host end (deterministic per-Pod name) attached to [`BRIDGE_NAME`]
/// and up, peer moved into the child's netns and configured there.
/// The bridge must already exist (the agent ensures it before starting
/// Pods); a missing bridge fails the start visibly,
/// never a silent host-network fallback. On failure the host veth is
/// deleted again so a failed start leaks nothing.
fn setup_pod_network(
    pid: i32,
    pod: &str,
    ip: Ipv4Addr,
    gateway: Ipv4Addr,
    prefix_len: u8,
    mtu: u32,
) -> io::Result<()> {
    let bridge = netlink::list_links()?
        .into_iter()
        .find(|l| l.name == BRIDGE_NAME)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("bridge {BRIDGE_NAME} does not exist; ensure_bridge must run before starting Pods"),
            )
        })?;
    let host = host_veth_name(pod);
    let peer = peer_veth_name(pod);
    netlink::create_veth(&host, &peer)?;
    let wired = (|| -> io::Result<()> {
        netlink::set_mtu(&host, mtu)?;
        netlink::set_master(&host, bridge.index)?;
        netlink::set_link_up(&host)?;
        netlink::move_to_netns(&peer, pid)?;
        configure_pod_netns(pid, &peer, ip, gateway, prefix_len, mtu)
    })();
    if let Err(e) = wired {
        let _ = netlink::delete_link(&host);
        return Err(e);
    }
    Ok(())
}

/// Delete a Pod's host veth; already-gone is success (the pair dies
/// with the netns when its last process exits).
fn delete_pod_veth(pod: &str) -> io::Result<()> {
    match netlink::delete_link(&host_veth_name(pod)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

/// The `/32` addresses to add and remove so the bridge holds exactly
/// `desired` (see `Runtime::sync_cluster_ips`). Pure.
fn cluster_ip_diff(
    current: &BTreeSet<Ipv4Addr>,
    desired: &BTreeSet<Ipv4Addr>,
) -> (BTreeSet<Ipv4Addr>, BTreeSet<Ipv4Addr>) {
    (
        desired.difference(current).copied().collect(),
        current.difference(desired).copied().collect(),
    )
}

/// Set `net.ipv4.ip_forward=1` by writing the proc file directly (no
/// `sysctl` shell-out, RULES.md #1). Never sets it back to 0.
fn enable_ip_forward() -> io::Result<()> {
    let path = "/proc/sys/net/ipv4/ip_forward";
    match std::fs::read_to_string(path) {
        Ok(v) if v.trim() == "1" => Ok(()),
        _ => std::fs::write(path, "1\n").map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("enable IPv4 forwarding ({path}): {e}; cross-Node Pod traffic needs it"),
            )
        }),
    }
}

/// Refuse NAT egress CIDRs that can never be right, before touching
/// the kernel (fleetr-runtime#39): a `/0` Pod CIDR would masquerade
/// (or, with NAT off, drop) all forwarded traffic, and overlapping
/// Pod/Service CIDRs make the masquerade exclusions meaningless (the
/// server already refuses to start with overlapping ranges,
/// docs/networking.md; this is the same check at the syscall
/// boundary). Pure.
fn validate_nat_cidrs(pod_cidr: Ipv4Net, service_cidr: Ipv4Net) -> io::Result<()> {
    for (name, cidr) in [("pod", pod_cidr), ("service", service_cidr)] {
        if cidr.prefix_len == 0 || cidr.prefix_len > 30 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{name} CIDR {cidr} is not a usable NAT egress range"),
            ));
        }
    }
    if pod_cidr.overlaps(&service_cidr) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("pod CIDR {pod_cidr} overlaps service CIDR {service_cidr}"),
        ));
    }
    Ok(())
}

/// What one cross-Node route reconcile must do (fleetr-runtime#38).
#[derive(Debug, Default, PartialEq, Eq)]
struct NodeRoutePlan {
    install: Vec<(Ipv4Net, Ipv4Addr)>,
    withdraw: Vec<(Ipv4Net, Ipv4Addr)>,
    /// Desired routes not installed (off-link peer, operator conflict,
    /// unusable gateway/slice), each naming the peer slice and why. The
    /// agent logs these every tick: unreachable, never a silent black hole.
    warnings: Vec<String>,
}

/// Diff `desired` (peer slice -> peer host address) against the kernel's
/// main table. Pure: `connected` is this host's directly connected
/// subnets (interface addresses, bridge excluded), the on-link check the
/// design requires before netlink would reject an off-link gateway
/// obscurely. Only protocol-[`NODE_ROUTE_PROTOCOL`] routes inside
/// `pod_cidr` are ever withdrawn; a desired destination already routed
/// by someone else is a conflict to log, never to overwrite. A desired
/// slice that cannot be installed keeps any existing fleetr route (the
/// last known good next hop) rather than flapping.
fn node_route_plan(
    current: &[netlink::RouteInfo],
    desired: &BTreeMap<Ipv4Net, Ipv4Addr>,
    pod_cidr: Ipv4Net,
    connected: &[Ipv4Net],
    keep: &BTreeSet<Ipv4Net>,
) -> NodeRoutePlan {
    let mut plan = NodeRoutePlan::default();
    for (slice, gateway) in desired {
        let slice = Ipv4Net {
            addr: slice.network(),
            prefix_len: slice.prefix_len,
        };
        if slice.prefix_len < pod_cidr.prefix_len || !pod_cidr.contains(slice.network()) {
            plan.warnings.push(format!(
                "peer slice {slice} is not inside Pod CIDR {pod_cidr}; no route installed"
            ));
            continue;
        }
        if gateway.is_unspecified()
            || gateway.is_loopback()
            || gateway.is_multicast()
            || pod_cidr.contains(*gateway)
        {
            plan.warnings.push(format!(
                "peer slice {slice} has unusable host address {gateway}; no route installed"
            ));
            continue;
        }
        if !connected.iter().any(|net| net.contains(*gateway)) {
            plan.warnings.push(format!(
                "peer slice {slice} via {gateway}: host address is not on-link                  (connected: {}); on-link Node host addresses are required,                  no route installed",
                connected
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            continue;
        }
        match current
            .iter()
            .find(|r| r.dst == slice.network() && r.prefix_len == slice.prefix_len)
        {
            Some(r) if r.protocol != NODE_ROUTE_PROTOCOL => {
                plan.warnings.push(format!(
                    "peer slice {slice} already has a route via {:?} with protocol {};                      not overwriting an operator route",
                    r.gateway, r.protocol
                ));
            }
            Some(r) if r.gateway == Some(*gateway) => {}
            _ => plan.install.push((slice, *gateway)),
        }
    }
    for r in current {
        if r.protocol != NODE_ROUTE_PROTOCOL || r.prefix_len < pod_cidr.prefix_len {
            continue;
        }
        let dst = Ipv4Net {
            addr: r.dst,
            prefix_len: r.prefix_len,
        };
        if !pod_cidr.contains(r.dst) {
            continue;
        }
        if desired
            .keys()
            .any(|s| s.network() == r.dst && s.prefix_len == r.prefix_len)
            || keep
                .iter()
                .any(|s| s.network() == r.dst && s.prefix_len == r.prefix_len)
        {
            continue;
        }
        if let Some(gateway) = r.gateway {
            plan.withdraw.push((dst, gateway));
        }
    }
    plan
}

impl Runtime {
    /// A runtime keeping per-container files under `state_dir`. Detects the
    /// cgroup layout and whether overlayfs can actually be used with
    /// upper/work dirs under `state_dir` (see [`choose_rootfs_mode`]);
    /// otherwise containers get a copied rootfs.
    ///
    /// Containers recorded under `state_dir` by a previous runtime are
    /// re-adopted (see the module docs): still-running ones list as
    /// [`State::Running`] and can be stopped and read logs from, dead or
    /// pid-recycled ones list as `Exited(-1)` and are never signalled.
    /// Construct at most one live `Runtime` per state dir: a second one
    /// would adopt (and on drop, kill) the first one's containers.
    pub fn new(state_dir: impl Into<PathBuf>) -> io::Result<Runtime> {
        let state_dir = state_dir.into();
        std::fs::create_dir_all(&state_dir)?;
        let overlay_listed = std::fs::read_to_string("/proc/filesystems")?
            .lines()
            .any(|l| l.split_whitespace().last() == Some("overlay"));
        let state_fs_type = fs_type(&state_dir);
        // Skip the probe when the answer is already Copy.
        let probe_ok = overlay_listed
            && state_fs_type != Some(OVERLAYFS_MAGIC)
            && overlay_mount_works(&state_dir);
        let layout = Layout::detect(Path::new("/sys/fs/cgroup"));
        let containers = adopt(&state_dir, &layout);
        Ok(Runtime {
            rootfs_mode: choose_rootfs_mode(overlay_listed, state_fs_type, probe_ok),
            state_dir,
            layout,
            containers,
        })
    }

    /// Create the [`BRIDGE_NAME`] bridge if needed, give it the slice
    /// gateway address, and bring it up (docs/networking.md). Idempotent:
    /// safe on every agent start and reconcile tick. Also re-attaches
    /// the host veths of live recorded Pods if an external actor
    /// deleted and recreated the bridge under them. The bridge is never
    /// deleted here. Refuses (creating nothing) when `slice` overlaps a
    /// host address or non-default route outside the bridge itself.
    pub fn ensure_bridge(&self, slice: Ipv4Net, gateway: Ipv4Addr, mtu: u32) -> io::Result<()> {
        if mtu == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mtu must be non-zero",
            ));
        }
        if slice.prefix_len > 30
            || !slice.contains(gateway)
            || gateway == slice.network()
            || gateway == slice.broadcast()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("gateway {gateway} is not a usable address in slice {slice}"),
            ));
        }
        let links = netlink::list_links()?;
        let bridge = links.iter().find(|l| l.name == BRIDGE_NAME);
        if let Some(b) = bridge {
            if b.kind.as_deref() != Some("bridge") {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{BRIDGE_NAME} exists but is a {:?}, not a bridge", b.kind),
                ));
            }
        }
        if let Some(why) = slice_overlap(
            slice,
            bridge.map(|b| b.index),
            &netlink::list_addrs()?,
            &netlink::list_routes()?,
        ) {
            return Err(io::Error::new(io::ErrorKind::AddrInUse, why));
        }
        if bridge.is_none() {
            match netlink::create_bridge(BRIDGE_NAME) {
                Ok(()) => {}
                // Lost a race with another ensure: the bridge exists now.
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
        netlink::set_mtu(BRIDGE_NAME, mtu)?;
        match netlink::add_addr(BRIDGE_NAME, gateway, slice.prefix_len) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        netlink::set_link_up(BRIDGE_NAME)?;
        // Re-attach live Pods' host veths to the (possibly recreated)
        // bridge. A missing veth is not recreated here: its peer config
        // belongs to the start path, and a live netns without its veth
        // is an operator-visible breakage, logged rather than hidden.
        let bridge_index = netlink::list_links()?
            .into_iter()
            .find(|l| l.name == BRIDGE_NAME)
            .map(|l| l.index);
        for (id, c) in &self.containers {
            if c.pod_ip.is_none() || container_state(c) != State::Running {
                continue;
            }
            let name = host_veth_name(effective_pod(id, &c.spec));
            match netlink::list_links()?.into_iter().find(|l| l.name == name) {
                Some(link) if link.master != bridge_index => {
                    if let Some(master) = bridge_index {
                        netlink::set_master(&name, master)?;
                        netlink::set_link_up(&name)?;
                    }
                }
                Some(_) => {}
                None => eprintln!(
                    "fleetr-runtime: live container {id:?} has no host veth {name};                      its Pod network is broken until it restarts"
                ),
            }
        }
        Ok(())
    }

    /// Make the set of Service cluster IPs on the [`BRIDGE_NAME`] bridge
    /// exactly `desired`: each is held as a `/32` address, so Pod traffic
    /// to a cluster IP is delivered locally to the agent's proxy listener
    /// (docs/networking.md, Service proxy; fleetr#121). `/32` addresses on
    /// the bridge are agent-managed cluster IPs by construction (the
    /// gateway carries the slice prefix), so a `/32` not in `desired` --
    /// a deleted Service, or one left by a previous agent process -- is
    /// removed, and a missing one is (re-)added. Idempotent; the agent
    /// calls it on every reconcile tick, which is what restores the
    /// addresses after the bridge was deleted and recreated under it.
    ///
    /// Returns the addresses that had to be added: a listener bound to
    /// one of them may predate the address vanishing with a recreated
    /// bridge, so the caller closes and rebinds those listeners instead
    /// of trusting them. Fails with [`io::ErrorKind::NotFound`] when the
    /// bridge does not exist (`ensure_bridge` must run first) and with
    /// [`io::ErrorKind::InvalidInput`] for an address that can never be a
    /// cluster IP (unspecified, multicast, or the limited broadcast).
    pub fn sync_cluster_ips(&self, desired: &BTreeSet<Ipv4Addr>) -> io::Result<BTreeSet<Ipv4Addr>> {
        for ip in desired {
            if ip.is_unspecified() || ip.is_multicast() || *ip == Ipv4Addr::BROADCAST {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{ip} cannot be a Service cluster IP"),
                ));
            }
        }
        let bridge_index = netlink::list_links()?
            .into_iter()
            .find(|l| l.name == BRIDGE_NAME)
            .map(|l| l.index)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!(
                        "bridge {BRIDGE_NAME} does not exist; ensure_bridge must run \
                         before syncing cluster IPs"
                    ),
                )
            })?;
        let current: BTreeSet<Ipv4Addr> = netlink::list_addrs()?
            .into_iter()
            .filter(|a| a.ifindex == bridge_index && a.prefix_len == 32)
            .map(|a| a.addr)
            .collect();
        let (add, remove) = cluster_ip_diff(&current, desired);
        // Remove first: a stale address must not linger if an add below
        // fails, and the next tick's diff is computed from the kernel
        // state either way, so a partial failure converges.
        for ip in &remove {
            match netlink::delete_addr(BRIDGE_NAME, *ip, 32) {
                Ok(()) => {}
                // Lost a race with another sync: already gone is the goal.
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        let mut added = BTreeSet::new();
        for ip in &add {
            match netlink::add_addr(BRIDGE_NAME, *ip, 32) {
                Ok(()) => {
                    added.insert(*ip);
                }
                // Present after all (another sync won the race): the
                // address never vanished, so no listener rebind is due.
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
        Ok(added)
    }

    /// Reconcile cross-Node Pod routes (fleetr-runtime#38, design in
    /// fleetr `docs/cross-node-networking.md`): one route per peer Node
    /// slice in `desired` via that Node's host address, tagged
    /// [`NODE_ROUTE_PROTOCOL`], plus IPv4 forwarding so packets between
    /// the LAN interface and the bridge are forwarded. Idempotent and
    /// derived from the kernel table each call, so an agent restart
    /// needs no special case. Stale fleetr routes inside `pod_cidr`
    /// (a deleted Node) are withdrawn; operator routes are never
    /// touched. Returns warnings for desired routes that could not be
    /// installed (off-link peer, operator conflict); the caller logs
    /// them every tick. Slices in `keep` (a duplicate slice claim, see
    /// the design) are neither installed nor withdrawn. `ip_forward`
    /// is only ever set to 1, never back
    /// to 0: it is host-global and adopted Pods keep running across
    /// agent restarts.
    pub fn sync_node_routes(
        &self,
        desired: &BTreeMap<Ipv4Net, Ipv4Addr>,
        pod_cidr: Ipv4Net,
        keep: &BTreeSet<Ipv4Net>,
    ) -> io::Result<Vec<String>> {
        enable_ip_forward()?;
        let bridge_index = netlink::list_links()?
            .into_iter()
            .find(|l| l.name == BRIDGE_NAME)
            .map(|l| l.index);
        // Directly connected subnets for the on-link check, bridge
        // excluded: a peer address inside our own slice is not on-link
        // in any useful sense (and is rejected as inside the Pod CIDR).
        let connected: Vec<Ipv4Net> = netlink::list_addrs()?
            .into_iter()
            .filter(|a| Some(a.ifindex) != bridge_index && !a.addr.is_loopback())
            .filter_map(|a| Ipv4Net::new(a.addr, a.prefix_len))
            .map(|net| Ipv4Net {
                addr: net.network(),
                prefix_len: net.prefix_len,
            })
            .collect();
        let plan = node_route_plan(
            &netlink::list_routes()?,
            desired,
            pod_cidr,
            &connected,
            keep,
        );
        for (slice, gateway) in &plan.withdraw {
            match netlink::delete_route(
                slice.network(),
                slice.prefix_len,
                *gateway,
                NODE_ROUTE_PROTOCOL,
            ) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        for (slice, gateway) in &plan.install {
            netlink::replace_route(
                slice.network(),
                slice.prefix_len,
                *gateway,
                NODE_ROUTE_PROTOCOL,
            )?;
        }
        Ok(plan.warnings)
    }

    /// Reconcile the NAT egress table (fleetr-runtime#39, design in
    /// fleetr `docs/cross-node-networking.md`): the `ip fleetr`
    /// nftables table masquerading Pod-sourced traffic destined
    /// outside both `pod_cidr` and `service_cidr`, plus the forward
    /// accepts Pod traffic needs regardless of the host FORWARD
    /// policy. With `nat_enabled` false there is no masquerade and
    /// Pod-sourced forwarding is scoped to Pod-to-Pod destinations
    /// with a final drop, so Pods are isolated from the LAN even
    /// under a host FORWARD policy of ACCEPT (the agent's
    /// `--no-nat-egress`). Also enables IPv4 forwarding, like
    /// [`Runtime::sync_node_routes`].
    ///
    /// Atomic whole-table replace, idempotent on every agent tick and
    /// across restarts: no duplicate rules, no stale rule after a
    /// CIDR change. The table is left in place on agent shutdown
    /// (adopted Pods keep their egress); removing it is an operator
    /// action on a drained Node. Refuses overlapping or unusable
    /// CIDRs before touching the kernel.
    pub fn sync_nat_egress(
        &self,
        pod_cidr: Ipv4Net,
        service_cidr: Ipv4Net,
        nat_enabled: bool,
    ) -> io::Result<()> {
        validate_nat_cidrs(pod_cidr, service_cidr)?;
        enable_ip_forward()?;
        nft::sync_nat_table(pod_cidr, service_cidr, nat_enabled)
    }

    /// This host's IPv4 interface addresses with prefix lengths, for the
    /// agent to verify a `--node-address` is really assigned here before
    /// registering it as the next hop for its slice (fleetr#132).
    pub fn local_ipv4_addrs(&self) -> io::Result<Vec<(Ipv4Addr, u8)>> {
        Ok(netlink::list_addrs()?
            .into_iter()
            .map(|a| (a.addr, a.prefix_len))
            .collect())
    }

    /// Start container `id`. Fails with `AlreadyExists` if `id` is present,
    /// even when it has exited; [`Runtime::stop`] removes it.
    pub fn start(&mut self, id: &str, spec: &Spec) -> io::Result<()> {
        if self.containers.contains_key(id) {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, id.to_string()));
        }
        if !valid_id(id) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("bad container id {id:?}"),
            ));
        }
        if spec.args.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty args"));
        }
        if !spec.working_dir.as_os_str().is_empty() && !spec.working_dir.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "working_dir {:?} must be absolute (or empty for /)",
                    spec.working_dir
                ),
            ));
        }
        validate_mounts(&spec.mounts)?;
        if spec.dns_server.is_some_and(|ip| ip.is_unspecified()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "dns_server must not be the unspecified address",
            ));
        }
        if spec.dns_server.is_some() && matches!(spec.network, Network::Host) {
            // hostNetwork Pods keep the host resolver untouched
            // (docs/networking.md, "DNS"); injecting the cluster
            // nameserver into one would silently change host-network
            // name resolution, so refuse the contradictory spec.
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "dns_server set on a host-network container; \
                 hostNetwork keeps the host resolver",
            ));
        }
        // Network mode validation and sibling resolution, before anything
        // is created: a Join needs a live sibling (never a Host fallback),
        // and a New must not duplicate a live Pod netns/IP (the agent
        // picks Join whenever a sibling is live, docs/networking.md).
        let pod = effective_pod(id, spec).to_string();
        let (sibling_pid, pod_ip) = match &spec.network {
            Network::Host => {
                // Symmetric to the New check below: a host-network
                // container must not join a Pod that already has a live
                // per-Pod netns, or the Pod's containers would silently
                // split across two networks.
                if self.containers.iter().any(|(other_id, c)| {
                    other_id != id
                        && effective_pod(other_id, &c.spec) == pod
                        && c.pod_ip.is_some()
                        && container_state(c) == State::Running
                }) {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!(
                            "Pod {pod:?} already has a live container in its own netns; \
                             a host-network container cannot join it"
                        ),
                    ));
                }
                (None, None)
            }
            Network::New {
                ip,
                gateway,
                prefix_len,
                mtu,
            } => {
                // ip and gateway must be usable addresses of one
                // slice under prefix_len: same network, neither the
                // network nor the broadcast address, and distinct.
                let slice = Ipv4Net::new(*ip, *prefix_len);
                let usable = *mtu > 0
                    && (1..=30).contains(prefix_len)
                    && !ip.is_unspecified()
                    && !gateway.is_unspecified()
                    && ip != gateway
                    && slice.is_some_and(|slice| {
                        slice.contains(*gateway)
                            && *ip != slice.network()
                            && *ip != slice.broadcast()
                            && *gateway != slice.network()
                            && *gateway != slice.broadcast()
                    });
                if !usable {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "bad Pod network: ip {ip}, gateway {gateway}, \
                             prefix_len {prefix_len}, mtu {mtu}"
                        ),
                    ));
                }
                // Any live same-Pod container blocks New, whatever its
                // network mode: a live Host container means the Pod is
                // on host networking, and creating a netns beside it
                // would split the Pod across two networks.
                if self.containers.iter().any(|(other_id, c)| {
                    other_id != id
                        && effective_pod(other_id, &c.spec) == pod
                        && container_state(c) == State::Running
                }) {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!(
                            "Pod {pod:?} already has a live container; join its netns instead of creating a second one"
                        ),
                    ));
                }
                // One IP per Pod, across Pods too: another Pod's
                // registered container holding this Pod IP — live or
                // exited-but-retained, its record still claims the
                // address — blocks the start. The agent's IPAM should
                // never hand this out; refusing here keeps a buggy or
                // racing allocator from putting two Pods on one IP.
                // (The same Pod re-claiming its retained IP after its
                // last container exited is the normal restart path.)
                if let Some((other_id, other)) = self.containers.iter().find(|(other_id, c)| {
                    other_id.as_str() != id
                        && effective_pod(other_id, &c.spec) != pod
                        && c.pod_ip == Some(*ip)
                }) {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!(
                            "Pod IP {ip} is already allocated to Pod {:?} \
                             (container {other_id:?}); refusing to start Pod {pod:?} with it",
                            effective_pod(other_id, &other.spec)
                        ),
                    ));
                }
                (None, Some(*ip))
            }
            Network::Join { sibling_id } => {
                if sibling_id == id {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "a container cannot join its own netns",
                    ));
                }
                let sibling = self.containers.get(sibling_id).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("sibling container {sibling_id:?} to join is not registered"),
                    )
                })?;
                if container_state(sibling) != State::Running {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("sibling container {sibling_id:?} is not running; cannot join its netns"),
                    ));
                }
                let theirs = effective_pod(sibling_id, &sibling.spec);
                if theirs != pod {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("sibling {sibling_id:?} belongs to Pod {theirs:?}, not {pod:?}"),
                    ));
                }
                // A sibling with no Pod IP runs on host networking (or
                // predates per-Pod netns): joining it would silently
                // give this container host networking under a Join spec,
                // which docs/networking.md forbids.
                let Some(pod_ip) = sibling.pod_ip else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "sibling {sibling_id:?} has no Pod IP (host networking); \
                             refusing to join its netns"
                        ),
                    ));
                };
                (Some(sibling.pid), Some(pod_ip))
            }
        };
        // The proc mount target is resolved on the host side before pivot_root,
        // so a symlinked /proc in the image would escape the container root.
        if std::fs::symlink_metadata(spec.rootfs.join("proc"))
            .is_ok_and(|m| m.file_type().is_symlink())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "rootfs /proc is a symlink; refusing to mount proc through it",
            ));
        }
        let dir = self.state_dir.join(id);
        if dir.exists() {
            match read_record(&dir)? {
                // A recorded container is still running (started by a
                // previous runtime and not adopted here, e.g. recorded
                // after this runtime was constructed): never delete its
                // state dir from under it.
                Some(record) if identity_alive(record.pid, record.start_time) => {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!(
                            "{id}: recorded container pid {} is still running",
                            record.pid
                        ),
                    ));
                }
                // Record proven dead or pid-recycled, or no record at all
                // (leftover from before records existed, or a crash before
                // the record was written, when the child was still blocked
                // on the sync pipe and died with its parent): safe to
                // delete. A corrupt record returns `Err` above instead,
                // since it cannot prove the container is dead.
                _ => std::fs::remove_dir_all(&dir)?,
            }
        }
        let merged = dir.join("rootfs");
        std::fs::create_dir_all(&merged)?;
        let overlay_opts = match self.rootfs_mode {
            RootfsMode::Overlay => {
                std::fs::create_dir(dir.join("upper"))?;
                std::fs::create_dir(dir.join("work"))?;
                Some(format!(
                    "lowerdir={},upperdir={},workdir={}",
                    spec.rootfs.canonicalize()?.display(),
                    dir.join("upper").display(),
                    dir.join("work").display()
                ))
            }
            RootfsMode::Copy => {
                let _guard = clone_lock();
                copy_tree(&spec.rootfs, &merged)?;
                None
            }
        };
        // Resolver injection (fleetr#122): write /etc/resolv.conf into
        // this container's own writable rootfs before clone, so the
        // workload never observes the image's resolver. Overlay mode
        // writes into the upper (a regular file there shadows an image
        // symlink at /etc/resolv.conf); copy mode writes into the copy.
        // Either way the /etc path is resolved inside the image rootfs
        // and a symlink escaping it fails the start visibly.
        if let Some(dns_server) = spec.dns_server {
            let (write_root, image_root) = match self.rootfs_mode {
                RootfsMode::Overlay => (dir.join("upper"), spec.rootfs.clone()),
                RootfsMode::Copy => (merged.clone(), merged.clone()),
            };
            if let Err(e) = write_resolv_conf(&write_root, &image_root, dns_server) {
                let _ = std::fs::remove_dir_all(&dir);
                return Err(e);
            }
        }
        // Bind-mount targets (fleetr-runtime#69): create each target
        // directory in the writable rootfs before clone, resolving
        // image symlinks inside the rootfs exactly like resolv.conf
        // injection, so the child bind-mounts onto a real directory
        // in the merged view and never through a symlink out of it.
        let prepared_mounts = {
            let (write_root, image_root) = match self.rootfs_mode {
                RootfsMode::Overlay => (dir.join("upper"), spec.rootfs.clone()),
                RootfsMode::Copy => (merged.clone(), merged.clone()),
            };
            match prepare_mount_targets(&write_root, &image_root, &merged, &spec.mounts) {
                Ok(prepared) => prepared,
                Err(e) => {
                    let _ = std::fs::remove_dir_all(&dir);
                    return Err(e);
                }
            }
        };
        let null = std::fs::File::open("/dev/null")?;
        let (sync_r, sync_w) = pipe()?;
        let (err_r, err_w) = pipe()?;
        let merged = merged.canonicalize()?;
        // Log capture (fleetr-runtime#67): the child opens this FIFO
        // O_RDWR as its stdout/stderr; the reader thread spawned
        // below drains it into `<dir>/log`. The path handed to the
        // child is absolute because the child opens it before
        // pivot_root, from whatever cwd the agent has.
        let log_fifo = dir.join(LOG_FIFO_FILE).canonicalize().or_else(|_| {
            // The FIFO does not exist yet, so canonicalize the dir
            // and join the name onto it.
            dir.canonicalize().map(|d| d.join(LOG_FIFO_FILE))
        })?;

        let args = ChildArgs {
            sync_r: sync_r.as_raw_fd(),
            close: [sync_w.as_raw_fd(), err_r.as_raw_fd()],
            err_w: err_w.as_raw_fd(),
            log_fifo: cstr(log_fifo.as_os_str())?,
            null: null.as_raw_fd(),
            hostname: id.as_bytes().to_vec(),
            overlay_opts: overlay_opts.map(cstr).transpose()?,
            merged: cstr(merged.as_os_str())?,
            put_old: cstr(merged.join(".fleetr-old").as_os_str())?,
            proc_dir: cstr(merged.join("proc").as_os_str())?,
            working_dir: cstr(if spec.working_dir.as_os_str().is_empty() {
                Path::new("/")
            } else {
                &spec.working_dir
            })?,
            exe: cstr(&spec.args[0])?,
            argv: spec.args.iter().map(cstr).collect::<io::Result<_>>()?,
            envp: spec
                .env
                .iter()
                .map(|(k, v)| cstr(format!("{k}={v}")))
                .collect::<io::Result<_>>()?,
            netns_path: sibling_pid
                .map(|pid| cstr(format!("/proc/{pid}/ns/net")))
                .transpose()?,
            mounts: prepared_mounts
                .iter()
                .map(|(source, target, read_only)| {
                    Ok((
                        cstr(source.as_os_str())?,
                        cstr(target.as_os_str())?,
                        *read_only,
                    ))
                })
                .collect::<io::Result<_>>()?,
        };
        let argv = nul_terminated(&args.argv);
        let envp = nul_terminated(&args.envp);
        // Spawn the log reader before clone so it is draining from
        // the child's first write; it waits for the writer to open
        // (see LogCapture::writer_opened). Every failure path below
        // finishes it before removing the container dir, so no
        // thread or fd leaks across restarts of the same id.
        let log_capture = open_fifo_read_end(&log_fifo).and_then(|read_end| {
            LogCapture::spawn(
                id,
                read_end,
                &dir.join("log"),
                LOG_FILE_MAX_BYTES,
                std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            )
        })?;
        let mut child = (args, argv, envp);
        let mut stack = vec![0u8; STACK_SIZE];
        let mut flags = libc::CLONE_NEWPID
            | libc::CLONE_NEWNS
            | libc::CLONE_NEWUTS
            | libc::CLONE_NEWIPC
            | libc::SIGCHLD;
        if matches!(spec.network, Network::New { .. }) {
            flags |= libc::CLONE_NEWNET;
        }
        let guard = clone_lock();
        // SAFETY: syscall boundary. The child gets a copy of this address space
        // (no CLONE_VM), so `stack` and `child` stay valid in it; the stack grows
        // down from its end. `child_main` only makes raw syscalls on data
        // prepared here, so it is safe after clone in a multi-threaded process.
        let pid = unsafe {
            libc::clone(
                child_main,
                stack.as_mut_ptr().add(STACK_SIZE).cast(),
                flags,
                (&mut child as *mut ChildData).cast(),
            )
        };
        let clone_err = io::Error::last_os_error();
        drop(guard);
        if pid < 0 {
            log_capture.finish();
            return Err(clone_err);
        }
        drop((sync_r, err_w));

        let cg = self.layout.plan(CGROUP_PARENT, id, spec.limits);
        // Wire the Pod network while the child is still blocked on the
        // sync pipe: veth pair, bridge attach, eth0/lo/route inside the
        // netns, then the record, then release — the workload never
        // observes a half-configured network (docs/networking.md).
        if let Network::New {
            ip,
            gateway,
            prefix_len,
            mtu,
        } = spec.network
        {
            if let Err(e) = setup_pod_network(pid, &pod, ip, gateway, prefix_len, mtu) {
                kill_and_reap(pid);
                log_capture.finish();
                let dir = self.state_dir.join(id);
                let _ = std::fs::remove_dir_all(&dir);
                return Err(e);
            }
        }
        // Persist the record before releasing the child: it is still
        // blocked on the sync pipe, so no crash window leaves a running
        // container without a record (a crash before this point closes
        // the pipe and the child exits without running).
        let start_time = proc_identity(pid).map(|(_, t)| t);
        let c = Container {
            pid,
            start_time: start_time.unwrap_or(0),
            adopted: false,
            pod_ip,
            spec: spec.clone(),
            cgroup: cg,
            dir,
            log: Some(log_capture),
            reaped: None,
        };
        let recorded = start_time
            .ok_or_else(|| io::Error::other("cannot read container identity from /proc"))
            .and_then(|start_time| {
                write_record(
                    &c.dir,
                    &Record {
                        pid,
                        start_time,
                        spec: spec.clone(),
                        pod_ip,
                    },
                )
            });
        if let Err(e) = recorded {
            kill_and_reap(pid);
            if matches!(spec.network, Network::New { .. }) {
                let _ = delete_pod_veth(&pod);
            }
            if let Some(capture) = &c.log {
                capture.finish();
            }
            let _ = cleanup(&c);
            return Err(e);
        }
        let joined = cgroup::apply(&c.cgroup, pid);
        if let Err(e) = joined {
            // The child is blocked waiting for the sync byte: do not wait for
            // its report, kill it first.
            kill_and_reap(pid);
            if matches!(spec.network, Network::New { .. }) {
                let _ = delete_pod_veth(&pod);
            }
            if let Some(capture) = &c.log {
                capture.finish();
            }
            let _ = cleanup(&c);
            return Err(e);
        }
        // Release the child; it is now in its cgroup.
        // SAFETY: syscall boundary; writes one byte from a live buffer.
        unsafe { libc::write(sync_w.as_raw_fd(), [0u8].as_ptr().cast(), 1) };
        drop(sync_w);
        let mut report = Vec::new();
        let read = std::fs::File::from(err_r).read_to_end(&mut report);
        let failure = match read {
            Err(e) => Some(e),
            // The pipe is close-on-exec: EOF without bytes means execve succeeded.
            Ok(_) if report.is_empty() => None,
            Ok(_) => Some(decode_child_error(
                &report,
                &self.state_dir,
                self.rootfs_mode,
            )),
        };
        if let Some(e) = failure {
            kill_and_reap(pid);
            if matches!(spec.network, Network::New { .. }) {
                let _ = delete_pod_veth(&pod);
            }
            if let Some(capture) = &c.log {
                capture.finish();
            }
            let _ = cleanup(&c);
            return Err(e);
        }
        // Exec succeeded, so the child has opened the FIFO: from
        // here an EOF on it means the writer is gone, not pending.
        if let Some(capture) = &c.log {
            capture.writer_opened();
        }
        self.containers.insert(id.to_string(), c);
        Ok(())
    }

    /// Stop container `id` and remove it: SIGTERM, then SIGKILL after `grace`.
    /// Killing pid 1 tears down its PID namespace, so no process survives.
    ///
    /// If removing the cgroup or the state directory fails, the container stays
    /// registered (as exited) and the error is returned, so the caller can call
    /// `stop` again to retry the cleanup.
    pub fn stop(&mut self, id: &str, grace: Duration) -> io::Result<()> {
        // The host veth belongs to the Pod netns: it is deleted only
        // when this is the Pod's last remaining container, never while
        // a sibling still holds the netns and address
        // (docs/networking.md, Cleanup on Pod deletion).
        let last_pod_veth = self.containers.get(id).and_then(|c| {
            let pod = effective_pod(id, &c.spec);
            let last = self.containers.iter().all(|(other_id, other)| {
                other_id == id || effective_pod(other_id, &other.spec) != pod
            });
            (last && c.pod_ip.is_some()).then(|| pod.to_string())
        });
        let c = self
            .containers
            .get_mut(id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, id.to_string()))?;
        if c.reaped.is_none() && c.adopted {
            c.reaped = Some(stop_adopted(c, grace)?);
        } else if c.reaped.is_none() {
            // SAFETY: syscall boundary; `c.pid` is our unreaped child, so the
            // pid cannot have been recycled.
            unsafe { libc::kill(c.pid, libc::SIGTERM) };
            let deadline = Instant::now() + grace;
            while exit_state(c.pid) == State::Running && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            c.reaped = Some(kill_and_reap(c.pid));
        }
        // The container is dead: join the log reader, flushing any
        // output still buffered in the FIFO into the log file
        // before cleanup removes the directory (fleetr-runtime#67).
        // A caller that wants that final output drains it with
        // take_log_output before stop; after stop the directory is
        // gone. Idempotent, so a cleanup retry does not re-join.
        if let Some(capture) = &c.log {
            capture.finish();
        }
        // Explicit even though destroying the netns removes the pair:
        // adopted containers are not our children and their netns death
        // is observed, not caused. A failure keeps the container
        // registered (exited) so `stop` can be retried, like cleanup.
        if let Some(pod) = &last_pod_veth {
            delete_pod_veth(pod)?;
        }
        cleanup(c)?;
        self.containers.remove(id);
        Ok(())
    }

    /// Run `argv` inside running container `id` and capture its
    /// output (fleetr-runtime#61, for Exec probes): enter the
    /// container's mount/PID/net/UTS/IPC namespaces with `setns`,
    /// chroot to the container root, and exec with the container's
    /// environment and working directory, in the container's cgroup.
    /// `argv[0]` containing `/` is a path inside the container; a
    /// bare name is searched on the container's `PATH` (the spec
    /// env's, or a default when unset). Stdout/stderr are captured up
    /// to [`EXEC_MAX_OUTPUT_BYTES`] each (excess drained, flagged
    /// truncated); stdin is `/dev/null`. On `timeout` the command's
    /// process group is SIGKILLed and [`ExecError::Timeout`] carries
    /// the partial output. Namespace entry refused is
    /// [`ExecError::NamespaceEntry`] — the command never falls back
    /// to running on the host.
    pub fn exec(
        &self,
        id: &str,
        argv: &[String],
        timeout: Duration,
    ) -> Result<ExecOutput, ExecError> {
        validate_exec(argv, timeout)?;
        let c = self
            .containers
            .get(id)
            .filter(|c| container_state(c) == State::Running && identity_alive(c.pid, c.start_time))
            .ok_or_else(|| ExecError::NotRunning(id.to_string()))?;
        let pid = c.pid;
        let io_err = |e: io::Error| ExecError::Io(e);
        let (sync_r, sync_w) = pipe().map_err(io_err)?;
        let (stdout_r, stdout_w) = pipe().map_err(io_err)?;
        let (stderr_r, stderr_w) = pipe().map_err(io_err)?;
        let (report_r, report_w) = pipe().map_err(io_err)?;
        let null = std::fs::File::open("/dev/null").map_err(io_err)?;
        // Namespace entry order: net/UTS/IPC, then mount, then PID
        // last (setns into a PID namespace only affects children, so
        // the exec child forks once more after entering it). A
        // namespace the container shares with this process (the host
        // netns of a hostNetwork container, say) is skipped: we are
        // already in it, and setns into it can be refused when it is
        // owned by an ancestor user namespace we have no privilege
        // in, even though entering it is a no-op.
        use std::os::unix::fs::MetadataExt;
        let ns_inode = |path: String| std::fs::metadata(path).map(|m| m.ino()).ok();
        let mut ns: Vec<(CString, i32)> = Vec::new();
        let mut ns_names: Vec<&str> = Vec::new();
        for (name, flag) in [
            ("net", libc::CLONE_NEWNET),
            ("uts", libc::CLONE_NEWUTS),
            ("ipc", libc::CLONE_NEWIPC),
            ("mnt", libc::CLONE_NEWNS),
            ("pid", libc::CLONE_NEWPID),
        ] {
            let target = format!("/proc/{pid}/ns/{name}");
            let target_inode = ns_inode(target.clone());
            if target_inode.is_some() && target_inode == ns_inode(format!("/proc/self/ns/{name}")) {
                continue;
            }
            ns.push((cstr(target).map_err(io_err)?, flag));
            ns_names.push(name);
        }
        let path_env = c.spec.env.get("PATH").cloned().unwrap_or_else(|| {
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into()
        });
        let args = ExecChildArgs {
            sync_r: sync_r.as_raw_fd(),
            close_parent: [
                sync_w.as_raw_fd(),
                stdout_r.as_raw_fd(),
                stderr_r.as_raw_fd(),
                report_r.as_raw_fd(),
            ],
            report_w: report_w.as_raw_fd(),
            stdout_w: stdout_w.as_raw_fd(),
            stderr_w: stderr_w.as_raw_fd(),
            null: null.as_raw_fd(),
            ns,
            root: cstr(format!("/proc/{pid}/root")).map_err(io_err)?,
            working_dir: cstr(if c.spec.working_dir.as_os_str().is_empty() {
                Path::new("/")
            } else {
                &c.spec.working_dir
            })
            .map_err(io_err)?,
            exe: cstr(&argv[0]).map_err(io_err)?,
            path_env: cstr(path_env).map_err(io_err)?,
            argv: argv
                .iter()
                .map(cstr)
                .collect::<io::Result<_>>()
                .map_err(io_err)?,
            envp: c
                .spec
                .env
                .iter()
                .map(|(k, v)| cstr(format!("{k}={v}")))
                .collect::<io::Result<_>>()
                .map_err(io_err)?,
        };
        let argv_ptrs = nul_terminated(&args.argv);
        let envp_ptrs = nul_terminated(&args.envp);
        let child = (args, argv_ptrs, envp_ptrs);
        let guard = clone_lock();
        // SAFETY: syscall boundary. The forked child only makes raw
        // syscalls on `child`, prepared here and valid in its copied
        // address space, then execs or `_exit`s; it never returns
        // into Rust code that could touch parent state.
        let child_pid = unsafe { libc::fork() };
        if child_pid == 0 {
            exec_child(&child);
        }
        let fork_err = io::Error::last_os_error();
        drop(guard);
        if child_pid < 0 {
            return Err(ExecError::Io(fork_err));
        }
        drop((sync_r, stdout_w, stderr_w, report_w, null));
        // Make the child a process-group leader from the parent side
        // too (it also does so itself), before releasing it: a
        // timeout kill targets the group, and this closes the race
        // where a very short timeout fires before the child's own
        // setpgid. The grandchild inherits the group at fork.
        // SAFETY: syscall boundary; `child_pid` is our child, still
        // blocked on the sync pipe.
        unsafe { libc::setpgid(child_pid, child_pid) };
        // Join the container's cgroup before releasing the child, so
        // the command runs under the container's limits; the exec
        // grandchild inherits the group. A failure fails the exec
        // visibly rather than running outside the limits.
        if let Err(e) = cgroup::apply(&c.cgroup, child_pid) {
            kill_and_reap(child_pid);
            return Err(ExecError::Io(io::Error::new(
                e.kind(),
                format!("exec: joining container cgroup: {e}"),
            )));
        }
        // SAFETY: syscall boundary; writes one byte from a live buffer.
        unsafe { libc::write(sync_w.as_raw_fd(), [0u8].as_ptr().cast(), 1) };
        drop(sync_w);
        collect_exec(
            child_pid,
            id,
            &argv[0],
            &ns_names,
            timeout,
            (stdout_r, stderr_r, report_r),
        )
    }

    /// All containers, running or exited, sorted by id.
    pub fn list(&self) -> Vec<Info> {
        self.containers
            .iter()
            .map(|(id, c)| Info {
                id: id.clone(),
                pid: c.pid,
                state: container_state(c),
                pod: c.spec.pod.clone(),
                container: c.spec.container.clone(),
                pod_ip: c.pod_ip,
            })
            .collect()
    }

    /// Every container record's Pod IP claim, rescanned from the state
    /// dir and sorted by container id: the IPAM's allocated set
    /// (docs/networking.md). Rescanned rather than read from the
    /// registry because adoption skips corrupt records — those must
    /// block allocation visibly ([`ipam::IpamError::CorruptRecord`],
    /// naming the record) instead of letting their IP be reissued.
    /// Directories without a record claim nothing. Dead records are
    /// included (`live: false`): their IP stays allocated until the
    /// record is removed.
    pub fn record_allocations(&self) -> Result<Vec<ipam::RecordAllocation>, ipam::IpamError> {
        let entries =
            std::fs::read_dir(&self.state_dir).map_err(|e| ipam::IpamError::CorruptRecord {
                id: self.state_dir.display().to_string(),
                reason: format!(
                    "cannot scan the state dir for container records: {e}; restore access instead of removing anything"
                ),
            })?;
        let mut out = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| ipam::IpamError::CorruptRecord {
                id: self.state_dir.display().to_string(),
                reason: format!(
                    "cannot scan the state dir for container records: {e}; restore access instead of removing anything"
                ),
            })?;
            let id = entry.file_name().to_string_lossy().into_owned();
            let dir = entry.path();
            if !valid_id(&id) || !dir.is_dir() {
                continue;
            }
            let record = match read_record(&dir) {
                Ok(Some(record)) => record,
                Ok(None) => continue,
                Err(e) => {
                    return Err(ipam::IpamError::CorruptRecord {
                        id,
                        reason: e.to_string(),
                    });
                }
            };
            out.push(ipam::RecordAllocation {
                live: identity_alive(record.pid, record.start_time),
                pod: effective_pod(&id, &record.spec).to_string(),
                container: record.spec.container.clone(),
                pod_ip: record.pod_ip,
                id,
            });
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    /// Current cgroup usage of container `id` (fleetr#146), or `None`
    /// when the container is unknown. Individual fields are `None`
    /// when unavailable (missing data is a gap, not a zero).
    pub fn stats(&self, id: &str) -> Option<cgroup::Stats> {
        self.containers
            .contains_key(id)
            .then(|| self.layout.stats(CGROUP_PARENT, id))
    }

    /// The file holding the container's stdout and stderr. For an
    /// exited container the log reader is joined first, so the file
    /// already holds its final output when this returns
    /// (fleetr-runtime#67).
    pub fn log_path(&self, id: &str) -> Option<PathBuf> {
        let c = self.containers.get(id)?;
        if container_state(c) != State::Running {
            if let Some(capture) = &c.log {
                capture.finish();
            }
        }
        Some(c.dir.join("log"))
    }

    /// Drain container `id`'s stdout/stderr written since the last
    /// drain, exactly once and in order (fleetr-runtime#67). The
    /// reader thread appends to the bounded log file under the same
    /// lock this drain takes, so output written continuously during
    /// drains is never lost or duplicated; undrained output beyond
    /// [`LOG_FILE_MAX_BYTES`] drops its oldest bytes instead of
    /// growing the file. For an exited container the reader is
    /// joined first, so the final output is included. Fails with
    /// [`io::ErrorKind::NotFound`] for an unknown id.
    ///
    /// A container adopted from a pre-capture record (no FIFO; its
    /// stdout is the log file itself) is drained by reading and
    /// truncating the file, which keeps the old copytruncate race
    /// for that container until it restarts under capture.
    pub fn take_log_output(&self, id: &str) -> io::Result<Vec<u8>> {
        let c = self
            .containers
            .get(id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, id.to_string()))?;
        match &c.log {
            Some(capture) => {
                if container_state(c) != State::Running {
                    capture.finish();
                }
                capture.drain()
            }
            None => {
                let mut f = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(c.dir.join("log"))?;
                let mut out = Vec::new();
                f.read_to_end(&mut out)?;
                // Truncate only after a successful read, and report
                // a truncation failure instead of the bytes: the
                // caller retries the drain and gets them again,
                // rather than getting them twice.
                f.set_len(0)?;
                Ok(out)
            }
        }
    }

    /// The spec container `id` was started with, including for containers
    /// re-adopted after a restart (recovered from the persisted record),
    /// so callers can rebuild their own tables from it.
    pub fn spec(&self, id: &str) -> Option<&Spec> {
        self.containers.get(id).map(|c| &c.spec)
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

impl Drop for Runtime {
    /// Never leak sandboxes: kill whatever is still registered.
    fn drop(&mut self) {
        let containers = std::mem::take(&mut self.containers);
        let pod_veths: Vec<String> = containers
            .iter()
            .filter(|(_, c)| c.pod_ip.is_some())
            .map(|(id, c)| effective_pod(id, &c.spec).to_string())
            .collect();
        for c in containers.into_values() {
            if c.reaped.is_none() && c.adopted {
                // Not our child: signal only while the identity still
                // matches, then poll briefly instead of reaping.
                if identity_alive(c.pid, c.start_time) {
                    // SAFETY: syscall boundary; identity just verified.
                    unsafe { libc::kill(c.pid, libc::SIGKILL) };
                    wait_adopted_gone(&c, Instant::now() + Duration::from_secs(2));
                }
            } else if c.reaped.is_none() {
                kill_and_reap(c.pid);
            }
            if let Some(capture) = &c.log {
                capture.finish();
            }
            let _ = cleanup(&c);
        }
        // Every container above is dead or proven gone; reclaim the
        // Pods' host veths best-effort, like the rest of Drop.
        for pod in pod_veths {
            let _ = delete_pod_veth(&pod);
        }
    }
}

/// Stop an adopted container: SIGTERM, then SIGKILL after `grace`, polling
/// identity-checked liveness instead of reaping (it is not our child).
/// Never signals a pid whose identity no longer matches the record. The
/// exit status cannot be observed, so the result is `Exited(-1)`. If the
/// process is still alive 5s after SIGKILL (e.g. uninterruptible sleep),
/// returns `TimedOut` and the container stays registered for a retry.
fn stop_adopted(c: &Container, grace: Duration) -> io::Result<State> {
    if identity_alive(c.pid, c.start_time) {
        // SAFETY: syscall boundary; identity just verified. A race with the
        // process exiting and the pid being recycled inside this window
        // cannot be fully excluded without pidfds; the window is the same
        // one every pid-based runtime has, and start-time checks shrink it
        // to the microseconds between the check and the signal.
        unsafe { libc::kill(c.pid, libc::SIGTERM) };
        if !wait_adopted_gone(c, Instant::now() + grace) {
            if identity_alive(c.pid, c.start_time) {
                // SAFETY: syscall boundary; identity just verified.
                unsafe { libc::kill(c.pid, libc::SIGKILL) };
            }
            if !wait_adopted_gone(c, Instant::now() + Duration::from_secs(5)) {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("adopted container pid {} did not die after SIGKILL", c.pid),
                ));
            }
        }
    }
    Ok(State::Exited(-1))
}

fn cleanup(c: &Container) -> io::Result<()> {
    // Mounts lived in the container's mount namespace, gone with its processes.
    cgroup::remove(&c.cgroup)?;
    match std::fs::remove_dir_all(&c.dir) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Exit state of child `pid`, left unreaped so its pid cannot be recycled.
fn exit_state(pid: i32) -> State {
    // SAFETY: syscall boundary; `info` is a zeroed out-parameter.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let flags = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
    // SAFETY: syscall boundary; valid pointer to `info`.
    let rc = unsafe { libc::waitid(libc::P_PID, pid as libc::id_t, &mut info, flags) };
    // SAFETY: waitid filled `info` (or left it zeroed: si_pid 0 = still running).
    let (si_pid, status) = unsafe { (info.si_pid(), info.si_status()) };
    if rc != 0 || si_pid == 0 {
        return State::Running;
    }
    if info.si_code == libc::CLD_EXITED {
        State::Exited(status)
    } else {
        State::Exited(128 + status)
    }
}

/// Kill and reap `pid`; returns how it ended (128 + signal when killed).
fn kill_and_reap(pid: i32) -> State {
    let mut status = 0;
    // SAFETY: syscall boundary; `pid` is our unreaped child and `status` a
    // valid out-parameter.
    unsafe {
        libc::kill(pid, libc::SIGKILL);
        libc::waitpid(pid, &mut status, 0);
    }
    if libc::WIFEXITED(status) {
        State::Exited(libc::WEXITSTATUS(status))
    } else {
        State::Exited(128 + libc::WTERMSIG(status))
    }
}

fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0; 2];
    // SAFETY: syscall boundary; `fds` is a valid 2-int buffer.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: pipe2 returned two fresh fds that nothing else owns.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

fn cstr(s: impl AsRef<OsStr>) -> io::Result<CString> {
    CString::new(s.as_ref().as_bytes()).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

fn nul_terminated(v: &[CString]) -> Vec<*const libc::c_char> {
    v.iter()
        .map(|s| s.as_ptr())
        .chain([std::ptr::null()])
        .collect()
}

/// Exec child setup steps, reported back on failure (same 5-byte
/// step+errno report as container start).
const EXEC_STEPS: [&str; 8] = [
    "wait for cgroup join",
    "open namespace handles",
    "setns into container namespaces",
    "fork exec child",
    "chroot to container root",
    "chdir working dir",
    "stdio",
    "execve",
];

struct ExecChildArgs {
    sync_r: i32,
    /// Parent-side pipe ends the child inherited; closed first.
    close_parent: [i32; 4],
    /// Setup-failure report pipe; close-on-exec, so EOF with no bytes
    /// means execve succeeded.
    report_w: i32,
    stdout_w: i32,
    stderr_w: i32,
    null: i32,
    /// `(path, setns flag)` per namespace, in entry order.
    ns: Vec<(CString, i32)>,
    /// `/proc/<pid>/root`, opened before entering the mount
    /// namespace and chrooted into after.
    root: CString,
    working_dir: CString,
    exe: CString,
    /// PATH for a bare `exe` name, searched inside the container.
    path_env: CString,
    argv: Vec<CString>,
    envp: Vec<CString>,
}

type ExecChildData = (
    ExecChildArgs,
    Vec<*const libc::c_char>,
    Vec<*const libc::c_char>,
);

/// Upper bound for the brute-force fd sweep when neither
/// `close_range` nor `/proc/self/fd` is available: closing every fd
/// up to a huge `RLIMIT_NOFILE` (often 1M+) one by one would stall
/// the exec child, so the sweep stops here. An inherited fd above
/// this bound on such a host would still leak; that needs both a
/// pre-5.9 kernel and no `/proc`, which the sweep below covers
/// whenever `/proc` exists.
const FD_SWEEP_CAP: i32 = 1 << 20;

/// Close every fd above 3 (stdio plus the report pipe on fd 3).
/// Runs between fork and exec: no allocation, no panics, only raw
/// syscalls. `use_close_range` is false only in tests, to force
/// the fallback a pre-5.9 kernel (no `close_range`, ENOSYS) takes.
fn close_fds_above_report(use_close_range: bool) {
    close_fds_above_report_in(use_close_range, b"/proc/self/fd\0");
}

/// `proc_fd_dir` must be NUL-terminated; tests point it at a
/// nonexistent path to force the bounded `close` loop.
fn close_fds_above_report_in(use_close_range: bool, proc_fd_dir: &[u8]) {
    // SAFETY: syscall boundary for every call in this function.
    // Pointers are to stack buffers or the caller's NUL-terminated
    // path, alive for the duration of each call; fd numbers come
    // from the kernel's own directory listing or a bounded range.
    unsafe {
        if use_close_range && libc::syscall(libc::SYS_close_range, 4u32, u32::MAX, 0) == 0 {
            return;
        }
        // Fallback 1: sweep /proc/self/fd. This also runs when
        // close_range exists but refused (EINVAL on odd flags).
        let dir_fd = libc::open(
            proc_fd_dir.as_ptr().cast(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        );
        if dir_fd >= 0 {
            let mut swept = true;
            let mut buf = [0u8; 4096];
            'read: loop {
                let n = libc::syscall(libc::SYS_getdents64, dir_fd, buf.as_mut_ptr(), buf.len());
                if n == 0 {
                    break;
                }
                if n < 0 {
                    swept = false;
                    break;
                }
                let n = n as usize;
                let mut off = 0usize;
                while off < n {
                    // linux_dirent64: u64 ino, i64 off, u16 reclen,
                    // u8 type, char name[] (name starts at 19).
                    if off + 19 > n {
                        swept = false;
                        break 'read;
                    }
                    let reclen = u16::from_ne_bytes([buf[off + 16], buf[off + 17]]) as usize;
                    if reclen < 20 || off + reclen > n {
                        swept = false;
                        break 'read;
                    }
                    let name = &buf[off + 19..off + reclen];
                    let mut fd: i32 = 0;
                    let mut numeric = !name.is_empty() && name[0] != 0;
                    for &b in name {
                        if b == 0 {
                            break;
                        }
                        if !b.is_ascii_digit() {
                            numeric = false;
                            break;
                        }
                        fd = fd.saturating_mul(10).saturating_add(i32::from(b - b'0'));
                    }
                    if numeric && fd > 3 && fd != dir_fd {
                        libc::close(fd);
                    }
                    off += reclen;
                }
            }
            libc::close(dir_fd);
            if swept {
                return;
            }
            // A partial sweep may have missed entries; fall
            // through to the bounded loop, which is idempotent.
        }
        // Fallback 2: no usable /proc (e.g. not mounted in the
        // container root we chrooted into). Close the whole range
        // up to the fd limit, capped as documented on FD_SWEEP_CAP.
        let mut limit: libc::rlimit = std::mem::zeroed();
        let cap = if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) == 0 {
            i32::try_from(limit.rlim_cur)
                .unwrap_or(FD_SWEEP_CAP)
                .min(FD_SWEEP_CAP)
        } else {
            FD_SWEEP_CAP
        };
        for fd in 4..cap {
            libc::close(fd);
        }
    }
}

/// Runs in the forked exec child. Only raw syscalls on prepared
/// data: no allocation, no locks (the parent may be multi-threaded).
/// Never returns.
fn exec_child(data: &ExecChildData) -> ! {
    let (a, argv, envp) = data;
    let fail = |step: u8| -> ! {
        // SAFETY: syscall boundary; errno location is thread-local
        // and valid. Writes from a live stack buffer, then exits
        // without Rust destructors or atexit handlers.
        unsafe {
            let errno = *libc::__errno_location();
            let mut msg = [0u8; 5];
            msg[0] = step;
            msg[1..].copy_from_slice(&errno.to_ne_bytes());
            libc::write(a.report_w, msg.as_ptr().cast(), msg.len());
            libc::_exit(127)
        }
    };
    // SAFETY: syscall boundary for all calls below. Every pointer
    // comes from a CString or buffer owned by `a`, alive for the
    // duration of the call.
    unsafe {
        for fd in a.close_parent {
            libc::close(fd);
        }
        // Own process group (pgid = this pid, inherited by the exec
        // grandchild) so a timeout can kill the whole command.
        libc::setpgid(0, 0);
        let mut b = [0u8; 1];
        if libc::read(a.sync_r, b.as_mut_ptr().cast(), 1) != 1 {
            fail(0);
        }
        libc::close(a.sync_r);
        // Open every handle before entering any namespace: after
        // setns into the mount namespace, /proc paths would resolve
        // in the container's mount tree, not the host's.
        let root_fd = libc::open(
            a.root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        );
        if root_fd < 0 {
            fail(1);
        }
        let mut ns_fds = [-1i32; 5];
        for (i, (path, _)) in a.ns.iter().enumerate() {
            ns_fds[i] = libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
            if ns_fds[i] < 0 {
                fail(1);
            }
        }
        for (i, (_, flag)) in a.ns.iter().enumerate() {
            if libc::setns(ns_fds[i], *flag) != 0 {
                // Step 16+i names the namespace that refused entry.
                fail(16 + i as u8);
            }
        }
        // setns into the PID namespace does not move this process,
        // only its children: fork so the command actually runs in
        // the container's PID namespace.
        let grandchild = libc::fork();
        if grandchild < 0 {
            fail(3);
        }
        if grandchild > 0 {
            // Intermediate: drop every pipe end so the parent sees
            // EOF when the command exits/execs, then report its
            // status as our own exit code.
            for fd in [a.stdout_w, a.stderr_w, a.report_w, a.null, root_fd] {
                libc::close(fd);
            }
            for fd in ns_fds {
                libc::close(fd);
            }
            let mut status = 0;
            loop {
                if libc::waitpid(grandchild, &mut status, 0) == grandchild {
                    break;
                }
                if *libc::__errno_location() != libc::EINTR {
                    libc::_exit(127);
                }
            }
            libc::_exit(if libc::WIFEXITED(status) {
                libc::WEXITSTATUS(status)
            } else {
                128 + libc::WTERMSIG(status)
            });
        }
        // Grandchild: the command itself, in the container's
        // namespaces. Stdio first, while the report pipe is still
        // reachable on failure.
        if libc::dup2(a.null, 0) < 0
            || libc::dup2(a.stdout_w, 1) < 0
            || libc::dup2(a.stderr_w, 2) < 0
        {
            fail(6);
        }
        // Entering the mount namespace alone leaves our root at the
        // host root; chroot into the container's root (opened
        // above) so paths resolve as the container sees them.
        if libc::fchdir(root_fd) != 0 || libc::chroot(c".".as_ptr()) != 0 {
            fail(4);
        }
        if libc::chdir(a.working_dir.as_ptr()) != 0 {
            fail(5);
        }
        // The agent's ignored/blocked signals must not leak into the
        // command (a probe ignoring SIGTERM would defeat timeouts
        // that escalate, and SIGPIPE-ignoring changes CLI behavior).
        for sig in [
            libc::SIGPIPE,
            libc::SIGINT,
            libc::SIGTERM,
            libc::SIGQUIT,
            libc::SIGHUP,
            libc::SIGCHLD,
        ] {
            libc::signal(sig, libc::SIG_DFL);
        }
        let mut empty_mask: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut empty_mask);
        libc::sigprocmask(libc::SIG_SETMASK, &empty_mask, std::ptr::null_mut());
        // Keep only stdio and the report pipe (moved to fd 3,
        // close-on-exec so a successful execve closes it): every
        // other inherited fd (container logs, sockets, ...) must
        // not leak into the command.
        if a.report_w != 3 && libc::dup2(a.report_w, 3) < 0 {
            fail(6);
        }
        libc::fcntl(3, libc::F_SETFD, libc::FD_CLOEXEC);
        // The helper tries close_range (kernel >= 5.9) and falls
        // back to a /proc/self/fd sweep, then a bounded close
        // loop, so inherited fds do not leak on older kernels.
        close_fds_above_report(true);
        // From here the report pipe is fd 3; `fail` still writes to
        // a.report_w, which now names a closed (or reused) fd, so
        // report execve failure on fd 3 directly.
        let fail_exec = |errno: i32| -> ! {
            let mut msg = [0u8; 5];
            msg[0] = 7;
            msg[1..].copy_from_slice(&errno.to_ne_bytes());
            libc::write(3, msg.as_ptr().cast(), msg.len());
            libc::_exit(127)
        };
        let exe = a.exe.as_bytes();
        if exe.contains(&b'/') {
            libc::execve(a.exe.as_ptr(), argv.as_ptr(), envp.as_ptr());
            fail_exec(*libc::__errno_location());
        }
        // Bare name: PATH search inside the container, allocation
        // free. An empty PATH segment means the working directory.
        let mut remembered = 0;
        for dir in a.path_env.as_bytes().split(|b| *b == b':') {
            let dir: &[u8] = if dir.is_empty() { b"." } else { dir };
            let mut candidate = [0u8; 4096];
            let len = dir.len() + 1 + exe.len();
            if len >= candidate.len() {
                continue;
            }
            candidate[..dir.len()].copy_from_slice(dir);
            candidate[dir.len()] = b'/';
            candidate[dir.len() + 1..len].copy_from_slice(exe);
            libc::execve(candidate.as_ptr().cast(), argv.as_ptr(), envp.as_ptr());
            let errno = *libc::__errno_location();
            if errno != libc::ENOENT && errno != libc::ENOTDIR && remembered == 0 {
                remembered = errno;
            }
        }
        fail_exec(if remembered != 0 {
            remembered
        } else {
            libc::ENOENT
        });
    }
}

/// One captured exec stream: bounded bytes, truncation flag, EOF.
#[derive(Default)]
struct Capture {
    buf: Vec<u8>,
    truncated: bool,
    eof: bool,
}

impl Capture {
    /// Drain whatever is available on nonblocking `fd`, keeping at
    /// most `cap` bytes and discarding (but flagging) the rest so
    /// the writer never blocks on a full pipe.
    fn drain(&mut self, fd: i32, cap: usize) {
        if self.eof {
            return;
        }
        let mut chunk = [0u8; 8192];
        loop {
            // SAFETY: syscall boundary; `chunk` is a live buffer and
            // `fd` a pipe read end owned by the caller.
            let n = unsafe { libc::read(fd, chunk.as_mut_ptr().cast(), chunk.len()) };
            if n > 0 {
                let bytes = &chunk[..n as usize];
                let keep = cap.saturating_sub(self.buf.len()).min(bytes.len());
                self.buf.extend_from_slice(&bytes[..keep]);
                if keep < bytes.len() {
                    self.truncated = true;
                }
            } else if n == 0 {
                self.eof = true;
                return;
            } else {
                // SAFETY: syscall boundary; errno is thread-local.
                let errno = unsafe { *libc::__errno_location() };
                if errno == libc::EINTR {
                    continue;
                }
                if errno != libc::EAGAIN && errno != libc::EWOULDBLOCK {
                    self.eof = true;
                }
                return;
            }
        }
    }
}

/// Parent side of exec: drain stdout/stderr/report until the
/// intermediate child exits or `timeout` passes (then SIGKILL its
/// process group and reap it), and map the result.
fn collect_exec(
    child_pid: i32,
    id: &str,
    argv0: &str,
    ns_names: &[&str],
    timeout: Duration,
    pipes: (OwnedFd, OwnedFd, OwnedFd),
) -> Result<ExecOutput, ExecError> {
    let (stdout_r, stderr_r, report_r) = pipes;
    for fd in [&stdout_r, &stderr_r, &report_r] {
        // SAFETY: syscall boundary; `fd` is a live pipe read end.
        unsafe {
            let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
            libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
    let (mut out, mut err, mut report) =
        (Capture::default(), Capture::default(), Capture::default());
    let drain_all = |out: &mut Capture, err: &mut Capture, report: &mut Capture| {
        out.drain(stdout_r.as_raw_fd(), EXEC_MAX_OUTPUT_BYTES);
        err.drain(stderr_r.as_raw_fd(), EXEC_MAX_OUTPUT_BYTES);
        report.drain(report_r.as_raw_fd(), 64);
    };
    let deadline = Instant::now() + timeout;
    let status = loop {
        drain_all(&mut out, &mut err, &mut report);
        let mut status = 0;
        // SAFETY: syscall boundary; `child_pid` is our child and
        // `status` a valid out-parameter.
        let waited = unsafe { libc::waitpid(child_pid, &mut status, libc::WNOHANG) };
        if waited == child_pid {
            break status;
        }
        if Instant::now() >= deadline {
            // Kill the whole process group (the intermediate made
            // itself group leader; the command inherited it), then
            // reap. A command that escaped into its own session can
            // survive this; it is no longer reachable by pid either.
            // SAFETY: syscall boundary; negative pid targets the
            // group whose id is our child's pid.
            unsafe {
                libc::kill(-child_pid, libc::SIGKILL);
                libc::kill(child_pid, libc::SIGKILL);
            }
            let mut status = 0;
            loop {
                // SAFETY: as above; blocking reap of our child.
                if unsafe { libc::waitpid(child_pid, &mut status, 0) } == child_pid {
                    break;
                }
                // SAFETY: syscall boundary; errno is thread-local.
                if unsafe { *libc::__errno_location() } != libc::EINTR {
                    break;
                }
            }
            drain_all(&mut out, &mut err, &mut report);
            return Err(ExecError::Timeout {
                timeout,
                stdout: out.buf,
                stderr: err.buf,
                stdout_truncated: out.truncated,
                stderr_truncated: err.truncated,
            });
        }
        // Wait briefly for output or exit instead of spinning.
        let mut fds: Vec<libc::pollfd> = [
            (&out, stdout_r.as_raw_fd()),
            (&err, stderr_r.as_raw_fd()),
            (&report, report_r.as_raw_fd()),
        ]
        .into_iter()
        .filter(|(cap, _)| !cap.eof)
        .map(|(_, fd)| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
        if fds.is_empty() {
            std::thread::sleep(Duration::from_millis(5));
        } else {
            let wait_ms = deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .clamp(1, 50) as i32;
            // SAFETY: syscall boundary; `fds` is a live pollfd array.
            unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, wait_ms) };
        }
    };
    drain_all(&mut out, &mut err, &mut report);
    if report.buf.len() >= 5 {
        let step = report.buf[0] as usize;
        let errno = i32::from_ne_bytes(report.buf[1..5].try_into().expect("4 bytes"));
        let e = io::Error::from_raw_os_error(errno);
        return Err(match (step, errno) {
            // The container died between the liveness check and
            // opening its namespace handles.
            (1, libc::ENOENT) | (1, libc::ESRCH) => ExecError::NotRunning(id.to_string()),
            (16.., _) => ExecError::NamespaceEntry(format!(
                "setns into container {id:?} {} namespace: {e}",
                ns_names.get(step - 16).copied().unwrap_or("?")
            )),
            (7, libc::ENOENT) | (7, libc::ENOTDIR) => ExecError::CommandNotFound(argv0.to_string()),
            _ => ExecError::Io(io::Error::new(
                e.kind(),
                format!(
                    "exec setup: {}: {e}",
                    EXEC_STEPS.get(step).copied().unwrap_or("?")
                ),
            )),
        });
    }
    if !report.buf.is_empty() {
        return Err(ExecError::Io(io::Error::other(
            "exec setup failed without a complete report",
        )));
    }
    Ok(ExecOutput {
        exit_code: if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else {
            128 + libc::WTERMSIG(status)
        },
        stdout: out.buf,
        stderr: err.buf,
        stdout_truncated: out.truncated,
        stderr_truncated: err.truncated,
    })
}

/// Resolve a relative directory path inside the image rootfs at
/// `image_root` to a relative
/// directory path, interpreting symlinks with container semantics: an
/// absolute target restarts from the rootfs root, a relative target is
/// relative to the link's directory, and `..` that would escape the
/// rootfs is an error (docs/networking.md, "DNS": writing through to a
/// host or shared path is never acceptable). A missing component ends
/// resolution (the caller creates it in the writable root); a component
/// that exists but is not a directory fails visibly, since shadowing it
/// with a directory in the overlay upper would hide image content.
fn resolve_dir_in_rootfs(
    image_root: &Path,
    relative: &Path,
    label: &str,
    refusal: &str,
) -> io::Result<PathBuf> {
    use std::collections::VecDeque;
    use std::path::Component;
    let bad = |message: String| io::Error::new(io::ErrorKind::InvalidInput, message);
    let mut resolved: Vec<std::ffi::OsString> = Vec::new();
    let mut pending: VecDeque<std::ffi::OsString> = relative
        .components()
        .filter_map(|component| match component {
            Component::Normal(name) => Some(name.to_os_string()),
            _ => None,
        })
        .collect();
    let mut links = 0;
    while let Some(component) = pending.pop_front() {
        if component == ".." {
            if resolved.pop().is_none() {
                return Err(bad(format!(
                    "{label} symlink escapes the rootfs; {refusal}"
                )));
            }
            continue;
        }
        if component == "." {
            continue;
        }
        let candidate: PathBuf = resolved
            .iter()
            .fold(image_root.to_path_buf(), |path, part| path.join(part))
            .join(&component);
        match std::fs::symlink_metadata(&candidate) {
            Ok(meta) if meta.file_type().is_symlink() => {
                links += 1;
                if links > 40 {
                    return Err(bad(format!("{label} symlink loop; {refusal}")));
                }
                let target = std::fs::read_link(&candidate)?;
                let mut rest: VecDeque<std::ffi::OsString> = VecDeque::new();
                for part in target.components() {
                    match part {
                        Component::RootDir => resolved.clear(),
                        Component::CurDir => {}
                        Component::ParentDir => rest.push_back("..".into()),
                        Component::Normal(name) => rest.push_back(name.to_os_string()),
                        Component::Prefix(_) => {
                            return Err(bad(format!("{label} symlink has a path prefix")))
                        }
                    }
                }
                rest.extend(pending);
                pending = rest;
            }
            Ok(meta) if !meta.is_dir() => {
                return Err(bad(format!(
                    "rootfs {} is not a directory; {refusal}",
                    candidate.display()
                )));
            }
            Ok(_) => resolved.push(component),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // Missing in the image: the writable root creates it,
                // and nothing below it can be a symlink in the image.
                resolved.push(component);
                resolved.extend(pending);
                break;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(resolved.iter().collect())
}

fn resolve_etc_dir(image_root: &Path) -> io::Result<PathBuf> {
    resolve_dir_in_rootfs(
        image_root,
        Path::new("etc"),
        "rootfs /etc",
        "refusing to write resolv.conf",
    )
}

/// Create every mount target directory in the writable root
/// (`write_root`: the overlay upper, or the copied tree where
/// `write_root == image_root`) and return `(canonical source,
/// target in the merged view, read_only)` per mount for the child
/// to bind-mount (fleetr-runtime#69). Targets resolve inside
/// `image_root` first, so an image symlink at or above the target
/// lands the mount at its in-rootfs destination and a symlink
/// escaping the rootfs fails the start; the directory created in
/// the writable root is checked not to be a symlink itself.
fn prepare_mount_targets(
    write_root: &Path,
    image_root: &Path,
    merged: &Path,
    mounts: &[Mount],
) -> io::Result<Vec<(PathBuf, PathBuf, bool)>> {
    let mut prepared = Vec::new();
    for mount in mounts {
        let relative = mount
            .target
            .strip_prefix("/")
            .expect("mount targets are validated absolute");
        let resolved = resolve_dir_in_rootfs(
            image_root,
            relative,
            &format!("mount target {:?}", mount.target),
            "refusing to mount through it",
        )?;
        if resolved.as_os_str().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "mount target {:?} resolves to the container root; refusing to mount over it",
                    mount.target
                ),
            ));
        }
        let dir = write_root.join(&resolved);
        std::fs::create_dir_all(&dir)?;
        if std::fs::symlink_metadata(&dir)?.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is a symlink; refusing to mount onto it", dir.display()),
            ));
        }
        prepared.push((
            mount.source.canonicalize()?,
            merged.join(&resolved),
            mount.read_only,
        ));
    }
    Ok(prepared)
}

/// Write the injected `/etc/resolv.conf` for `dns_server` into the
/// container's writable root at `write_root` (the overlay upper, or the
/// copied tree, where `write_root == image_root`). The `/etc` directory
/// is resolved inside `image_root` first (see [`resolve_etc_dir`]), so
/// an image whose `/etc` is a symlink gets the file at the link's
/// in-rootfs target. The file itself is never written through a
/// symlink: an existing entry (the image's symlink, in copy mode) is
/// removed and recreated as a regular file.
fn write_resolv_conf(write_root: &Path, image_root: &Path, dns_server: Ipv4Addr) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let etc = write_root.join(resolve_etc_dir(image_root)?);
    std::fs::create_dir_all(&etc)?;
    // create_dir_all follows symlinks; in copy mode the resolved path
    // contains no image symlink by construction, and in overlay mode
    // the upper starts empty, so `etc` here is a real directory.
    if std::fs::symlink_metadata(&etc)?.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{} is a symlink; refusing to write resolv.conf",
                etc.display()
            ),
        ));
    }
    let path = etc.join("resolv.conf");
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.is_dir() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{} is a directory; refusing to write resolv.conf",
                    path.display()
                ),
            ));
        }
        Ok(_) => std::fs::remove_file(&path)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)?;
    file.write_all(resolv_conf(dns_server).as_bytes())?;
    file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
    Ok(())
}

fn copy_tree(from: &Path, to: &Path) -> io::Result<()> {
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let (src, dst) = (entry.path(), to.join(entry.file_name()));
        let ty = entry.file_type()?;
        if ty.is_dir() {
            std::fs::create_dir(&dst)?;
            copy_tree(&src, &dst)?;
        } else if ty.is_symlink() {
            std::os::unix::fs::symlink(std::fs::read_link(&src)?, &dst)?;
        } else {
            copy_file_staged(&src, &dst)?;
        }
    }
    Ok(())
}

/// Copy one regular file so the destination path is never open for
/// writing: write to a temporary name in the same directory, close it,
/// then atomically rename it over the destination (fleetr-runtime#65).
///
/// Writing the destination directly (as `std::fs::copy` does) leaves it
/// open for writing for the whole copy, and `execve` of a file open for
/// writing anywhere fails with ETXTBSY. `O_CLOEXEC` on the destination
/// fd does not help: the fd is open in this process itself while
/// copying, and ETXTBSY depends on the file being open for writing
/// anywhere, not on fd inheritance (verified by probe, see the PR).
/// With staging, the only writable fd names the temp file; it is closed
/// before the rename, so by the time the destination exists nothing in
/// this process holds it open for writing. The temp fd is `O_CLOEXEC`
/// (std sets it on every `File`), so an unrelated child forked during
/// the copy drops its inherited copy at its own exec. The remaining
/// fork-to-exec window is documented on [`CLONE_LOCK`].
fn copy_file_staged(src: &Path, dst: &Path) -> io::Result<()> {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = dst.parent().unwrap_or_else(|| Path::new("."));
    let tmp = loop {
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let candidate = dir.join(format!(".fleetr-copy-{}-{n}", std::process::id()));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => break (candidate, file),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    };
    let (tmp_path, mut tmp_file) = tmp;
    let staged = (|| -> io::Result<()> {
        let mut from = std::fs::File::open(src)?;
        io::copy(&mut from, &mut tmp_file)?;
        tmp_file.set_permissions(std::fs::metadata(src)?.permissions())?;
        Ok(())
    })();
    // Close the writable fd before the rename: the destination must not
    // exist while anything here still holds its inode open for writing.
    drop(tmp_file);
    let result = staged.and_then(|()| std::fs::rename(&tmp_path, dst));
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    result
}

/// Child setup steps, reported back on failure.
const STEPS: [&str; 13] = [
    "wait for cgroup join",
    "setns into sibling netns",
    "stdio",
    "unshare cgroup ns",
    "sethostname",
    "make / private",
    "mount rootfs",
    "mkdir put_old",
    "mount /proc",
    "pivot_root",
    "execve",
    "chdir working dir",
    "bind mount",
];

fn decode_child_error(report: &[u8], state_dir: &Path, mode: RootfsMode) -> io::Error {
    if report.len() < 5 {
        return io::Error::other("container setup failed without a report");
    }
    let errno = i32::from_ne_bytes(report[1..5].try_into().expect("4 bytes"));
    let step = STEPS.get(report[0] as usize).copied().unwrap_or("?");
    let e = io::Error::from_raw_os_error(errno);
    // shortcut: no fallback for a masked parent /proc. The kernel refuses a
    // fresh proc mount (mnt_already_visible) when the parent proc has locked
    // submounts over files or non-empty directories; an rbind of the parent
    // proc would expose its PID namespace. Revisit if a safe fallback exists.
    let hint = if step == "mount /proc" && errno == libc::EPERM {
        " (hint: running in a non-init user namespace whose /proc has masked paths; \
         the kernel refuses a fresh proc mount there, run the agent with an unmasked /proc)"
            .to_string()
    } else if step == "mount rootfs" && mode == RootfsMode::Overlay {
        format!(
            " (hint: overlay mount with upper/work under state dir {} failed; \
             if that directory is on overlayfs or another restricted filesystem, \
             move the state dir to tmpfs or a regular volume)",
            state_dir.display()
        )
    } else {
        String::new()
    };
    io::Error::new(e.kind(), format!("container setup: {step}: {e}{hint}"))
}

struct ChildArgs {
    sync_r: i32,
    /// Parent-side pipe ends the child inherited; it closes them first so the
    /// parent sees EOF on its pipes when the child dies, and vice versa.
    close: [i32; 2],
    err_w: i32,
    /// Host path of the log FIFO the child opens `O_RDWR` as its
    /// stdout/stderr (fleetr-runtime#67; see log_capture module
    /// docs for why `O_RDWR`).
    log_fifo: CString,
    null: i32,
    hostname: Vec<u8>,
    overlay_opts: Option<CString>,
    merged: CString,
    put_old: CString,
    proc_dir: CString,
    working_dir: CString,
    /// `/proc/<sibling_pid>/ns/net` for `Network::Join`, else `None`.
    netns_path: Option<CString>,
    /// `(canonical host source, target in the merged rootfs,
    /// read_only)` per bind mount (fleetr-runtime#69), prepared by
    /// the parent so the child only issues the mount syscalls.
    mounts: Vec<(CString, CString, bool)>,
    exe: CString,
    argv: Vec<CString>,
    envp: Vec<CString>,
}

type ChildData = (
    ChildArgs,
    Vec<*const libc::c_char>,
    Vec<*const libc::c_char>,
);

/// Runs in the cloned child. Only raw syscalls on prepared data: no
/// allocation, no locks (the parent may be multi-threaded).
extern "C" fn child_main(data: *mut libc::c_void) -> libc::c_int {
    // SAFETY: `data` points to the ChildData that `start` passed to clone,
    // valid in this copied address space.
    let (a, argv, envp) = unsafe { &*(data as *const ChildData) };
    let fail = |step: u8| -> libc::c_int {
        // SAFETY: syscall boundary; errno location is thread-local and valid.
        let errno = unsafe { *libc::__errno_location() };
        let mut msg = [0u8; 5];
        msg[0] = step;
        msg[1..].copy_from_slice(&errno.to_ne_bytes());
        // SAFETY: syscall boundary; writes from a live stack buffer, then exits
        // without running Rust destructors or atexit handlers.
        unsafe {
            libc::write(a.err_w, msg.as_ptr().cast(), msg.len());
            libc::_exit(127)
        }
    };
    let empty = c"".as_ptr();
    // SAFETY: syscall boundary for all calls below. Every pointer comes from a
    // CString or buffer owned by `a`, alive for the duration of the call.
    unsafe {
        libc::close(a.close[0]);
        libc::close(a.close[1]);
        let mut b = [0u8; 1];
        if libc::read(a.sync_r, b.as_mut_ptr().cast(), 1) != 1 {
            return fail(0);
        }
        // Join: enter the sibling's netns early, before pivot_root, and
        // never reconfigure it (docs/networking.md, Boundaries).
        if let Some(netns) = &a.netns_path {
            let fd = libc::open(netns.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
            if fd < 0 || libc::setns(fd, libc::CLONE_NEWNET) != 0 {
                return fail(1);
            }
            libc::close(fd);
        }
        // stdout/stderr are the log FIFO, opened O_RDWR so the
        // container holds a read end of its own output pipe: if the
        // agent dies, writes buffer (then block) instead of raising
        // SIGPIPE, and the next agent resumes draining at adoption
        // (fleetr-runtime#67).
        let log_fd = libc::open(a.log_fifo.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
        if log_fd < 0
            || libc::dup2(a.null, 0) < 0
            || libc::dup2(log_fd, 1) < 0
            || libc::dup2(log_fd, 2) < 0
        {
            return fail(2);
        }
        if log_fd > 2 {
            libc::close(log_fd);
        }
        // After the cgroup join, so the container sees its own group as root.
        if libc::unshare(libc::CLONE_NEWCGROUP) != 0 {
            return fail(3);
        }
        if libc::sethostname(a.hostname.as_ptr().cast(), a.hostname.len()) != 0 {
            return fail(4);
        }
        // Nothing mounted below may propagate to the host.
        let root = c"/".as_ptr();
        if libc::mount(
            empty,
            root,
            empty,
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        ) != 0
        {
            return fail(5);
        }
        let rc = match &a.overlay_opts {
            Some(opts) => libc::mount(
                c"overlay".as_ptr(),
                a.merged.as_ptr(),
                c"overlay".as_ptr(),
                0,
                opts.as_ptr().cast(),
            ),
            // pivot_root needs a mount point; bind the copied tree onto itself.
            None => libc::mount(
                a.merged.as_ptr(),
                a.merged.as_ptr(),
                empty,
                libc::MS_BIND | libc::MS_REC,
                std::ptr::null(),
            ),
        };
        if rc != 0 {
            return fail(6);
        }
        for dir in [&a.put_old, &a.proc_dir] {
            if libc::mkdir(dir.as_ptr(), 0o755) != 0 && *libc::__errno_location() != libc::EEXIST {
                return fail(7);
            }
        }
        // Mount proc into the new root before pivoting: once the old root is
        // detached, the kernel refuses a fresh proc mount when the parent proc
        // has locked submounts (mount_too_revealing). Same order as runc.
        let flags = libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV;
        if libc::mount(
            c"proc".as_ptr(),
            a.proc_dir.as_ptr(),
            c"proc".as_ptr(),
            flags,
            std::ptr::null(),
        ) != 0
        {
            return fail(8);
        }
        // Bind mounts (fleetr-runtime#69), still in the host mount
        // namespace view so the source paths resolve on the host,
        // onto target directories the parent created in the merged
        // rootfs. Read-only is a second remount: a bind mount
        // ignores MS_RDONLY on the initial mount, so skipping the
        // remount would leave the directory writable.
        for (source, target, read_only) in &a.mounts {
            if libc::mount(
                source.as_ptr(),
                target.as_ptr(),
                empty,
                libc::MS_BIND,
                std::ptr::null(),
            ) != 0
            {
                return fail(12);
            }
            if *read_only {
                // Preserve the bind mount's current flags on the
                // remount: in a user namespace the source mount's
                // nosuid/nodev/noexec are locked, and a remount that
                // drops them is refused with EPERM (observed on the
                // dev VM, where /tmp and /home are nosuid,nodev).
                // statvfs f_flag and the MS_* flags share values for
                // the bits preserved here.
                let mut st: libc::statvfs = std::mem::zeroed();
                if libc::statvfs(target.as_ptr(), &mut st) != 0 {
                    return fail(12);
                }
                let preserve = st.f_flag
                    & (libc::MS_NOSUID
                        | libc::MS_NODEV
                        | libc::MS_NOEXEC
                        | libc::MS_SYNCHRONOUS
                        | libc::MS_MANDLOCK
                        | libc::MS_NOATIME
                        | libc::MS_NODIRATIME
                        | libc::MS_RELATIME);
                if libc::mount(
                    empty,
                    target.as_ptr(),
                    empty,
                    libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | preserve,
                    std::ptr::null(),
                ) != 0
                {
                    return fail(12);
                }
            }
        }
        if libc::syscall(libc::SYS_pivot_root, a.merged.as_ptr(), a.put_old.as_ptr()) != 0
            || libc::chdir(root) != 0
            || libc::umount2(c"/.fleetr-old".as_ptr(), libc::MNT_DETACH) != 0
            || libc::rmdir(c"/.fleetr-old".as_ptr()) != 0
        {
            return fail(9);
        }
        // The image config's WorkingDir, resolved inside the new root.
        if libc::chdir(a.working_dir.as_ptr()) != 0 {
            return fail(11);
        }
        libc::execve(a.exe.as_ptr(), argv.as_ptr(), envp.as_ptr());
        fail(10)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The numbers passed to `fail(..)` in `child_main` must name the step that
    /// actually failed: proc is mounted (7) before pivot_root (8).
    #[test]
    fn child_error_steps_match_setup_order() {
        let msg = |step: u8| {
            let mut r = [0u8; 5];
            r[0] = step;
            r[1..].copy_from_slice(&libc::EPERM.to_ne_bytes());
            decode_child_error(&r, Path::new("/state"), RootfsMode::Overlay).to_string()
        };
        assert!(msg(1).contains("setns"), "{}", msg(1));
        assert!(msg(8).contains("mount /proc"), "{}", msg(8));
        assert!(msg(9).contains("pivot_root"), "{}", msg(9));
        assert!(msg(10).contains("execve"), "{}", msg(10));
        let pos = |n: &str| STEPS.iter().position(|s| *s == n).unwrap();
        assert!(pos("mount /proc") < pos("pivot_root"));
    }

    /// fleetr-runtime#63: with `close_range` forced off (the
    /// pre-5.9 kernel path), an inherited fd must not survive into
    /// the exec'd command, while stdio and the report pipe on fd 3
    /// keep working. Runs both fallbacks: the `/proc/self/fd`
    /// sweep and, with a bogus proc path, the bounded close loop.
    /// The old code ignored the `close_range` result, so fd 9
    /// stayed open and the shell exited 9.
    #[test]
    fn fd_close_fallback_closes_inherited_fds_and_keeps_report_pipe() {
        for proc_dir in [&b"/proc/self/fd\0"[..], &b"/nonexistent/fd\0"[..]] {
            let mut report = [0i32; 2];
            // SAFETY: syscall boundary; `report` is a live array.
            assert_eq!(unsafe { libc::pipe(report.as_mut_ptr()) }, 0);
            // SAFETY: syscall boundary; static NUL-terminated path.
            let extra =
                unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
            assert!(extra >= 0);
            // SAFETY: fork in a test; the child only makes raw
            // syscalls and execs or _exits, never returning into
            // the test harness.
            let pid = unsafe { libc::fork() };
            assert!(pid >= 0);
            if pid == 0 {
                // SAFETY: syscall boundary in the forked child.
                unsafe {
                    libc::dup2(report[1], 3);
                    libc::fcntl(3, libc::F_SETFD, libc::FD_CLOEXEC);
                    libc::dup2(extra, 9);
                    close_fds_above_report_in(false, proc_dir);
                    // Report through fd 3 before exec closes it
                    // (FD_CLOEXEC): K only if 0,1,2,3 are open
                    // and the inherited fd 9 is already closed.
                    let ok = [0, 1, 2, 3]
                        .iter()
                        .all(|&fd| libc::fcntl(fd, libc::F_GETFD) >= 0)
                        && libc::fcntl(9, libc::F_GETFD) < 0;
                    let byte = if ok { b'K' } else { b'F' };
                    libc::write(3, [byte].as_ptr().cast(), 1);
                    // Exit 9 if fd 9 leaked into the command.
                    let script = c"(true >&9) 2>/dev/null; \
                        if [ $? -eq 0 ]; then exit 9; fi; exit 0";
                    let argv: [*const libc::c_char; 4] = [
                        c"sh".as_ptr(),
                        c"-c".as_ptr(),
                        script.as_ptr(),
                        std::ptr::null(),
                    ];
                    let envp: [*const libc::c_char; 1] = [std::ptr::null()];
                    libc::execve(c"/bin/sh".as_ptr(), argv.as_ptr(), envp.as_ptr());
                    libc::_exit(127);
                }
            }
            // SAFETY: syscall boundary; fds owned by this test.
            unsafe {
                libc::close(report[1]);
                libc::close(extra);
            }
            let mut byte = [0u8; 1];
            // SAFETY: syscall boundary; `byte` is a live buffer.
            let n = unsafe { libc::read(report[0], byte.as_mut_ptr().cast(), 1) };
            // SAFETY: syscall boundary; fd owned by this test.
            unsafe { libc::close(report[0]) };
            let mut status = 0;
            // SAFETY: syscall boundary; `status` is a valid
            // out-parameter and `pid` our child.
            assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
            assert_eq!(n, 1, "no report byte for proc_dir {proc_dir:?}");
            assert_eq!(byte[0], b'K', "stdio/report broken for {proc_dir:?}");
            assert!(
                libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
                "inherited fd 9 leaked into exec'd command for {proc_dir:?}: \
                 status {status}"
            );
        }
    }

    /// fleetr-runtime#11: a state dir on overlayfs must select copy mode
    /// even when the kernel lists overlay; a regular filesystem with a
    /// working probe keeps overlay; a failed probe falls back to copy.
    #[test]
    fn rootfs_mode_falls_back_to_copy_on_overlayfs_state_dir() {
        // Regular filesystem (e.g. ext4 magic), probe works: overlay.
        assert_eq!(
            choose_rootfs_mode(true, Some(0xEF53), true),
            RootfsMode::Overlay
        );
        // State dir on overlayfs: copy, whatever the probe would say.
        assert_eq!(
            choose_rootfs_mode(true, Some(OVERLAYFS_MAGIC), true),
            RootfsMode::Copy
        );
        assert_eq!(
            choose_rootfs_mode(true, Some(OVERLAYFS_MAGIC), false),
            RootfsMode::Copy
        );
        // Probe mount refused (restricted container): copy.
        assert_eq!(
            choose_rootfs_mode(true, Some(0xEF53), false),
            RootfsMode::Copy
        );
        // Unknown fs type is decided by the probe alone.
        assert_eq!(choose_rootfs_mode(true, None, true), RootfsMode::Overlay);
        assert_eq!(choose_rootfs_mode(true, None, false), RootfsMode::Copy);
        // Kernel without overlay: copy.
        assert_eq!(
            choose_rootfs_mode(false, Some(0xEF53), true),
            RootfsMode::Copy
        );
    }

    /// The overlay probe must not leak its directory: when the mount
    /// attempt gets far enough for the kernel to create `work/work`
    /// (mode 000) but then fails, plain `remove_dir_all` cannot traverse
    /// it without DAC override and the probe dir stays in the state dir
    /// forever. The state dir is created under the current directory
    /// (the crate checkout under `cargo test`), not the temp dir: on
    /// tmpfs the probe mount succeeds and there is nothing to leak,
    /// while on the checkout's filesystem the mount is refused after
    /// `work/work` exists, which is the leaking case.
    #[test]
    fn runtime_new_leaves_no_overlay_probe_dir() {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let state_dir = std::env::current_dir()
            .unwrap()
            .join(format!(".fleetr-probe-test-{}-{n}", std::process::id()));
        if std::fs::create_dir_all(&state_dir).is_err() {
            return; // Read-only checkout: nothing this test can prove.
        }
        let runtime = Runtime::new(&state_dir).unwrap();
        drop(runtime);
        let leftovers: Vec<_> = std::fs::read_dir(&state_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".overlay-probe-"))
            .collect();
        // Clean up even on failure so a leaking run does not poison the
        // checkout; chmod first because the leak is mode 000.
        fn force_remove(path: &Path) {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
            if let Ok(entries) = std::fs::read_dir(path) {
                for entry in entries.flatten() {
                    force_remove(&entry.path());
                }
            }
            let _ = std::fs::remove_dir_all(path);
        }
        force_remove(&state_dir);
        assert!(leftovers.is_empty(), "probe dirs leaked: {leftovers:?}");
    }

    #[test]
    fn parse_proc_stat_handles_comm_with_spaces_and_parens() {
        // Fields after comm: state (3), fields 4..=21, then starttime (22).
        let tail = "S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 424242 99";
        assert_eq!(
            parse_proc_stat(&format!("123 (w) {tail}")),
            Some(('S', 424242))
        );
        assert_eq!(
            parse_proc_stat(&format!("123 (my (odd) proc) {tail}")),
            Some(('S', 424242))
        );
        assert_eq!(parse_proc_stat("123 (w) S 1 2"), None);
        assert_eq!(parse_proc_stat("garbage"), None);
        // Our own identity is readable and stable.
        let pid = std::process::id() as i32;
        let (_, t) = proc_identity(pid).unwrap();
        assert!(identity_alive(pid, t));
        assert!(!identity_alive(pid, t + 1), "recycled pid must not match");
    }

    fn resolv_test_dir(name: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "fleetr-runtime-resolv-{name}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// fleetr-runtime#65: while a copy is in progress, exec'ing the
    /// destination from an unrelated child (`std::process::Command`,
    /// the fork outside this crate) must never fail with ETXTBSY --
    /// the destination either does not exist yet or is complete.
    /// The old `std::fs::copy` code created the destination up front
    /// and held it open for writing (and not yet executable) for the
    /// whole copy, so exec attempts during the copy failed. The file
    /// is large so the old code's copy window is wide enough to poll.
    #[test]
    fn copy_staging_never_exposes_destination_during_copy() {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;
        // Under the package dir, not temp_dir: the file is large and
        // temp_dir may be a small tmpfs.
        let base = std::env::current_dir()
            .unwrap()
            .join(format!(".fleetr-copy-stage-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let src_dir = base.join("src");
        let dst_dir = base.join("dst");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&dst_dir).unwrap();
        let src = src_dir.join("prog");
        {
            let mut f = std::fs::File::create(&src).unwrap();
            f.write_all(b"#!/bin/sh\nexit 0\n").unwrap();
            let chunk = [0u8; 1 << 20];
            for _ in 0..256 {
                f.write_all(&chunk).unwrap();
            }
        }
        std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o755)).unwrap();
        let dst = dst_dir.join("prog");
        let copier = {
            let (src_dir, dst_dir) = (src_dir.clone(), dst_dir.clone());
            std::thread::spawn(move || copy_tree(&src_dir, &dst_dir))
        };
        // On the staged code the destination appears only at the final
        // rename, so this loop may observe it zero times; on the old
        // code it existed for the whole copy and every exec failed.
        while !copier.is_finished() {
            if dst.exists() {
                match std::process::Command::new(&dst).status() {
                    Ok(status) => assert!(status.success(), "exec during copy: {status}"),
                    Err(e) => panic!(
                        "exec of destination during copy failed: {e} \
                         (raw_os_error={:?}); destination must not be \
                         exposed before it is complete",
                        e.raw_os_error()
                    ),
                }
            }
        }
        copier.join().unwrap().unwrap();
        // The destination is complete and executable, with no staged
        // temp file left behind.
        assert_eq!(
            std::fs::metadata(&dst).unwrap().len(),
            std::fs::metadata(&src).unwrap().len()
        );
        assert_eq!(
            std::fs::metadata(&dst).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert!(std::process::Command::new(&dst).status().unwrap().success());
        let leftovers: Vec<_> = std::fs::read_dir(&dst_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(leftovers, [std::ffi::OsString::from("prog")]);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn resolv_conf_written_into_overlay_upper_shadowing_image_symlink() {
        let image = resolv_test_dir("image");
        let upper = resolv_test_dir("upper");
        std::fs::create_dir_all(image.join("etc")).unwrap();
        // The image's resolv.conf is a symlink to a host path: the
        // injection must land as a regular file in the upper, and the
        // symlink target must not be touched.
        let host_file = image.join("host-resolv.conf");
        std::fs::write(&host_file, "nameserver 192.0.2.53\n").unwrap();
        std::os::unix::fs::symlink(&host_file, image.join("etc/resolv.conf")).unwrap();
        let dns: Ipv4Addr = "10.244.0.1".parse().unwrap();
        write_resolv_conf(&upper, &image, dns).unwrap();
        let written = upper.join("etc/resolv.conf");
        assert!(
            !std::fs::symlink_metadata(&written)
                .unwrap()
                .file_type()
                .is_symlink(),
            "upper resolv.conf must be a regular file"
        );
        assert_eq!(std::fs::read_to_string(&written).unwrap(), resolv_conf(dns));
        assert_eq!(
            std::fs::read_to_string(&host_file).unwrap(),
            "nameserver 192.0.2.53\n",
            "the image symlink target must not be written through"
        );
        // A second start rewrites it (slice change): no stale nameserver.
        let dns2: Ipv4Addr = "10.244.1.1".parse().unwrap();
        write_resolv_conf(&upper, &image, dns2).unwrap();
        assert_eq!(
            std::fs::read_to_string(&written).unwrap(),
            resolv_conf(dns2)
        );
        let _ = std::fs::remove_dir_all(&image);
        let _ = std::fs::remove_dir_all(&upper);
    }

    #[test]
    fn resolv_conf_follows_etc_symlink_inside_rootfs_and_refuses_escape() {
        let image = resolv_test_dir("etc-link");
        let upper = resolv_test_dir("etc-link-upper");
        std::fs::create_dir_all(image.join("usr/etc")).unwrap();
        std::os::unix::fs::symlink("usr/etc", image.join("etc")).unwrap();
        let dns: Ipv4Addr = "10.244.0.1".parse().unwrap();
        write_resolv_conf(&upper, &image, dns).unwrap();
        // Written at the link's in-rootfs target, not by shadowing /etc
        // with a directory that would hide the rest of usr/etc.
        assert_eq!(
            std::fs::read_to_string(upper.join("usr/etc/resolv.conf")).unwrap(),
            resolv_conf(dns)
        );
        assert!(!upper.join("etc").exists());
        // An /etc symlink escaping the rootfs fails visibly and writes
        // nothing outside.
        let image2 = resolv_test_dir("etc-escape");
        let upper2 = resolv_test_dir("etc-escape-upper");
        std::os::unix::fs::symlink("../../etc", image2.join("etc")).unwrap();
        let err = write_resolv_conf(&upper2, &image2, dns).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
        assert!(std::fs::read_dir(&upper2).unwrap().next().is_none());
        // Absolute targets are container-absolute, not host-absolute.
        let image3 = resolv_test_dir("etc-abs");
        let upper3 = resolv_test_dir("etc-abs-upper");
        std::fs::create_dir_all(image3.join("conf")).unwrap();
        std::os::unix::fs::symlink("/conf", image3.join("etc")).unwrap();
        write_resolv_conf(&upper3, &image3, dns).unwrap();
        assert_eq!(
            std::fs::read_to_string(upper3.join("conf/resolv.conf")).unwrap(),
            resolv_conf(dns)
        );
        for dir in [&image, &upper, &image2, &upper2, &image3, &upper3] {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn resolv_conf_copy_mode_replaces_symlink_and_creates_missing_etc() {
        let merged = resolv_test_dir("copy");
        std::fs::create_dir_all(merged.join("etc")).unwrap();
        let outside = resolv_test_dir("copy-outside");
        let target = outside.join("resolv.conf");
        std::fs::write(&target, "nameserver 192.0.2.53\n").unwrap();
        std::os::unix::fs::symlink(&target, merged.join("etc/resolv.conf")).unwrap();
        let dns: Ipv4Addr = "10.244.0.1".parse().unwrap();
        write_resolv_conf(&merged, &merged, dns).unwrap();
        assert!(!std::fs::symlink_metadata(merged.join("etc/resolv.conf"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(
            std::fs::read_to_string(merged.join("etc/resolv.conf")).unwrap(),
            resolv_conf(dns)
        );
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "nameserver 192.0.2.53\n"
        );
        // No /etc at all in the image: created in the writable root.
        let bare = resolv_test_dir("bare");
        write_resolv_conf(&bare, &bare, dns).unwrap();
        assert_eq!(
            std::fs::read_to_string(bare.join("etc/resolv.conf")).unwrap(),
            resolv_conf(dns)
        );
        for dir in [&merged, &outside, &bare] {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// fleetr-runtime#69: mount targets are created in the writable
    /// root, image symlinks resolve inside the rootfs, and a symlink
    /// escaping it (or a target that is a file) fails before clone
    /// instead of mounting onto a host path.
    #[test]
    fn mount_targets_created_in_writable_root_and_symlink_escape_refused() {
        let image = resolv_test_dir("mount-image");
        let upper = resolv_test_dir("mount-upper");
        let merged = resolv_test_dir("mount-merged");
        let source = resolv_test_dir("mount-source");
        let mount = |target: &str| Mount {
            source: source.clone(),
            target: PathBuf::from(target),
            read_only: true,
        };
        // Missing nested target: created in the upper, reported in
        // the merged view, source canonicalized.
        let prepared =
            prepare_mount_targets(&upper, &image, &merged, &[mount("/etc/ssl/fleetr")]).unwrap();
        assert!(upper.join("etc/ssl/fleetr").is_dir());
        assert_eq!(prepared[0].0, source.canonicalize().unwrap());
        assert_eq!(prepared[0].1, merged.join("etc/ssl/fleetr"));
        assert!(prepared[0].2);
        // An in-rootfs symlink lands the mount at its destination.
        std::fs::create_dir_all(image.join("usr/certs")).unwrap();
        std::os::unix::fs::symlink("usr/certs", image.join("certs")).unwrap();
        let prepared = prepare_mount_targets(&upper, &image, &merged, &[mount("/certs")]).unwrap();
        assert_eq!(prepared[0].1, merged.join("usr/certs"));
        // An escaping symlink and a file target are refused.
        std::os::unix::fs::symlink("../../etc", image.join("escape")).unwrap();
        let err = prepare_mount_targets(&upper, &image, &merged, &[mount("/escape")]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
        std::fs::write(image.join("afile"), "x").unwrap();
        let err = prepare_mount_targets(&upper, &image, &merged, &[mount("/afile")]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
        for dir in [&image, &upper, &merged, &source] {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    fn sample_record(pid: i32, start_time: u64) -> Record {
        Record {
            pid,
            start_time,
            pod_ip: None,
            spec: Spec {
                rootfs: PathBuf::from("/images/app"),
                args: vec!["/w".into(), "sleep".into()],
                env: [("GREETING".to_string(), "hi".to_string())].into(),
                working_dir: PathBuf::from("/app"),
                limits: Limits {
                    cpu_millis: 500,
                    memory_bytes: 64 << 20,
                    pids_max: 16,
                },
                network: Network::Host,
                pod: None,
                container: None,
                dns_server: None,
                mounts: Vec::new(),
            },
        }
    }

    #[test]
    fn record_round_trips_and_corrupt_records_are_rejected() {
        let record = sample_record(4321, 98765);
        let decoded = decode_record(&encode_record(&record)).unwrap();
        assert_eq!(decoded.pid, 4321);
        assert_eq!(decoded.start_time, 98765);
        assert_eq!(decoded.spec, record.spec);
        // A record written before working_dir existed decodes as `/` (empty).
        let old = decode_record(
            br#"{"pid":5,"start_time":1,"spec":{"rootfs":"/r","args":["/w"],"env":{}}}"#,
        )
        .unwrap();
        assert_eq!(old.spec.working_dir, PathBuf::new());
        // Pre-networking records are legacy host-network containers:
        // no grouping fields, no Pod IP.
        assert_eq!(old.spec.network, Network::Host);
        assert_eq!(old.spec.pod, None);
        assert_eq!(old.pod_ip, None);
        // A networking record round-trips its mode and grouping fields.
        let mut net = sample_record(4322, 98766);
        net.pod_ip = Some("10.244.3.2".parse().unwrap());
        net.spec.pod = Some("web-abc".into());
        net.spec.container = Some("main".into());
        net.spec.network = Network::New {
            ip: "10.244.3.2".parse().unwrap(),
            gateway: "10.244.3.1".parse().unwrap(),
            prefix_len: 24,
            mtu: 1500,
        };
        net.spec.dns_server = Some("10.244.3.1".parse().unwrap());
        let decoded = decode_record(&encode_record(&net)).unwrap();
        assert_eq!(decoded.spec, net.spec);
        assert_eq!(decoded.pod_ip, net.pod_ip);
        let mut join = net.clone();
        join.spec.network = Network::Join {
            sibling_id: "web-abc.main".into(),
        };
        let decoded = decode_record(&encode_record(&join)).unwrap();
        assert_eq!(decoded.spec.network, join.spec.network);
        // A non-/24 slice prefix round-trips (eth0 must get the slice
        // mask, fleetr-runtime#29).
        let mut sliced = sample_record(4323, 98767);
        sliced.pod_ip = Some("10.244.3.130".parse().unwrap());
        sliced.spec.network = Network::New {
            ip: "10.244.3.130".parse().unwrap(),
            gateway: "10.244.3.129".parse().unwrap(),
            prefix_len: 25,
            mtu: 1500,
        };
        let decoded = decode_record(&encode_record(&sliced)).unwrap();
        assert_eq!(decoded.spec, sliced.spec);
        // A #28-era record without prefix_len decodes as the /24 slice
        // that design hardcoded.
        let legacy = decode_record(
            br#"{"pid":5,"start_time":1,"pod":"web","container":"main","pod_ip":"10.244.3.2","spec":{"rootfs":"/r","args":["/w"],"env":{},"network":{"mode":"new","ip":"10.244.3.2","gateway":"10.244.3.1","mtu":1500}}}"#,
        )
        .unwrap();
        assert_eq!(
            legacy.spec.network,
            Network::New {
                ip: "10.244.3.2".parse().unwrap(),
                gateway: "10.244.3.1".parse().unwrap(),
                prefix_len: 24,
                mtu: 1500,
            }
        );
        assert_eq!(legacy.pod_ip, Some("10.244.3.2".parse().unwrap()));
        assert_eq!(legacy.spec.dns_server, None);
        // Pre-mount records decode with no mounts; a mount
        // round-trips source, target and read_only exactly.
        assert_eq!(old.spec.mounts, Vec::new());
        let mut mounted = sample_record(4324, 98768);
        mounted.spec.mounts = vec![Mount {
            source: PathBuf::from("/var/lib/fleetr/certs/web"),
            target: PathBuf::from("/etc/ssl/fleetr"),
            read_only: true,
        }];
        let decoded = decode_record(&encode_record(&mounted)).unwrap();
        assert_eq!(decoded.spec, mounted.spec);
        // Corrupt network fields are rejected, never guessed.
        for corrupt in [
            &br#"{"pid":5,"start_time":1,"pod_ip":"999.1.1.1","spec":{"rootfs":"/r","args":["/w"],"env":{}}}"#[..],
            br#"{"pid":5,"start_time":1,"spec":{"rootfs":"/r","args":["/w"],"env":{},"network":{"mode":"sideways"}}}"#,
            br#"{"pid":5,"start_time":1,"spec":{"rootfs":"/r","args":["/w"],"env":{},"network":{"mode":"new","ip":"10.0.0.2","gateway":"10.0.0.1","mtu":0}}}"#,
            // Mode/pod_ip disagreement: the record is the IPAM's
            // allocated set, so each of these must fail, not guess.
            br#"{"pid":5,"start_time":1,"pod_ip":"10.244.3.2","spec":{"rootfs":"/r","args":["/w"],"env":{},"network":{"mode":"host"}}}"#,
            br#"{"pid":5,"start_time":1,"spec":{"rootfs":"/r","args":["/w"],"env":{},"network":{"mode":"new","ip":"10.244.3.2","gateway":"10.244.3.1","prefix_len":24,"mtu":1500}}}"#,
            br#"{"pid":5,"start_time":1,"pod_ip":"10.244.3.9","spec":{"rootfs":"/r","args":["/w"],"env":{},"network":{"mode":"new","ip":"10.244.3.2","gateway":"10.244.3.1","prefix_len":24,"mtu":1500}}}"#,
            br#"{"pid":5,"start_time":1,"spec":{"rootfs":"/r","args":["/w"],"env":{},"network":{"mode":"join","sibling_id":"web.main"}}}"#,
            br#"{"pid":5,"start_time":1,"pod_ip":"10.244.3.2","spec":{"rootfs":"/r","args":["/w"],"env":{},"network":{"mode":"new","ip":"10.244.3.2","gateway":"10.244.3.1","prefix_len":31,"mtu":1500}}}"#,
            br#"{"pid":5,"start_time":1,"pod_ip":"10.244.3.130","spec":{"rootfs":"/r","args":["/w"],"env":{},"network":{"mode":"new","ip":"10.244.3.130","gateway":"10.244.3.1","prefix_len":25,"mtu":1500}}}"#,
            // dns_server on a host-network record contradicts
            // hostNetwork keeping the host resolver (fleetr#122).
            br#"{"pid":5,"start_time":1,"spec":{"rootfs":"/r","args":["/w"],"env":{},"network":{"mode":"host"},"dns_server":"10.244.3.1"}}"#,
            // Corrupt mounts are rejected, never guessed or dropped:
            // a relative target, a missing read_only, a duplicate.
            br#"{"pid":5,"start_time":1,"spec":{"rootfs":"/r","args":["/w"],"env":{},"mounts":[{"source":"/c","target":"certs","read_only":true}]}}"#,
            br#"{"pid":5,"start_time":1,"spec":{"rootfs":"/r","args":["/w"],"env":{},"mounts":[{"source":"/c","target":"/certs"}]}}"#,
            br#"{"pid":5,"start_time":1,"spec":{"rootfs":"/r","args":["/w"],"env":{},"mounts":[{"source":"/c","target":"/certs","read_only":true},{"source":"/d","target":"/certs","read_only":true}]}}"#,
        ] {
            assert_eq!(
                decode_record(corrupt).map(|_| ()).unwrap_err().kind(),
                io::ErrorKind::InvalidData,
                "{}",
                String::from_utf8_lossy(corrupt)
            );
        }
        for corrupt in [
            &b"not json"[..],
            br#"{"pid":0,"start_time":1,"spec":{"rootfs":"/r","args":["/w"],"env":{}}}"#,
            br#"{"pid":5,"start_time":0,"spec":{"rootfs":"/r","args":["/w"],"env":{}}}"#,
            br#"{"pid":5,"start_time":1,"spec":{"rootfs":"/r","args":[],"env":{}}}"#,
            br#"{"pid":5,"start_time":1}"#,
        ] {
            assert_eq!(
                decode_record(corrupt).map(|_| ()).unwrap_err().kind(),
                io::ErrorKind::InvalidData,
                "{}",
                String::from_utf8_lossy(corrupt)
            );
        }
    }

    fn adoption_state_dir(name: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "fleetr-runtime-12-{name}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn plant_record(state_dir: &Path, id: &str, record: &Record) {
        let dir = state_dir.join(id);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("log"), "hello\n").unwrap();
        write_record(&dir, record).unwrap();
    }

    /// fleetr-runtime#12: dead and pid-recycled records are adopted as
    /// exited and never signalled (the recycled pid here is this test
    /// process itself, so a signalling bug kills the test), a corrupt
    /// record is skipped without blocking the others and left in place.
    #[test]
    fn adoption_skips_corrupt_and_never_signals_recycled_pid() {
        let state_dir = adoption_state_dir("adopt");
        let own_pid = std::process::id() as i32;
        let (_, own_start) = proc_identity(own_pid).unwrap();
        plant_record(
            &state_dir,
            "recycled",
            &sample_record(own_pid, own_start + 1),
        );
        plant_record(&state_dir, "dead", &sample_record(i32::MAX - 1, 12345));
        let corrupt_dir = state_dir.join("corrupt");
        std::fs::create_dir_all(&corrupt_dir).unwrap();
        std::fs::write(corrupt_dir.join(RECORD_FILE), "not json").unwrap();

        let mut rt = Runtime::new(&state_dir).unwrap();
        let listed: Vec<_> = rt.list().into_iter().map(|i| (i.id, i.state)).collect();
        assert_eq!(
            listed,
            vec![
                ("dead".to_string(), State::Exited(-1)),
                ("recycled".to_string(), State::Exited(-1)),
            ]
        );
        assert_eq!(
            std::fs::read_to_string(rt.log_path("recycled").unwrap()).unwrap(),
            "hello\n"
        );
        assert_eq!(rt.spec("dead").unwrap().args, vec!["/w", "sleep"]);
        // Stopping the recycled record must not signal this process.
        rt.stop("recycled", Duration::ZERO).unwrap();
        rt.stop("dead", Duration::ZERO).unwrap();
        assert!(rt.list().is_empty());
        assert!(!state_dir.join("recycled").exists());
        // The corrupt record was left in place, and start refuses to
        // delete a leftover it cannot prove dead.
        assert!(corrupt_dir.join(RECORD_FILE).exists());
        let spec = sample_record(2, 1).spec;
        let err = rt.start("corrupt", &spec).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(corrupt_dir.join(RECORD_FILE).exists());
        drop(rt);
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    /// fleetr-runtime#67: adoption resumes log capture from the
    /// FIFO a previous agent left: output buffered in the pipe
    /// while no agent was reading is drained after the undrained
    /// log file contents, exactly once. The planted record is dead
    /// and the test holds the FIFO writer itself, standing in for
    /// the container that kept writing across the agent's death.
    #[test]
    fn adoption_resumes_log_capture_from_fifo() {
        use std::io::Write;
        let state_dir = adoption_state_dir("adopt-log");
        plant_record(&state_dir, "dead", &sample_record(i32::MAX - 1, 12345));
        let fifo = state_dir.join("dead").join(LOG_FIFO_FILE);
        let read_end = open_fifo_read_end(&fifo).unwrap();
        drop(read_end);
        let mut writer = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&fifo)
            .unwrap();
        writer.write_all(b"buffered\n").unwrap();

        let mut rt = Runtime::new(&state_dir).unwrap();
        assert_eq!(
            rt.take_log_output("dead").unwrap(),
            b"hello\nbuffered\n",
            "undrained file contents, then FIFO-buffered output"
        );
        assert!(rt.take_log_output("dead").unwrap().is_empty());
        drop(writer);
        rt.stop("dead", Duration::ZERO).unwrap();
        assert!(!state_dir.join("dead").exists());
        drop(rt);
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    /// fleetr-runtime#12: `start` refuses to reuse the id of a recorded
    /// container that is still running, instead of deleting its state dir.
    /// The record is planted after construction (so it was not adopted)
    /// and points at this test process with its true identity.
    #[test]
    fn start_refuses_id_of_still_running_recorded_container() {
        let state_dir = adoption_state_dir("live-leftover");
        let mut rt = Runtime::new(&state_dir).unwrap();
        let own_pid = std::process::id() as i32;
        let (_, own_start) = proc_identity(own_pid).unwrap();
        plant_record(&state_dir, "live", &sample_record(own_pid, own_start));
        let spec = sample_record(2, 1).spec;
        let err = rt.start("live", &spec).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists, "{err}");
        assert!(state_dir.join("live").join(RECORD_FILE).exists());
        drop(rt);
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    /// docs/networking.md overlap rule: the slice must not overlap a
    /// host address or non-default main-table route, except fleetr0's
    /// own (the slice itself) and the default route.
    #[test]
    fn slice_overlap_ignores_bridge_and_default_route() {
        let slice = Ipv4Net::new("10.244.3.0".parse().unwrap(), 24).unwrap();
        let addr = |ifindex: u32, ip: &str, prefix_len: u8| netlink::AddrInfo {
            ifindex,
            addr: ip.parse().unwrap(),
            prefix_len,
        };
        let route = |dst: &str, prefix_len: u8, oif: Option<u32>, table: u8| netlink::RouteInfo {
            dst: dst.parse().unwrap(),
            prefix_len,
            oif,
            gateway: None,
            table,
            protocol: 0,
        };
        // Clean host: LAN address, default route, local-table entry.
        assert_eq!(
            slice_overlap(
                slice,
                Some(7),
                &[addr(2, "192.168.1.10", 24), addr(7, "10.244.3.1", 24)],
                &[
                    route("0.0.0.0", 0, Some(2), 254),
                    route("10.244.3.0", 24, Some(7), 254),
                    route("10.244.3.1", 32, Some(7), 255),
                ],
            ),
            None
        );
        // Host address inside the slice (no bridge yet).
        assert!(slice_overlap(slice, None, &[addr(2, "10.244.3.10", 24)], &[]).is_some());
        // A wider host route covering the slice.
        assert!(slice_overlap(
            slice,
            Some(7),
            &[],
            &[route("10.244.0.0", 16, Some(2), 254)]
        )
        .is_some());
        // An unrelated route does not block.
        assert_eq!(
            slice_overlap(slice, None, &[], &[route("192.168.0.0", 16, Some(2), 254)]),
            None
        );
    }

    #[test]
    fn node_route_plan_installs_withdraws_and_refuses() {
        let pod_cidr: Ipv4Net = "10.244.0.0/16".parse().unwrap();
        let connected: Vec<Ipv4Net> = vec!["192.168.1.0/24".parse().unwrap()];
        let route = |dst: &str, gw: Option<&str>, protocol: u8| netlink::RouteInfo {
            dst: dst.parse().unwrap(),
            prefix_len: 24,
            oif: Some(2),
            gateway: gw.map(|g| g.parse().unwrap()),
            table: 254,
            protocol,
        };
        let desired: BTreeMap<Ipv4Net, Ipv4Addr> = [
            (
                "10.244.1.0/24".parse().unwrap(),
                "192.168.1.11".parse().unwrap(),
            ),
            (
                "10.244.2.0/24".parse().unwrap(),
                "192.168.1.12".parse().unwrap(),
            ),
        ]
        .into_iter()
        .collect();
        // Join: both missing -> install both, no warnings.
        let plan = node_route_plan(&[], &desired, pod_cidr, &connected, &BTreeSet::new());
        assert_eq!(plan.install.len(), 2, "{plan:?}");
        assert!(
            plan.withdraw.is_empty() && plan.warnings.is_empty(),
            "{plan:?}"
        );
        // Converged: exact fleetr routes -> no-op (restart idempotence).
        let current = vec![
            route("10.244.1.0", Some("192.168.1.11"), NODE_ROUTE_PROTOCOL),
            route("10.244.2.0", Some("192.168.1.12"), NODE_ROUTE_PROTOCOL),
        ];
        assert_eq!(
            node_route_plan(&current, &desired, pod_cidr, &connected, &BTreeSet::new()),
            NodeRoutePlan::default()
        );
        // Address change: replace the one next hop.
        let mut moved = desired.clone();
        moved.insert(
            "10.244.1.0/24".parse().unwrap(),
            "192.168.1.21".parse().unwrap(),
        );
        let plan = node_route_plan(&current, &moved, pod_cidr, &connected, &BTreeSet::new());
        assert_eq!(
            plan.install,
            vec![(
                "10.244.1.0/24".parse().unwrap(),
                "192.168.1.21".parse().unwrap()
            )]
        );
        assert!(plan.withdraw.is_empty(), "{plan:?}");
        // Node deleted: its fleetr route is withdrawn; an operator route
        // and a fleetr route outside the Pod CIDR are never touched.
        let current = vec![
            route("10.244.1.0", Some("192.168.1.11"), NODE_ROUTE_PROTOCOL),
            route("10.244.9.0", Some("192.168.1.19"), 4),
            route("10.99.0.0", Some("192.168.1.19"), NODE_ROUTE_PROTOCOL),
        ];
        let plan = node_route_plan(
            &current,
            &BTreeMap::new(),
            pod_cidr,
            &connected,
            &BTreeSet::new(),
        );
        assert_eq!(
            plan.withdraw,
            vec![(
                "10.244.1.0/24".parse().unwrap(),
                "192.168.1.11".parse().unwrap()
            )]
        );
        // A kept slice (duplicate claim) is not withdrawn either.
        let keep: BTreeSet<Ipv4Net> = ["10.244.1.0/24".parse().unwrap()].into_iter().collect();
        let plan = node_route_plan(&current, &BTreeMap::new(), pod_cidr, &connected, &keep);
        assert!(plan.withdraw.is_empty(), "{plan:?}");
        // Off-link peer: no install, warning names the requirement, and an
        // existing fleetr route for the slice is kept, not withdrawn.
        let off_link: BTreeMap<Ipv4Net, Ipv4Addr> = [(
            "10.244.1.0/24".parse().unwrap(),
            "172.16.0.11".parse().unwrap(),
        )]
        .into_iter()
        .collect();
        let plan = node_route_plan(
            &current[..1],
            &off_link,
            pod_cidr,
            &connected,
            &BTreeSet::new(),
        );
        assert!(
            plan.install.is_empty() && plan.withdraw.is_empty(),
            "{plan:?}"
        );
        assert!(plan.warnings[0].contains("not on-link"), "{plan:?}");
        // Operator conflict: never overwritten.
        let plan = node_route_plan(
            &[route("10.244.1.0", Some("192.168.1.99"), 4)],
            &desired,
            pod_cidr,
            &connected,
            &BTreeSet::new(),
        );
        assert_eq!(plan.install.len(), 1, "{plan:?}"); // only .2
        assert!(plan.warnings[0].contains("operator"), "{plan:?}");
        // Gateway inside the Pod CIDR and slice outside it are refused.
        let bad: BTreeMap<Ipv4Net, Ipv4Addr> = [
            (
                "10.244.1.0/24".parse().unwrap(),
                "10.244.1.1".parse().unwrap(),
            ),
            (
                "10.99.0.0/24".parse().unwrap(),
                "192.168.1.11".parse().unwrap(),
            ),
        ]
        .into_iter()
        .collect();
        let plan = node_route_plan(&[], &bad, pod_cidr, &connected, &BTreeSet::new());
        assert!(
            plan.install.is_empty() && plan.warnings.len() == 2,
            "{plan:?}"
        );
    }

    #[test]
    fn ensure_bridge_rejects_bad_gateway_before_touching_netlink() {
        let state_dir = adoption_state_dir("bridge-validate");
        let rt = Runtime::new(&state_dir).unwrap();
        let slice = Ipv4Net::new("10.244.3.0".parse().unwrap(), 24).unwrap();
        for (gateway, mtu) in [
            ("10.244.4.1", 1500),   // outside the slice
            ("10.244.3.0", 1500),   // the network address
            ("10.244.3.255", 1500), // the broadcast address
            ("10.244.3.1", 0),      // zero mtu
        ] {
            let err = rt
                .ensure_bridge(slice, gateway.parse().unwrap(), mtu)
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
        }
        drop(rt);
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[test]
    fn sync_nat_egress_rejects_unusable_cidrs_before_touching_kernel() {
        let state_dir = adoption_state_dir("nat-validate");
        let rt = Runtime::new(&state_dir).unwrap();
        for (pod, svc) in [
            ("0.0.0.0/0", "10.96.0.0/16"),        // would NAT/drop everything
            ("10.244.0.0/16", "0.0.0.0/0"),       // exclusion of everything
            ("10.244.0.0/31", "10.96.0.0/16"),    // no usable Pod addresses
            ("10.244.0.0/16", "10.244.0.0/16"),   // identical ranges
            ("10.244.0.0/16", "10.244.128.0/17"), // service inside pod
            ("10.96.0.0/17", "10.96.0.0/16"),     // pod inside service
        ] {
            let err = rt
                .sync_nat_egress(pod.parse().unwrap(), svc.parse().unwrap(), true)
                .unwrap_err();
            assert_eq!(
                err.kind(),
                io::ErrorKind::InvalidInput,
                "{pod} {svc}: {err}"
            );
        }
        drop(rt);
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[test]
    fn cluster_ip_diff_adds_missing_and_removes_stale() {
        let set = |ips: &[&str]| -> BTreeSet<Ipv4Addr> {
            ips.iter().map(|ip| ip.parse().unwrap()).collect()
        };
        // Steady state: nothing to do (the every-tick reconcile).
        assert_eq!(
            cluster_ip_diff(&set(&["10.96.0.1"]), &set(&["10.96.0.1"])),
            (set(&[]), set(&[]))
        );
        // A new Service and a deleted one in the same pass.
        assert_eq!(
            cluster_ip_diff(
                &set(&["10.96.0.1", "10.96.0.2"]),
                &set(&["10.96.0.2", "10.96.0.3"])
            ),
            (set(&["10.96.0.3"]), set(&["10.96.0.1"]))
        );
        // Bridge recreated under the agent: every address is re-added,
        // which is the caller's signal to rebind its listeners.
        assert_eq!(
            cluster_ip_diff(&set(&[]), &set(&["10.96.0.1"])),
            (set(&["10.96.0.1"]), set(&[]))
        );
    }

    #[test]
    fn sync_cluster_ips_rejects_unusable_addresses_before_touching_netlink() {
        let state_dir = adoption_state_dir("cluster-ip-validate");
        let rt = Runtime::new(&state_dir).unwrap();
        for bad in ["0.0.0.0", "224.0.0.1", "255.255.255.255"] {
            let desired: BTreeSet<Ipv4Addr> = [bad.parse().unwrap()].into_iter().collect();
            let err = rt.sync_cluster_ips(&desired).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{bad}: {err}");
        }
        drop(rt);
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    /// A Join start with no live sibling fails visibly and registers
    /// nothing — never a silent host-network fallback.
    #[test]
    fn join_without_live_sibling_fails_visibly() {
        let state_dir = adoption_state_dir("join-missing");
        let mut rt = Runtime::new(&state_dir).unwrap();
        let mut spec = sample_record(2, 1).spec;
        spec.network = Network::Join {
            sibling_id: "ghost.main".into(),
        };
        spec.pod = Some("ghost".into());
        let err = rt.start("ghost.side", &spec).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound, "{err}");
        assert!(rt.list().is_empty());
        assert!(!state_dir.join("ghost.side").exists());
        drop(rt);
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    /// Plant a live adopted record (this test process) for `pod` with
    /// the given network mode / Pod IP, then open the runtime on it.
    fn runtime_with_live_pod_container(
        name: &str,
        network: Network,
        pod_ip: Option<&str>,
    ) -> (Runtime, PathBuf) {
        let state_dir = adoption_state_dir(name);
        let own_pid = std::process::id() as i32;
        let (_, own_start) = proc_identity(own_pid).unwrap();
        let mut record = sample_record(own_pid, own_start);
        record.spec.pod = Some("p".into());
        record.spec.container = Some("main".into());
        record.spec.network = network;
        record.pod_ip = pod_ip.map(|ip| ip.parse().unwrap());
        plant_record(&state_dir, "p.main", &record);
        (Runtime::new(&state_dir).unwrap(), state_dir)
    }

    fn pod_spec(network: Network) -> Spec {
        let mut spec = sample_record(2, 1).spec;
        spec.pod = Some("p".into());
        spec.network = network;
        spec
    }

    /// Joining a live host-network sibling must fail visibly instead of
    /// silently running on host networking under a Join spec; the same
    /// holds when the joiner's Pod does not match the sibling's
    /// effective Pod (here: joiner declares no Pod).
    #[test]
    fn join_into_host_network_sibling_fails_visibly() {
        let (mut rt, state_dir) = runtime_with_live_pod_container("join-host", Network::Host, None);
        let join = || Network::Join {
            sibling_id: "p.main".into(),
        };
        let err = rt.start("p.side", &pod_spec(join())).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
        assert!(err.to_string().contains("host networking"), "{err}");
        let mut no_pod = pod_spec(join());
        no_pod.pod = None;
        let err = rt.start("p.side", &no_pod).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
        assert!(!state_dir.join("p.side").exists());
        // Defuse: the planted record points at this test process, and
        // Runtime::drop would SIGKILL adopted live containers.
        rt.containers.clear();
        drop(rt);
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    /// One network per Pod: New beside a live same-Pod Host container
    /// and Host beside a live same-Pod netns container are both
    /// refused, instead of splitting the Pod across two networks.
    #[test]
    fn new_or_host_beside_live_same_pod_container_is_refused() {
        let new = || Network::New {
            ip: "10.244.3.2".parse().unwrap(),
            gateway: "10.244.3.1".parse().unwrap(),
            prefix_len: 24,
            mtu: 1500,
        };
        let (mut rt, state_dir) =
            runtime_with_live_pod_container("new-beside-host", Network::Host, None);
        let err = rt.start("p.side", &pod_spec(new())).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists, "{err}");
        assert!(!state_dir.join("p.side").exists());
        // Defuse: the planted record points at this test process, and
        // Runtime::drop would SIGKILL adopted live containers.
        rt.containers.clear();
        drop(rt);
        let _ = std::fs::remove_dir_all(&state_dir);

        let (mut rt, state_dir) =
            runtime_with_live_pod_container("host-beside-new", new(), Some("10.244.3.2"));
        let err = rt.start("p.side", &pod_spec(Network::Host)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists, "{err}");
        assert!(!state_dir.join("p.side").exists());
        // Defuse: the planted record points at this test process, and
        // Runtime::drop would SIGKILL adopted live containers.
        rt.containers.clear();
        drop(rt);
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    fn new_network(ip: &str) -> Network {
        Network::New {
            ip: ip.parse().unwrap(),
            gateway: "10.244.3.1".parse().unwrap(),
            prefix_len: 24,
            mtu: 1500,
        }
    }

    /// fleetr-runtime#29: `record_allocations` rescans the state dir
    /// (records planted after construction are seen, though `list`
    /// does not know them), dedupes by Pod through `ipam::allocated`,
    /// and a dead record retains its IP until the record is removed.
    #[test]
    fn record_allocations_rescans_and_dead_record_retains_ip() {
        let state_dir = adoption_state_dir("allocations");
        let rt = Runtime::new(&state_dir).unwrap();
        let own_pid = std::process::id() as i32;
        let (_, own_start) = proc_identity(own_pid).unwrap();
        let mut web = sample_record(own_pid, own_start);
        web.spec.pod = Some("web".into());
        web.spec.container = Some("main".into());
        web.spec.network = new_network("10.244.3.2");
        web.pod_ip = Some("10.244.3.2".parse().unwrap());
        plant_record(&state_dir, "web.main", &web);
        let mut side = web.clone();
        side.spec.container = Some("side".into());
        side.spec.network = Network::Join {
            sibling_id: "web.main".into(),
        };
        plant_record(&state_dir, "web.side", &side);
        let mut db = sample_record(i32::MAX - 1, 12345);
        db.spec.pod = Some("db".into());
        db.spec.container = Some("main".into());
        db.spec.network = new_network("10.244.3.3");
        db.pod_ip = Some("10.244.3.3".parse().unwrap());
        plant_record(&state_dir, "db.main", &db);
        // Legacy host record: grouped by id, reserves nothing.
        plant_record(&state_dir, "hosty", &sample_record(i32::MAX - 1, 12345));
        // A directory without a record claims nothing.
        std::fs::create_dir_all(state_dir.join("leftover")).unwrap();

        assert!(rt.list().is_empty(), "planted after construction");
        let allocs = rt.record_allocations().unwrap();
        let summary: Vec<_> = allocs
            .iter()
            .map(|a| {
                (
                    a.id.as_str(),
                    a.pod.as_str(),
                    a.container.as_deref(),
                    a.pod_ip.map(|ip| ip.to_string()),
                    a.live,
                )
            })
            .collect();
        assert_eq!(
            summary,
            vec![
                (
                    "db.main",
                    "db",
                    Some("main"),
                    Some("10.244.3.3".into()),
                    false
                ),
                ("hosty", "hosty", None, None, false),
                (
                    "web.main",
                    "web",
                    Some("main"),
                    Some("10.244.3.2".into()),
                    true
                ),
                (
                    "web.side",
                    "web",
                    Some("side"),
                    Some("10.244.3.2".into()),
                    true
                ),
            ]
        );
        // Deduped by Pod; the dead db record still holds .3, so the
        // next Pod gets .4.
        let slice: Ipv4Net = "10.244.3.0/24".parse().unwrap();
        let gateway: Ipv4Addr = "10.244.3.1".parse().unwrap();
        let held = ipam::allocated(&allocs).unwrap();
        assert_eq!(held.len(), 2);
        assert_eq!(
            ipam::lowest_free(slice, gateway, &held, &BTreeMap::new(), "cache").unwrap(),
            "10.244.3.4".parse::<Ipv4Addr>().unwrap()
        );
        // Removing the dead record reclaims .3.
        std::fs::remove_dir_all(state_dir.join("db.main")).unwrap();
        let held = ipam::allocated(&rt.record_allocations().unwrap()).unwrap();
        assert_eq!(
            ipam::lowest_free(slice, gateway, &held, &BTreeMap::new(), "cache").unwrap(),
            "10.244.3.3".parse::<Ipv4Addr>().unwrap()
        );
        drop(rt);
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    /// A corrupt record is skipped by adoption but must block
    /// allocation visibly, naming the record, until removed; the same
    /// for a record whose mode and Pod IP disagree.
    #[test]
    fn record_allocations_fails_on_corrupt_record_until_removed() {
        let state_dir = adoption_state_dir("allocations-corrupt");
        plant_record(&state_dir, "hosty", &sample_record(i32::MAX - 1, 12345));
        let corrupt_dir = state_dir.join("broken.main");
        std::fs::create_dir_all(&corrupt_dir).unwrap();
        std::fs::write(corrupt_dir.join(RECORD_FILE), "not json").unwrap();

        let rt = Runtime::new(&state_dir).unwrap();
        assert_eq!(rt.list().len(), 1, "adoption skips the corrupt record");
        let err = rt.record_allocations().unwrap_err();
        assert!(
            matches!(&err, ipam::IpamError::CorruptRecord { id, .. } if id == "broken.main"),
            "{err:?}"
        );
        assert!(err.to_string().contains("broken.main"), "{err}");
        assert!(
            err.to_string().contains("remove the record directory"),
            "{err}"
        );
        std::fs::remove_dir_all(&corrupt_dir).unwrap();
        assert_eq!(rt.record_allocations().unwrap().len(), 1);

        // Host mode carrying a Pod IP is corruption too.
        let mut inconsistent = sample_record(i32::MAX - 1, 12345);
        inconsistent.pod_ip = Some("10.244.3.2".parse().unwrap());
        plant_record(&state_dir, "inconsistent.main", &inconsistent);
        let err = rt.record_allocations().unwrap_err();
        assert!(
            matches!(&err, ipam::IpamError::CorruptRecord { id, .. } if id == "inconsistent.main"),
            "{err:?}"
        );
        drop(rt);
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    /// `list` carries the Pod grouping and Pod IP (fleetr-runtime#29).
    #[test]
    fn list_reports_pod_container_and_pod_ip() {
        let (mut rt, state_dir) = runtime_with_live_pod_container(
            "list-info",
            new_network("10.244.3.2"),
            Some("10.244.3.2"),
        );
        let info = rt.list().pop().unwrap();
        assert_eq!(info.pod.as_deref(), Some("p"));
        assert_eq!(info.container.as_deref(), Some("main"));
        assert_eq!(info.pod_ip, Some("10.244.3.2".parse().unwrap()));
        // Defuse: the planted record points at this test process.
        rt.containers.clear();
        drop(rt);
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    /// A New start whose Pod IP another Pod already holds — here an
    /// exited-but-retained record — is refused with AddrInUse naming
    /// the other Pod. The same Pod re-claiming its retained IP is not.
    #[test]
    fn new_start_with_another_pods_ip_is_refused() {
        let state_dir = adoption_state_dir("duplicate-ip");
        let mut other = sample_record(i32::MAX - 1, 12345);
        other.spec.pod = Some("other-29-test".into());
        other.spec.container = Some("main".into());
        other.spec.network = new_network("10.244.3.2");
        other.pod_ip = Some("10.244.3.2".parse().unwrap());
        plant_record(&state_dir, "other-29-test.main", &other);

        let mut rt = Runtime::new(&state_dir).unwrap();
        let mut spec = pod_spec(new_network("10.244.3.2"));
        spec.rootfs = state_dir.join("no-such-rootfs");
        let err = rt.start("p.side", &spec).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse, "{err}");
        assert!(err.to_string().contains("other-29-test"), "{err}");
        assert!(err.to_string().contains("10.244.3.2"), "{err}");
        assert!(!state_dir.join("p.side").exists());
        drop(rt);
        let _ = std::fs::remove_dir_all(&state_dir);

        // Same Pod, retained IP, last container exited: not AddrInUse
        // (the start then fails on the missing rootfs instead).
        let state_dir = adoption_state_dir("retained-ip");
        let mut same = sample_record(i32::MAX - 1, 12345);
        same.spec.pod = Some("same-29-test".into());
        same.spec.container = Some("main".into());
        same.spec.network = new_network("10.244.3.2");
        same.pod_ip = Some("10.244.3.2".parse().unwrap());
        plant_record(&state_dir, "same-29-test.main", &same);
        let mut rt = Runtime::new(&state_dir).unwrap();
        let mut spec = pod_spec(new_network("10.244.3.2"));
        spec.pod = Some("same-29-test".into());
        spec.rootfs = state_dir.join("no-such-rootfs");
        let err = rt.start("same-29-test.side", &spec).unwrap_err();
        assert_ne!(err.kind(), io::ErrorKind::AddrInUse, "{err}");
        drop(rt);
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    /// New validation: prefix_len bounds, ip/gateway usable in one
    /// slice under it — refused before anything is created.
    #[test]
    fn new_start_rejects_unusable_ip_gateway_prefix() {
        let state_dir = adoption_state_dir("new-validate");
        let mut rt = Runtime::new(&state_dir).unwrap();
        for (ip, gateway, prefix_len, mtu) in [
            ("10.244.3.2", "10.244.3.1", 0, 1500),
            ("10.244.3.2", "10.244.3.1", 31, 1500),
            ("10.244.3.2", "10.244.3.1", 32, 1500),
            ("10.244.3.0", "10.244.3.1", 24, 1500), // ip is network
            ("10.244.3.255", "10.244.3.1", 24, 1500), // ip is broadcast
            ("10.244.3.2", "10.244.3.0", 24, 1500), // gateway network
            ("10.244.3.2", "10.244.3.255", 24, 1500), // gateway broadcast
            ("10.244.3.130", "10.244.3.1", 25, 1500), // different /25s
            ("10.244.3.2", "10.244.3.2", 24, 1500), // ip == gateway
            ("10.244.3.2", "10.244.3.1", 24, 0),    // zero mtu
        ] {
            let spec = pod_spec(Network::New {
                ip: ip.parse().unwrap(),
                gateway: gateway.parse().unwrap(),
                prefix_len,
                mtu,
            });
            let err = rt.start("p.main", &spec).unwrap_err();
            assert_eq!(
                err.kind(),
                io::ErrorKind::InvalidInput,
                "ip {ip} gateway {gateway} /{prefix_len} mtu {mtu}: {err}"
            );
            assert!(!state_dir.join("p.main").exists());
        }
        assert!(rt.list().is_empty());
        drop(rt);
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[test]
    fn fs_type_reads_a_real_directory() {
        assert!(fs_type(&std::env::temp_dir()).is_some());
        assert_eq!(fs_type(Path::new("/nonexistent-fleetr-runtime-11")), None);
    }

    /// A failed overlay mount names the state dir so operators can move it;
    /// copy mode's bind mount failure gets no overlay hint.
    #[test]
    fn overlay_mount_failure_names_the_state_dir() {
        let mut r = [0u8; 5];
        r[0] = 6; // mount rootfs
        r[1..].copy_from_slice(&libc::EINVAL.to_ne_bytes());
        let e = decode_child_error(&r, Path::new("/var/lib/fleetr"), RootfsMode::Overlay);
        assert!(e.to_string().contains("/var/lib/fleetr"), "{e}");
        let e = decode_child_error(&r, Path::new("/var/lib/fleetr"), RootfsMode::Copy);
        assert!(!e.to_string().contains("/var/lib/fleetr"), "{e}");
    }

    /// fleetr-runtime#38 acceptance, privileged: two network namespaces
    /// act as Nodes on a shared LAN bridge (the topology
    /// docs/cross-node-networking.md prescribes for CI). Each Node
    /// ensures its bridge, syncs the peer slice route via the peer host
    /// address, and runs a real Pod (per-Pod netns via the runtime);
    /// Pod-to-Pod TCP works both directions with the real Pod source IP,
    /// and withdrawing the route (Node deleted) makes the peer slice
    /// unreachable. Gated on `FLEETR_REQUIRE_CROSS_NODE` like the bridge
    /// workflow (skip = failure there): forking Node children from a
    /// parallel test process is only sound single-threaded, which the
    /// workflow guarantees with `--test-threads=1`.
    #[test]
    fn cross_node_pod_routes_end_to_end() {
        if std::env::var_os("FLEETR_REQUIRE_CROSS_NODE").is_none() {
            eprintln!("skipping cross-Node test: FLEETR_REQUIRE_CROSS_NODE not set");
            return;
        }
        // SAFETY: plain syscall without arguments.
        assert_eq!(unsafe { libc::geteuid() }, 0, "cross-Node test needs root");

        // Static workload: listen once (printing the peer address, which
        // proves no NAT rewrote the Pod source) or connect once.
        let dir = adoption_state_dir("cross-node");
        let rootfs = dir.join("rootfs");
        std::fs::create_dir_all(&rootfs).unwrap();
        let src = dir.join("w.rs");
        std::fs::write(
            &src,
            r#"
use std::io::{Read, Write};
fn main() {
    let arg = std::env::args().nth(1).unwrap_or_default();
    if arg == "listen" {
        let listener = std::net::TcpListener::bind("0.0.0.0:8080").unwrap();
        println!("listening");
        std::io::stdout().flush().unwrap();
        let (mut stream, peer) = listener.accept().unwrap();
        println!("peer {}", peer.ip());
        std::io::stdout().flush().unwrap();
        let _ = stream.write_all(b"hello\n");
        std::thread::sleep(std::time::Duration::from_secs(60));
    } else if let Some(target) = arg.strip_prefix("connect:") {
        let addr: std::net::SocketAddr = target.parse().unwrap();
        match std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(3)) {
            Ok(stream) => {
                let mut buf = String::new();
                // Read one line, not to EOF: the listener holds the
                // socket open, so read_to_string would block past the
                // parent's wait window even on a successful connect.
                let _ = std::io::BufRead::read_line(&mut std::io::BufReader::new(&stream), &mut buf);
                println!("connected got={}", buf.trim());
            }
            Err(e) => println!("connect-failed {e}"),
        }
    }
}
"#,
        )
        .unwrap();
        let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
        let out = std::process::Command::new(rustc)
            .args(["-O", "-C", "target-feature=+crt-static", "-o"])
            .arg(rootfs.join("w"))
            .arg(&src)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );

        struct NodeChild {
            pid: i32,
            cmd: i32,
            resp: i32,
        }
        impl NodeChild {
            fn send(&self, byte: u8) -> u8 {
                // SAFETY: cmd/resp are live pipe fds owned by this struct.
                unsafe {
                    assert_eq!(libc::write(self.cmd, &byte as *const u8 as *const _, 1), 1);
                    let mut buf = [0u8; 1];
                    let n = libc::read(self.resp, buf.as_mut_ptr() as *mut _, 1);
                    assert_eq!(n, 1, "node child closed its response pipe");
                    buf[0]
                }
            }
        }
        impl Drop for NodeChild {
            fn drop(&mut self) {
                // SAFETY: pid is our forked child; kill and reap it.
                unsafe {
                    libc::kill(self.pid, libc::SIGKILL);
                    let mut status = 0;
                    libc::waitpid(self.pid, &mut status, 0);
                    libc::close(self.cmd);
                    libc::close(self.resp);
                }
            }
        }

        // Node child body; never returns.
        #[allow(clippy::too_many_arguments)]
        fn node_child(
            lan_peer: &str,
            host_addr: &str,
            slice: &str,
            gateway: &str,
            pod_ip: &str,
            remote_slice: &str,
            remote_host: &str,
            remote_pod: &str,
            id: &str,
            rootfs: &Path,
            state_dir: &Path,
            cmd: i32,
            resp: i32,
        ) -> ! {
            let write_byte = |b: u8| {
                // SAFETY: resp is a live pipe fd.
                unsafe { libc::write(resp, &b as *const u8 as *const _, 1) };
            };
            let read_byte = || -> u8 {
                let mut buf = [0u8; 1];
                // SAFETY: cmd is a live pipe fd.
                let n = unsafe { libc::read(cmd, buf.as_mut_ptr() as *mut _, 1) };
                if n != 1 {
                    // SAFETY: parent is gone; exit without destructors.
                    unsafe { libc::_exit(2) };
                }
                buf[0]
            };
            let fail = |what: &str, e: &dyn std::fmt::Display| -> ! {
                eprintln!("cross-node child {slice}: {what}: {e}");
                write_byte(b'E');
                // SAFETY: exit without running destructors after fork.
                unsafe { libc::_exit(1) }
            };
            // SAFETY: single-threaded child after fork (workflow runs
            // --test-threads=1); unshare into this Node's netns.
            if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
                fail("unshare netns", &io::Error::last_os_error());
            }
            write_byte(b'r');
            if read_byte() != b'g' {
                fail("handshake", &"expected go");
            }
            let setup = (|| -> io::Result<Runtime> {
                netlink::rename_link(lan_peer, "lan0")?;
                netlink::add_addr("lan0", host_addr.parse().unwrap(), 24)?;
                netlink::set_link_up("lan0")?;
                netlink::set_link_up("lo")?;
                let rt = Runtime::new(state_dir)?;
                rt.ensure_bridge(slice.parse().unwrap(), gateway.parse().unwrap(), 1500)?;
                let desired: BTreeMap<Ipv4Net, Ipv4Addr> =
                    [(remote_slice.parse().unwrap(), remote_host.parse().unwrap())]
                        .into_iter()
                        .collect();
                let warnings = rt.sync_node_routes(
                    &desired,
                    "10.244.0.0/16".parse().unwrap(),
                    &BTreeSet::new(),
                )?;
                if !warnings.is_empty() {
                    return Err(io::Error::other(warnings.join("; ")));
                }
                // Idempotent: a second sync (agent restart tick) is a no-op.
                let warnings = rt.sync_node_routes(
                    &desired,
                    "10.244.0.0/16".parse().unwrap(),
                    &BTreeSet::new(),
                )?;
                if !warnings.is_empty() {
                    return Err(io::Error::other(warnings.join("; ")));
                }
                Ok(rt)
            })();
            let mut rt = match setup {
                Ok(rt) => rt,
                Err(e) => fail("setup", &e),
            };
            write_byte(b'R');
            let pod_spec = |arg: String| Spec {
                rootfs: rootfs.to_path_buf(),
                args: vec!["/w".into(), arg],
                network: Network::New {
                    ip: pod_ip.parse().unwrap(),
                    gateway: gateway.parse().unwrap(),
                    prefix_len: 24,
                    mtu: 1500,
                },
                pod: Some("pod".into()),
                container: Some("main".into()),
                ..Default::default()
            };
            let wait_log = |rt: &Runtime, needle: &str| -> bool {
                let Some(path) = rt.log_path(id) else {
                    return false;
                };
                for _ in 0..100 {
                    if std::fs::read_to_string(&path)
                        .map(|log| log.contains(needle))
                        .unwrap_or(false)
                    {
                        return true;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                false
            };
            loop {
                match read_byte() {
                    b'L' => {
                        if let Err(e) = rt.start(id, &pod_spec("listen".into())) {
                            fail("start listener pod", &e);
                        }
                        write_byte(if wait_log(&rt, "listening") {
                            b'l'
                        } else {
                            b'E'
                        });
                    }
                    b'C' => {
                        if let Err(e) =
                            rt.start(id, &pod_spec(format!("connect:{remote_pod}:8080")))
                        {
                            fail("start connect pod", &e);
                        }
                        let connected = wait_log(&rt, "connected got=hello");
                        let failed = !connected && wait_log(&rt, "connect-failed");
                        write_byte(if connected {
                            b'y'
                        } else if failed {
                            b'n'
                        } else {
                            b'E'
                        });
                    }
                    b'P' => {
                        let seen = wait_log(&rt, &format!("peer {remote_pod}"));
                        write_byte(if seen { b'y' } else { b'n' });
                    }
                    b'S' => {
                        if let Err(e) = rt.stop(id, Duration::from_secs(2)) {
                            fail("stop pod", &e);
                        }
                        write_byte(b's');
                    }
                    b'W' => {
                        match rt.sync_node_routes(
                            &BTreeMap::new(),
                            "10.244.0.0/16".parse().unwrap(),
                            &BTreeSet::new(),
                        ) {
                            Ok(w) if w.is_empty() => write_byte(b'w'),
                            Ok(w) => fail("withdraw warnings", &w.join("; ")),
                            Err(e) => fail("withdraw", &e),
                        }
                    }
                    _ => {
                        // SAFETY: exit without destructors after fork.
                        unsafe { libc::_exit(0) }
                    }
                }
            }
        }

        // LAN bridge in this (parent) netns; Node host veths attach here.
        let lan = "flanbr38";
        for name in [lan, "flana", "flanb"] {
            let _ = netlink::delete_link(name);
        }
        netlink::create_bridge(lan).expect("create LAN bridge");
        netlink::add_addr(lan, "192.168.99.1".parse().unwrap(), 24).unwrap();
        netlink::set_link_up(lan).unwrap();
        let lan_index = netlink::list_links()
            .unwrap()
            .into_iter()
            .find(|l| l.name == lan)
            .unwrap()
            .index;

        let spawn = |tag: &str,
                     host: &str,
                     slice: &str,
                     gateway: &str,
                     pod_ip: &str,
                     remote_slice: &str,
                     remote_host: &str,
                     remote_pod: &str|
         -> NodeChild {
            let host_veth = format!("flan{tag}");
            let peer = format!("flan0{tag}");
            netlink::create_veth(&host_veth, &peer).unwrap();
            netlink::set_master(&host_veth, lan_index).unwrap();
            netlink::set_link_up(&host_veth).unwrap();
            let mut cmd_pipe = [0i32; 2];
            let mut resp_pipe = [0i32; 2];
            // SAFETY: pipe() fills both arrays on success.
            unsafe {
                assert_eq!(libc::pipe(cmd_pipe.as_mut_ptr()), 0);
                assert_eq!(libc::pipe(resp_pipe.as_mut_ptr()), 0);
            }
            // SAFETY: fork; the child runs node_child and never returns,
            // the parent keeps the pipe ends it owns.
            let pid = unsafe { libc::fork() };
            assert!(pid >= 0, "fork node child");
            if pid == 0 {
                // SAFETY: closing the parent's ends in the child.
                unsafe {
                    libc::close(cmd_pipe[1]);
                    libc::close(resp_pipe[0]);
                }
                node_child(
                    &peer,
                    host,
                    slice,
                    gateway,
                    pod_ip,
                    remote_slice,
                    remote_host,
                    remote_pod,
                    // Distinct container id per Node: both Nodes share
                    // this host, so one id would put both Pods in the
                    // same cgroup and stop() could not remove it while
                    // the peer Pod lives.
                    &format!("pod{tag}.main"),
                    &rootfs,
                    &dir.join(format!("state-{tag}")),
                    cmd_pipe[0],
                    resp_pipe[1],
                );
            }
            // SAFETY: closing the child's ends in the parent.
            unsafe {
                libc::close(cmd_pipe[0]);
                libc::close(resp_pipe[1]);
            }
            let child = NodeChild {
                pid,
                cmd: cmd_pipe[1],
                resp: resp_pipe[0],
            };
            // Wait for the child's netns, move its LAN peer in, release it.
            let mut buf = [0u8; 1];
            // SAFETY: resp is a live pipe fd.
            assert_eq!(
                unsafe { libc::read(child.resp, buf.as_mut_ptr() as *mut _, 1) },
                1
            );
            assert_eq!(buf[0], b'r');
            netlink::move_to_netns(&peer, pid).unwrap();
            assert_eq!(child.send(b'g'), b'R', "node {tag} setup");
            child
        };

        let a = spawn(
            "a",
            "192.168.99.11",
            "10.244.38.0/24",
            "10.244.38.1",
            "10.244.38.2",
            "10.244.39.0/24",
            "192.168.99.12",
            "10.244.39.2",
        );
        let b = spawn(
            "b",
            "192.168.99.12",
            "10.244.39.0/24",
            "10.244.39.1",
            "10.244.39.2",
            "10.244.38.0/24",
            "192.168.99.11",
            "10.244.38.2",
        );

        // Pod A -> Pod B, real Pod source IP preserved (no NAT).
        assert_eq!(b.send(b'L'), b'l');
        assert_eq!(a.send(b'C'), b'y', "Pod A reaches Pod B cross-Node");
        assert_eq!(b.send(b'P'), b'y', "Pod B sees Pod A's real IP");
        assert_eq!(a.send(b'S'), b's');
        assert_eq!(b.send(b'S'), b's');
        // Pod B -> Pod A (the mirror route + forwarding).
        assert_eq!(a.send(b'L'), b'l');
        assert_eq!(b.send(b'C'), b'y', "Pod B reaches Pod A cross-Node");
        assert_eq!(a.send(b'P'), b'y', "Pod A sees Pod B's real IP");
        assert_eq!(a.send(b'S'), b's');
        assert_eq!(b.send(b'S'), b's');
        // Node B deleted: A withdraws its route; the slice is unreachable.
        assert_eq!(a.send(b'W'), b'w');
        assert_eq!(b.send(b'L'), b'l');
        assert_eq!(a.send(b'C'), b'n', "withdrawn route: Pod B unreachable");
        assert_eq!(a.send(b'S'), b's');
        assert_eq!(b.send(b'S'), b's');

        drop(a);
        drop(b);
        for name in ["flana", "flanb", lan] {
            let _ = netlink::delete_link(name);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// fleetr-runtime#39 acceptance, privileged: one netns acts as a
    /// Node on a LAN bridge in the parent namespace, which also plays
    /// the external host. A Pod dials the external address and the
    /// external side observes the Node's host address as source
    /// (masquerade) with replies returning (conntrack); re-syncing is
    /// idempotent; with NAT off the same dial fails (the drop rule,
    /// under the namespace's default FORWARD policy ACCEPT) while
    /// Pod-to-Pod on the bridge still works; re-enabling NAT restores
    /// egress. Gated on `FLEETR_REQUIRE_NAT_EGRESS` like the bridge /
    /// cross-Node workflows (skip = failure there): forking a Node
    /// child from a parallel test process is only sound
    /// single-threaded, which the workflow guarantees.
    #[test]
    fn nat_egress_end_to_end() {
        use std::io::{Read as _, Write as _};
        if std::env::var_os("FLEETR_REQUIRE_NAT_EGRESS").is_none() {
            eprintln!("skipping NAT egress test: FLEETR_REQUIRE_NAT_EGRESS not set");
            return;
        }
        // SAFETY: plain syscall without arguments.
        assert_eq!(unsafe { libc::geteuid() }, 0, "NAT egress test needs root");

        let dir = adoption_state_dir("nat-egress");
        let rootfs = dir.join("rootfs");
        std::fs::create_dir_all(&rootfs).unwrap();
        let src = dir.join("w.rs");
        std::fs::write(
            &src,
            r#"
use std::io::{BufRead, Read, Write};
fn main() {
    let arg = std::env::args().nth(1).unwrap_or_default();
    if arg == "listen" {
        let listener = std::net::TcpListener::bind("0.0.0.0:8080").unwrap();
        println!("listening");
        std::io::stdout().flush().unwrap();
        let (mut stream, peer) = listener.accept().unwrap();
        println!("peer {}", peer.ip());
        std::io::stdout().flush().unwrap();
        let _ = stream.write_all(b"hello\n");
        std::thread::sleep(std::time::Duration::from_secs(60));
    } else if let Some(target) = arg.strip_prefix("connect:") {
        let addr: std::net::SocketAddr = target.parse().unwrap();
        match std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(3)) {
            Ok(stream) => {
                // Read one line, not to EOF: both listeners keep
                // the connection open after writing (the external
                // one reads, the peer Pod sleeps), so read_to_string
                // would wait forever (fleetr-runtime#44).
                let mut buf = String::new();
                let _ = std::io::BufReader::new(stream).read_line(&mut buf);
                println!("connected got={}", buf.trim());
            }
            Err(e) => println!("connect-failed {e}"),
        }
    }
}
"#,
        )
        .unwrap();
        let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
        let out = std::process::Command::new(rustc)
            .args(["-O", "-C", "target-feature=+crt-static", "-o"])
            .arg(rootfs.join("w"))
            .arg(&src)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );

        // LAN bridge + external host address in this (parent) netns.
        let lan = "flanbr39";
        for name in [lan, "flannat", "flan0nat"] {
            let _ = netlink::delete_link(name);
        }
        netlink::create_bridge(lan).expect("create LAN bridge");
        netlink::add_addr(lan, "192.168.99.1".parse().unwrap(), 24).unwrap();
        netlink::set_link_up(lan).unwrap();
        let lan_index = netlink::list_links()
            .unwrap()
            .into_iter()
            .find(|l| l.name == lan)
            .unwrap()
            .index;
        netlink::create_veth("flannat", "flan0nat").unwrap();
        netlink::set_master("flannat", lan_index).unwrap();
        netlink::set_link_up("flannat").unwrap();

        let mut cmd_pipe = [0i32; 2];
        let mut resp_pipe = [0i32; 2];
        // SAFETY: pipe() fills both arrays on success.
        unsafe {
            assert_eq!(libc::pipe(cmd_pipe.as_mut_ptr()), 0);
            assert_eq!(libc::pipe(resp_pipe.as_mut_ptr()), 0);
        }
        // SAFETY: fork; the child runs the Node body below and never
        // returns, the parent keeps the pipe ends it owns.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork node child");
        if pid == 0 {
            // SAFETY: closing the parent's ends in the child.
            unsafe {
                libc::close(cmd_pipe[1]);
                libc::close(resp_pipe[0]);
            }
            nat_node_child(&rootfs, &dir.join("state"), cmd_pipe[0], resp_pipe[1]);
        }
        // SAFETY: closing the child's ends in the parent.
        unsafe {
            libc::close(cmd_pipe[0]);
            libc::close(resp_pipe[1]);
        }
        let (cmd, resp) = (cmd_pipe[1], resp_pipe[0]);
        let send = |byte: u8| -> u8 {
            // SAFETY: cmd/resp are live pipe fds owned by this test.
            unsafe {
                assert_eq!(libc::write(cmd, &byte as *const u8 as *const _, 1), 1);
                let mut buf = [0u8; 1];
                assert_eq!(libc::read(resp, buf.as_mut_ptr() as *mut _, 1), 1);
                buf[0]
            }
        };
        // Wait for the child's netns, move its LAN peer in, release it.
        let mut buf = [0u8; 1];
        // SAFETY: resp is a live pipe fd.
        assert_eq!(
            unsafe { libc::read(resp, buf.as_mut_ptr() as *mut _, 1) },
            1
        );
        assert_eq!(buf[0], b'r');
        netlink::move_to_netns("flan0nat", pid).unwrap();
        assert_eq!(send(b'g'), b'R', "node setup");

        // External listener: reports the source address it observes,
        // which is the masquerade assertion.
        let listener = std::net::TcpListener::bind("192.168.99.1:18080").unwrap();
        let (peer_tx, peer_rx) = std::sync::mpsc::channel::<std::net::IpAddr>();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let _ = peer_tx.send(stream.peer_addr().unwrap().ip());
                let _ = stream.write_all(b"hello\n");
                let mut sink = [0u8; 64];
                let _ = stream.read(&mut sink);
            }
        });
        let observed_peer = |peer_rx: &std::sync::mpsc::Receiver<std::net::IpAddr>| {
            peer_rx
                .recv_timeout(Duration::from_secs(10))
                .expect("external host saw the Pod dial")
        };

        // NAT on (synced twice in setup: idempotent): Pod reaches the
        // external host, seen as the Node's host address, reply works.
        let dial = send(b'C');
        if dial != b'y' {
            // Diagnostic (fleetr-runtime#44): did the external host
            // see the dial at all, and with which source? That
            // distinguishes "never left the Node" from "left
            // unmasqueraded / reply unroutable".
            eprintln!(
                "nat-egress diagnostic: dial={} observed_peer={:?}",
                dial as char,
                peer_rx.recv_timeout(Duration::from_secs(2))
            );
        }
        assert_eq!(dial, b'y', "Pod reaches external host via NAT");
        assert_eq!(
            observed_peer(&peer_rx),
            "192.168.99.11".parse::<Ipv4Addr>().unwrap(),
            "external host must see the Node host address, not the Pod IP"
        );
        assert_eq!(send(b'S'), b's');
        // NAT off: the same dial is dropped, Pod-to-Pod still works.
        assert_eq!(send(b'N'), b'n', "sync NAT off");
        assert_eq!(send(b'C'), b'f', "NAT off: external dial must fail");
        assert_eq!(send(b'S'), b's');
        assert_eq!(send(b'L'), b'l', "peer Pod listens");
        assert_eq!(send(b'P'), b'y', "NAT off: Pod-to-Pod still works");
        assert_eq!(send(b'S'), b's');
        // NAT back on (whole-table replace again): egress restored.
        assert_eq!(send(b'E'), b'e', "sync NAT on again");
        assert_eq!(send(b'C'), b'y', "NAT re-enabled: egress works again");
        assert_eq!(
            observed_peer(&peer_rx),
            "192.168.99.11".parse::<Ipv4Addr>().unwrap()
        );
        assert_eq!(send(b'S'), b's');

        // SAFETY: pid is our forked child; kill and reap it.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            let mut status = 0;
            libc::waitpid(pid, &mut status, 0);
            libc::close(cmd);
            libc::close(resp);
        }
        for name in ["flannat", lan] {
            let _ = netlink::delete_link(name);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Node child body for `nat_egress_end_to_end`; never returns.
    /// Commands: `C` Pod dials the external host, `L` peer Pod
    /// listens, `P` Pod dials the peer Pod, `S` stop Pods, `N` sync
    /// NAT off, `E` sync NAT on.
    fn nat_node_child(rootfs: &Path, state_dir: &Path, cmd: i32, resp: i32) -> ! {
        let write_byte = |b: u8| {
            // SAFETY: resp is a live pipe fd.
            unsafe { libc::write(resp, &b as *const u8 as *const _, 1) };
        };
        let read_byte = || -> u8 {
            let mut buf = [0u8; 1];
            // SAFETY: cmd is a live pipe fd.
            let n = unsafe { libc::read(cmd, buf.as_mut_ptr() as *mut _, 1) };
            if n != 1 {
                // SAFETY: parent is gone; exit without destructors.
                unsafe { libc::_exit(2) };
            }
            buf[0]
        };
        let fail = |what: &str, e: &dyn std::fmt::Display| -> ! {
            eprintln!("nat-egress child: {what}: {e}");
            write_byte(b'E');
            // SAFETY: exit without running destructors after fork.
            unsafe { libc::_exit(1) }
        };
        // SAFETY: single-threaded child after fork (workflow runs
        // --test-threads=1); unshare into this Node's netns.
        if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
            fail("unshare netns", &io::Error::last_os_error());
        }
        write_byte(b'r');
        if read_byte() != b'g' {
            fail("handshake", &"expected go");
        }
        let pod_cidr: Ipv4Net = "10.244.0.0/16".parse().unwrap();
        let svc_cidr: Ipv4Net = "10.96.0.0/16".parse().unwrap();
        let setup = (|| -> io::Result<Runtime> {
            netlink::rename_link("flan0nat", "lan0")?;
            netlink::add_addr("lan0", "192.168.99.11".parse().unwrap(), 24)?;
            netlink::set_link_up("lan0")?;
            netlink::set_link_up("lo")?;
            netlink::add_default_route("lan0", "192.168.99.1".parse().unwrap())?;
            let rt = Runtime::new(state_dir)?;
            rt.ensure_bridge(
                "10.244.38.0/24".parse().unwrap(),
                "10.244.38.1".parse().unwrap(),
                1500,
            )?;
            rt.sync_nat_egress(pod_cidr, svc_cidr, true)?;
            // Idempotent: a second sync (agent restart tick) replaces
            // the table with an identical one, never duplicates rules.
            rt.sync_nat_egress(pod_cidr, svc_cidr, true)?;
            Ok(rt)
        })();
        let mut rt = match setup {
            Ok(rt) => rt,
            Err(e) => fail("setup", &e),
        };
        write_byte(b'R');
        let pod_spec = |pod: &str, ip: &str, arg: String| Spec {
            rootfs: rootfs.to_path_buf(),
            args: vec!["/w".into(), arg],
            network: Network::New {
                ip: ip.parse().unwrap(),
                gateway: "10.244.38.1".parse().unwrap(),
                prefix_len: 24,
                mtu: 1500,
            },
            pod: Some(pod.into()),
            container: Some("main".into()),
            ..Default::default()
        };
        let wait_log = |rt: &Runtime, id: &str, needle: &str| -> bool {
            let Some(path) = rt.log_path(id) else {
                return false;
            };
            for _ in 0..100 {
                if std::fs::read_to_string(&path)
                    .map(|log| log.contains(needle))
                    .unwrap_or(false)
                {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            false
        };
        let connect = |rt: &mut Runtime, target: &str| -> u8 {
            if let Err(e) = rt.start(
                "pod.main",
                &pod_spec("pod", "10.244.38.2", format!("connect:{target}")),
            ) {
                fail("start connect pod", &e);
            }
            if wait_log(rt, "pod.main", "connected got=hello") {
                b'y'
            } else if wait_log(rt, "pod.main", "connect-failed") {
                b'f'
            } else {
                b'E'
            }
        };
        loop {
            match read_byte() {
                b'C' => write_byte(connect(&mut rt, "192.168.99.1:18080")),
                b'P' => write_byte(connect(&mut rt, "10.244.38.3:8080")),
                b'L' => {
                    if let Err(e) = rt.start(
                        "peer.main",
                        &pod_spec("peer", "10.244.38.3", "listen".into()),
                    ) {
                        fail("start peer pod", &e);
                    }
                    write_byte(if wait_log(&rt, "peer.main", "listening") {
                        b'l'
                    } else {
                        b'E'
                    });
                }
                b'S' => {
                    let _ = rt.stop("pod.main", Duration::from_secs(2));
                    let _ = rt.stop("peer.main", Duration::from_secs(2));
                    write_byte(b's');
                }
                b'N' => match rt.sync_nat_egress(pod_cidr, svc_cidr, false) {
                    Ok(()) => write_byte(b'n'),
                    Err(e) => fail("sync NAT off", &e),
                },
                b'E' => match rt.sync_nat_egress(pod_cidr, svc_cidr, true) {
                    Ok(()) => write_byte(b'e'),
                    Err(e) => fail("sync NAT on", &e),
                },
                _ => {
                    // SAFETY: exit without destructors after fork.
                    unsafe { libc::_exit(0) }
                }
            }
        }
    }
}
