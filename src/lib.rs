//! Own OCI runtime: namespaces, cgroup v1/v2, pivot_root, overlayfs. No external runc/mount/ip commands.
//!
//! [`Runtime`] starts a process as pid 1 of new PID, mount, UTS, IPC and
//! cgroup namespaces, inside a cgroup with [`Limits`], with its root switched
//! (pivot_root) to an overlay of a read-only rootfs directory, and its
//! stdout/stderr appended to a log file. Choices follow docs/poc-runtime.md.
//!
//! This crate is the syscall boundary, so it does I/O; the decision logic that
//! can be pure (cgroup layout and limit plan) lives in [`cgroup`].
//!
//! Each container gets a persisted record (`<state_dir>/<id>/record.json`:
//! pid, the process start-time identity from `/proc/<pid>/stat`, and its
//! [`Spec`]), written before the container is released to run. A new
//! [`Runtime`] on the same state dir re-adopts those records, so containers
//! survive an agent restart instead of being orphaned (fleetr-runtime#12).
// shortcut: no network namespace (host networking) until Phase 2 networking.

pub mod cgroup;
pub mod oci;

pub use cgroup::{Layout, Limits};

use std::collections::BTreeMap;
use std::ffi::{CString, OsStr};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// cgroup group that holds all containers.
const CGROUP_PARENT: &str = "fleetr";
const STACK_SIZE: usize = 1 << 20;

/// Held while copy mode has a rootfs file open for writing and across `clone`,
/// so no child inherits a writable fd of an executable a sibling is about to
/// execve (which fails with ETXTBSY). fleetr-runtime#5.
// shortcut: only clones made by this crate take the lock; a fork elsewhere in
// the process (e.g. std::process::Command) can still race a copy. Switch to
// copying via O_CLOEXEC + a sealed memfd or overlay-only if that shows up.
static CLONE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn clone_lock() -> std::sync::MutexGuard<'static, ()> {
    CLONE_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// What to run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Spec {
    /// Directory used read-only as the container's root (an unpacked image).
    pub rootfs: PathBuf,
    /// `args[0]` is the executable's path inside the rootfs; no PATH lookup.
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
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
    cgroup: cgroup::Plan,
    dir: PathBuf,
    /// Set once the process has been reaped (or, for adopted containers,
    /// proven gone). The pid may be recycled after that, so it must never
    /// be signalled or waited on again.
    reaped: Option<State>,
}

/// Persisted per-container record file inside `<state_dir>/<id>/`.
const RECORD_FILE: &str = "record.json";

/// What [`Runtime::new`] needs to re-adopt a container after a restart.
struct Record {
    pid: i32,
    start_time: u64,
    spec: Spec,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && !id.contains(['/', '\0']) && !id.starts_with('.')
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

fn encode_record(record: &Record) -> Vec<u8> {
    let rootfs = match record.spec.rootfs.to_str() {
        Some(s) => serde_json::json!(s),
        // Non-UTF-8 paths round-trip as a byte array.
        None => serde_json::json!(record.spec.rootfs.as_os_str().as_bytes()),
    };
    serde_json::to_vec(&serde_json::json!({
        "pid": record.pid,
        "start_time": record.start_time,
        "spec": {
            "rootfs": rootfs,
            "args": record.spec.args,
            "env": record.spec.env,
            "limits": {
                "cpu_millis": record.spec.limits.cpu_millis,
                "memory_bytes": record.spec.limits.memory_bytes,
                "pids_max": record.spec.limits.pids_max,
            },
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
    let rootfs = match &spec["rootfs"] {
        serde_json::Value::String(s) => PathBuf::from(s),
        serde_json::Value::Array(bytes) => {
            let bytes: Option<Vec<u8>> = bytes
                .iter()
                .map(|b| b.as_u64().and_then(|b| u8::try_from(b).ok()))
                .collect();
            PathBuf::from(std::ffi::OsString::from_vec(
                bytes.ok_or_else(|| bad("spec.rootfs"))?,
            ))
        }
        _ => return Err(bad("spec.rootfs")),
    };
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
    Ok(Record {
        pid,
        start_time,
        spec: Spec {
            rootfs,
            args,
            env,
            limits: Limits {
                cpu_millis: limit("cpu_millis")?,
                memory_bytes: limit("memory_bytes")?,
                pids_max: limit("pids_max")?,
            },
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
        containers.insert(
            id.clone(),
            Container {
                pid: record.pid,
                start_time: record.start_time,
                adopted: true,
                cgroup: layout.plan(CGROUP_PARENT, &id, record.spec.limits),
                spec: record.spec,
                dir,
                reaped: if alive { None } else { Some(State::Exited(-1)) },
            },
        );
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
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("log"))?;
        let null = std::fs::File::open("/dev/null")?;
        let (sync_r, sync_w) = pipe()?;
        let (err_r, err_w) = pipe()?;
        let merged = merged.canonicalize()?;

        let args = ChildArgs {
            sync_r: sync_r.as_raw_fd(),
            close: [sync_w.as_raw_fd(), err_r.as_raw_fd()],
            err_w: err_w.as_raw_fd(),
            log: log.as_raw_fd(),
            null: null.as_raw_fd(),
            hostname: id.as_bytes().to_vec(),
            overlay_opts: overlay_opts.map(cstr).transpose()?,
            merged: cstr(merged.as_os_str())?,
            put_old: cstr(merged.join(".fleetr-old").as_os_str())?,
            proc_dir: cstr(merged.join("proc").as_os_str())?,
            exe: cstr(&spec.args[0])?,
            argv: spec.args.iter().map(cstr).collect::<io::Result<_>>()?,
            envp: spec
                .env
                .iter()
                .map(|(k, v)| cstr(format!("{k}={v}")))
                .collect::<io::Result<_>>()?,
        };
        let argv = nul_terminated(&args.argv);
        let envp = nul_terminated(&args.envp);
        let mut child = (args, argv, envp);
        let mut stack = vec![0u8; STACK_SIZE];
        let flags = libc::CLONE_NEWPID
            | libc::CLONE_NEWNS
            | libc::CLONE_NEWUTS
            | libc::CLONE_NEWIPC
            | libc::SIGCHLD;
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
            return Err(clone_err);
        }
        drop((sync_r, err_w));

        let cg = self.layout.plan(CGROUP_PARENT, id, spec.limits);
        // Persist the record before releasing the child: it is still
        // blocked on the sync pipe, so no crash window leaves a running
        // container without a record (a crash before this point closes
        // the pipe and the child exits without running).
        let start_time = proc_identity(pid).map(|(_, t)| t);
        let c = Container {
            pid,
            start_time: start_time.unwrap_or(0),
            adopted: false,
            spec: spec.clone(),
            cgroup: cg,
            dir,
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
                    },
                )
            });
        if let Err(e) = recorded {
            kill_and_reap(pid);
            let _ = cleanup(&c);
            return Err(e);
        }
        let joined = cgroup::apply(&c.cgroup, pid);
        if let Err(e) = joined {
            // The child is blocked waiting for the sync byte: do not wait for
            // its report, kill it first.
            kill_and_reap(pid);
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
            let _ = cleanup(&c);
            return Err(e);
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
        cleanup(c)?;
        self.containers.remove(id);
        Ok(())
    }

    /// All containers, running or exited, sorted by id.
    pub fn list(&self) -> Vec<Info> {
        self.containers
            .iter()
            .map(|(id, c)| Info {
                id: id.clone(),
                pid: c.pid,
                state: container_state(c),
            })
            .collect()
    }

    /// The file holding the container's stdout and stderr.
    pub fn log_path(&self, id: &str) -> Option<PathBuf> {
        self.containers.get(id).map(|c| c.dir.join("log"))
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
        for c in std::mem::take(&mut self.containers).into_values() {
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
            let _ = cleanup(&c);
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
            std::fs::copy(&src, &dst)?;
        }
    }
    Ok(())
}

/// Child setup steps, reported back on failure.
const STEPS: [&str; 10] = [
    "wait for cgroup join",
    "stdio",
    "unshare cgroup ns",
    "sethostname",
    "make / private",
    "mount rootfs",
    "mkdir put_old",
    "mount /proc",
    "pivot_root",
    "execve",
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
    log: i32,
    null: i32,
    hostname: Vec<u8>,
    overlay_opts: Option<CString>,
    merged: CString,
    put_old: CString,
    proc_dir: CString,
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
        if libc::dup2(a.null, 0) < 0 || libc::dup2(a.log, 1) < 0 || libc::dup2(a.log, 2) < 0 {
            return fail(1);
        }
        // After the cgroup join, so the container sees its own group as root.
        if libc::unshare(libc::CLONE_NEWCGROUP) != 0 {
            return fail(2);
        }
        if libc::sethostname(a.hostname.as_ptr().cast(), a.hostname.len()) != 0 {
            return fail(3);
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
            return fail(4);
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
            return fail(5);
        }
        for dir in [&a.put_old, &a.proc_dir] {
            if libc::mkdir(dir.as_ptr(), 0o755) != 0 && *libc::__errno_location() != libc::EEXIST {
                return fail(6);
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
            return fail(7);
        }
        if libc::syscall(libc::SYS_pivot_root, a.merged.as_ptr(), a.put_old.as_ptr()) != 0
            || libc::chdir(root) != 0
            || libc::umount2(c"/.fleetr-old".as_ptr(), libc::MNT_DETACH) != 0
            || libc::rmdir(c"/.fleetr-old".as_ptr()) != 0
        {
            return fail(8);
        }
        libc::execve(a.exe.as_ptr(), argv.as_ptr(), envp.as_ptr());
        fail(9)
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
        assert!(msg(7).contains("mount /proc"), "{}", msg(7));
        assert!(msg(8).contains("pivot_root"), "{}", msg(8));
        assert!(msg(9).contains("execve"), "{}", msg(9));
        let pos = |n: &str| STEPS.iter().position(|s| *s == n).unwrap();
        assert!(pos("mount /proc") < pos("pivot_root"));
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

    fn sample_record(pid: i32, start_time: u64) -> Record {
        Record {
            pid,
            start_time,
            spec: Spec {
                rootfs: PathBuf::from("/images/app"),
                args: vec!["/w".into(), "sleep".into()],
                env: [("GREETING".to_string(), "hi".to_string())].into(),
                limits: Limits {
                    cpu_millis: 500,
                    memory_bytes: 64 << 20,
                    pids_max: 16,
                },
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
        r[0] = 5; // mount rootfs
        r[1..].copy_from_slice(&libc::EINVAL.to_ne_bytes());
        let e = decode_child_error(&r, Path::new("/var/lib/fleetr"), RootfsMode::Overlay);
        assert!(e.to_string().contains("/var/lib/fleetr"), "{e}");
        let e = decode_child_error(&r, Path::new("/var/lib/fleetr"), RootfsMode::Copy);
        assert!(!e.to_string().contains("/var/lib/fleetr"), "{e}");
    }
}
