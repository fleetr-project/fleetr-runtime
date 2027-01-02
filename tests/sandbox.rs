//! Linux-only integration test (needs Linux namespaces/mounts/cgroups); on non-Linux targets the
//! crate compiles with the stub Runtime and this file is empty
//! (fleetr-runtime#13).
#![cfg(target_os = "linux")]

//! End-to-end sandbox tests. They need root (namespaces, mounts, cgroups) and
//! skip with a message otherwise. The workload is a static binary compiled
//! here with `rustc -C target-feature=+crt-static`, placed alone in a rootfs.

use fleetr_runtime::{
    host_veth_name, ExecError, Ipv4Net, Limits, Mount, Network, RootfsMode, Runtime, Spec, State,
    EXEC_MAX_OUTPUT_BYTES,
};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const WORKLOAD: &str = r#"
fn main() {
    let arg = std::env::args().nth(1).unwrap_or_default();
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    let procs = std::fs::read_dir("/proc").map(|d| d
        .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().parse::<u32>().is_ok())
        .count()).unwrap_or(0);
    println!("pid={} host={} procs={} env={} cwd={}", std::process::id(), host.trim(), procs,
        std::env::var("GREETING").unwrap_or_default(),
        std::env::current_dir().unwrap().display());
    eprintln!("to-stderr");
    std::fs::write("/written", "x").unwrap();
    if let Some(port) = arg.strip_prefix("listen:") {
        let listener = std::net::TcpListener::bind(("0.0.0.0", port.parse::<u16>().unwrap()))
            .unwrap_or_else(|e| panic!("bind {port}: {e}"));
        println!("listening {port}");
        use std::io::Write;
        std::io::stdout().flush().unwrap();
        for stream in listener.incoming() {
            if let Ok(mut stream) = stream {
                let _ = stream.write_all(b"hello\n");
            }
        }
        return;
    }
    if let Some(target) = arg.strip_prefix("connect:") {
        use std::io::Read;
        match std::net::TcpStream::connect(target) {
            Ok(mut stream) => {
                let mut buf = String::new();
                let _ = stream.read_to_string(&mut buf);
                println!("connected {target} got={}", buf.trim());
            }
            Err(e) => println!("connect-failed {target} {e}"),
        }
        let dev = std::fs::read_to_string("/proc/net/dev").unwrap_or_default();
        let ifaces: Vec<&str> = dev
            .lines()
            .skip(2)
            .filter_map(|l| l.split(':').next())
            .map(|n| n.trim())
            .collect();
        println!("ifaces={}", ifaces.join(","));
        return;
    }
    if arg == "mount-wait" {
        // Wait until the host-side atomic rename lands, then prove
        // the mount is read-only by trying to write into it.
        let mut cert = String::new();
        for _ in 0..1000 {
            cert = std::fs::read_to_string("/etc/ssl/fleetr/tls.crt").unwrap_or_default();
            if cert.trim() == "renewed" { break; }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let write = match std::fs::write("/etc/ssl/fleetr/evil", "x") {
            Ok(()) => "write-ok".to_string(),
            Err(e) => format!("write-err-{}", e.raw_os_error().unwrap_or(0)),
        };
        println!("cert={} {}", cert.trim(), write);
        return;
    }
    match arg.as_str() {
        "lines" | "lines-sleep" => {
            use std::io::Write;
            for i in 0..5000 {
                println!("line-{i:06}");
            }
            std::io::stdout().flush().unwrap();
            if arg == "lines-sleep" {
                loop { std::thread::sleep(std::time::Duration::from_secs(60)) }
            }
        }
        "sleep" => loop { std::thread::sleep(std::time::Duration::from_secs(60)) },
        "exit3" => std::process::exit(3),
        "spew" => {
            use std::io::Write;
            print!("{}", "x".repeat(200_000));
            std::io::stdout().flush().unwrap();
        }
        "alloc" => {
            let mut v: Vec<Vec<u8>> = Vec::new();
            loop { v.push(vec![1u8; 1 << 20]) }
        }
        _ => {}
    }
}
"#;

/// A rootfs dir holding only `/w`, the static workload. None if not root.
fn rootfs() -> Option<&'static Path> {
    // SAFETY: plain syscall without arguments.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("skipping: sandbox tests need root (namespaces, mounts, cgroups)");
        return None;
    }
    static ROOTFS: OnceLock<PathBuf> = OnceLock::new();
    Some(ROOTFS.get_or_init(|| {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("workload");
        let root = dir.join("rootfs");
        std::fs::create_dir_all(&root).unwrap();
        // A re-executed child (see `run_in_userns`) reuses the parent's build:
        // rebuilding would replace the binary under concurrently running tests.
        if std::env::var_os(USERNS_CHILD).is_some() && root.join("w").exists() {
            return root;
        }
        let src = dir.join("w.rs");
        std::fs::write(&src, WORKLOAD).unwrap();
        let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
        let out = std::process::Command::new(rustc)
            .args(["-O", "-C", "target-feature=+crt-static", "-o"])
            .arg(root.join("w"))
            .arg(&src)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        root
    }))
}

fn spec(rootfs: &Path, arg: &str) -> Spec {
    Spec {
        rootfs: rootfs.to_path_buf(),
        args: vec!["/w".into(), arg.into()],
        env: [("GREETING".to_string(), "hi".to_string())].into(),
        working_dir: PathBuf::new(),
        limits: Limits::default(),
        network: Network::Host,
        pod: None,
        container: None,
        dns_server: None,
        mounts: Vec::new(),
    }
}

fn runtime(name: &str) -> (Runtime, PathBuf) {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("state-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    (Runtime::new(&dir).unwrap(), dir)
}

/// Unique per test process, so parallel or repeated runs never share a cgroup.
fn id(name: &str) -> String {
    format!("{name}-{}", std::process::id())
}

fn wait_exit(rt: &Runtime, id: &str) -> i32 {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let info = rt.list().into_iter().find(|i| i.id == id).expect("listed");
        if let State::Exited(code) = info.state {
            return code;
        }
        assert!(Instant::now() < deadline, "{id} did not exit");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap()
}

fn run_to_completion(mode: Option<RootfsMode>, name: &str) {
    let Some(root) = rootfs() else { return };
    let (mut rt, _) = runtime(name);
    if let Some(m) = mode {
        rt.rootfs_mode = m;
    }
    let host_before = hostname();
    let id = id(name);
    rt.start(&id, &spec(root, "")).unwrap();
    assert_eq!(wait_exit(&rt, &id), 0);
    let log = std::fs::read_to_string(rt.log_path(&id).unwrap()).unwrap();
    assert!(
        log.contains(&format!("pid=1 host={id} procs=1 env=hi")),
        "log: {log}"
    );
    assert!(log.contains("to-stderr"), "log: {log}");
    assert!(
        !root.join("written").exists(),
        "write leaked into the rootfs"
    );
    assert_eq!(hostname(), host_before);
    rt.stop(&id, Duration::ZERO).unwrap();
}

#[test]
fn runs_isolated_on_overlay_and_logs_to_file() {
    run_to_completion(None, "overlay");
}

/// fleetr-runtime#69: a read-only bind mount delivers the host
/// directory at the target (created in the writable rootfs, absent
/// from the image), a host-side atomic rename inside the source is
/// visible to the running container (cert renewal), and writing
/// into the mount fails. The write assertion is what fails if the
/// read-only remount is skipped: a plain bind mount is writable.
fn read_only_bind_mount(mode: Option<RootfsMode>, name: &str) {
    let Some(root) = rootfs() else { return };
    let (mut rt, _) = runtime(name);
    if let Some(m) = mode {
        rt.rootfs_mode = m;
    }
    let source = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("certs-{name}"));
    let _ = std::fs::remove_dir_all(&source);
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(source.join("tls.crt"), "initial\n").unwrap();
    let id = id(name);
    let mut spec = spec(root, "mount-wait");
    spec.mounts = vec![Mount {
        source: source.clone(),
        target: PathBuf::from("/etc/ssl/fleetr"),
        read_only: true,
    }];
    rt.start(&id, &spec).unwrap();
    // Renewal by atomic rename on the host side.
    std::fs::write(source.join("tls.crt.tmp"), "renewed\n").unwrap();
    std::fs::rename(source.join("tls.crt.tmp"), source.join("tls.crt")).unwrap();
    assert_eq!(wait_exit(&rt, &id), 0);
    let log = std::fs::read_to_string(rt.log_path(&id).unwrap()).unwrap();
    assert!(log.contains("cert=renewed"), "log: {log}");
    assert!(
        log.contains("write-err-"),
        "mount must be read-only, log: {log}"
    );
    assert!(
        !source.join("evil").exists(),
        "write leaked into the source"
    );
    rt.stop(&id, Duration::ZERO).unwrap();
    let _ = std::fs::remove_dir_all(&source);
}

#[test]
fn read_only_bind_mount_on_overlay() {
    read_only_bind_mount(None, "mount-overlay");
}

#[test]
fn read_only_bind_mount_on_copy() {
    read_only_bind_mount(Some(RootfsMode::Copy), "mount-copy");
}

#[test]
fn runs_on_copy_fallback() {
    run_to_completion(Some(RootfsMode::Copy), "copy");
}

/// fleetr-runtime#67: container output goes through the FIFO reader
/// into the bounded log file and drains exactly once, including the
/// final output of an exited container (the reader is joined before
/// the drain returns it); stopping joins the reader, and the same id
/// restarts cleanly with no leaked thread or fd wedging the FIFO.
#[test]
fn log_capture_drains_exactly_once_and_restarts_same_id() {
    let Some(root) = rootfs() else { return };
    let (mut rt, state) = runtime("log-capture");
    let id = id("log-capture");
    rt.start(&id, &spec(root, "lines")).unwrap();
    assert_eq!(wait_exit(&rt, &id), 0);
    let out = String::from_utf8(rt.take_log_output(&id).unwrap()).unwrap();
    let lines: Vec<&str> = out.lines().filter(|l| l.starts_with("line-")).collect();
    assert_eq!(lines.len(), 5000, "every line drained exactly once");
    for (i, l) in lines.iter().enumerate() {
        assert_eq!(*l, format!("line-{i:06}"), "lines in order, none lost");
    }
    assert!(
        rt.take_log_output(&id).unwrap().is_empty(),
        "no duplicate drain"
    );
    assert_eq!(
        std::fs::metadata(rt.log_path(&id).unwrap()).unwrap().len(),
        0,
        "drain truncates the bounded log file"
    );
    rt.stop(&id, Duration::ZERO).unwrap();
    assert!(!state.join(&id).exists());

    // Restart the same id: a leaked reader thread or FIFO fd from
    // the first run would wedge or steal this run's output.
    rt.start(&id, &spec(root, "lines-sleep")).unwrap();
    let log = wait_log(&rt, &id, "line-004999");
    assert!(log.contains("line-000000"), "log: {log}");
    let out = String::from_utf8(rt.take_log_output(&id).unwrap()).unwrap();
    assert_eq!(
        out.lines().filter(|l| l.starts_with("line-")).count(),
        5000,
        "second run drains its own output exactly once"
    );
    rt.stop(&id, Duration::from_secs(2)).unwrap();
    assert!(rt.list().is_empty());
    assert!(!state.join(&id).exists());
}

#[test]
fn reports_exit_code() {
    let Some(root) = rootfs() else { return };
    let (mut rt, _) = runtime("exit");
    let id = id("exit");
    rt.start(&id, &spec(root, "exit3")).unwrap();
    assert_eq!(wait_exit(&rt, &id), 3);
}

#[test]
fn stop_kills_and_cleans_up() {
    let Some(root) = rootfs() else { return };
    let (mut rt, state) = runtime("stop");
    let id = id("stop");
    let mut s = spec(root, "sleep");
    s.limits = Limits {
        cpu_millis: 500,
        memory_bytes: 64 << 20,
        pids_max: 16,
    };
    rt.start(&id, &s).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let info = rt.list().pop().unwrap();
    assert_eq!(info.state, State::Running);

    let cg = rt.layout().plan("fleetr", &id, s.limits);
    assert!(!cg.procs.is_empty(), "no cgroup controllers detected");
    for p in &cg.procs {
        let pids = std::fs::read_to_string(p).unwrap();
        assert_eq!(pids.trim(), info.pid.to_string(), "{}", p.display());
    }
    for (file, value) in &cg.writes {
        if !file.ends_with("cgroup.subtree_control") {
            assert_eq!(
                std::fs::read_to_string(file).unwrap().trim(),
                value,
                "{}",
                file.display()
            );
        }
    }

    rt.stop(&id, Duration::from_millis(100)).unwrap();
    assert!(rt.list().is_empty());
    assert!(!state.join(&id).exists());
    for p in &cg.procs {
        assert!(
            !p.parent().unwrap().exists(),
            "cgroup left: {}",
            p.display()
        );
    }
    // SAFETY: signal 0 only checks that the pid exists.
    assert_eq!(unsafe { libc::kill(info.pid, 0) }, -1);
}

#[test]
fn memory_limit_kills_the_workload() {
    let Some(root) = rootfs() else { return };
    let (mut rt, _) = runtime("oom");
    if !rt
        .layout()
        .plan(
            "fleetr",
            "x",
            Limits {
                memory_bytes: 1,
                ..Limits::default()
            },
        )
        .writes
        .iter()
        .any(|(f, _)| f.to_string_lossy().contains("memory"))
    {
        eprintln!("skipping: no memory controller on this host");
        return;
    }
    let id = id("oom");
    let mut s = spec(root, "alloc");
    s.limits.memory_bytes = 32 << 20;
    rt.start(&id, &s).unwrap();
    // SIGKILL from the OOM killer.
    assert_eq!(wait_exit(&rt, &id), 128 + libc::SIGKILL);
}

#[test]
fn rejects_duplicates_unknown_ids_and_bad_executables() {
    let Some(root) = rootfs() else { return };
    let (mut rt, state) = runtime("errors");
    let id = id("errors");
    rt.start(&id, &spec(root, "sleep")).unwrap();
    let dup = rt.start(&id, &spec(root, "sleep")).unwrap_err();
    assert_eq!(dup.kind(), ErrorKind::AlreadyExists);
    assert_eq!(
        rt.stop("nope", Duration::ZERO).unwrap_err().kind(),
        ErrorKind::NotFound
    );
    rt.stop(&id, Duration::ZERO).unwrap();

    let mut bad = spec(root, "");
    bad.args[0] = "/missing".into();
    let e = rt.start(&id, &bad).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::NotFound);
    assert!(e.to_string().contains("execve"), "{e}");
    assert!(rt.list().is_empty());
    assert!(!state.join(&id).exists());
}

/// Regression for fleetr-runtime#5: concurrent copy-mode starts in one process
/// must not hit ETXTBSY from a sibling clone inheriting a copy's write fd.
#[test]
fn concurrent_copy_starts_never_hit_etxtbsy() {
    let Some(root) = rootfs() else { return };
    let threads: Vec<_> = (0..8)
        .map(|t| {
            std::thread::spawn(move || {
                let name = format!("burst{t}");
                let (mut rt, _) = runtime(&name);
                rt.rootfs_mode = RootfsMode::Copy;
                for i in 0..10 {
                    let id = id(&format!("{name}-{i}"));
                    rt.start(&id, &spec(root, "")).unwrap();
                    assert_eq!(wait_exit(&rt, &id), 0);
                    rt.stop(&id, Duration::ZERO).unwrap();
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
}

/// Pins the namespace set: a mutation that drops any one of them (or starts
/// isolating the network) must fail here.
#[test]
fn uses_own_namespaces() {
    let Some(root) = rootfs() else { return };
    let (mut rt, _) = runtime("ns");
    let id = id("ns");
    rt.start(&id, &spec(root, "sleep")).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let pid = rt.list().pop().unwrap().pid;
    let link = |who: &str, ns: &str| std::fs::read_link(format!("/proc/{who}/ns/{ns}"));
    let mut differs = Vec::new();
    for ns in ["pid", "mnt", "uts", "ipc", "cgroup"] {
        let theirs = link(&pid.to_string(), ns).unwrap();
        let ours = link("self", ns).unwrap();
        if theirs == ours {
            differs.push(ns);
        }
    }
    // The default Network::Host shares the host netns (per-Pod netns
    // is opt-in at this layer; the agent chooses it); the netns test
    // below pins the isolated mode.
    let net_same = link(&pid.to_string(), "net").unwrap() == link("self", "net").unwrap();
    rt.stop(&id, Duration::ZERO).unwrap();
    assert!(
        differs.is_empty(),
        "namespaces shared with host: {differs:?}"
    );
    assert!(
        net_same,
        "net namespace changed; update this test deliberately"
    );
}

/// Start and stop many containers with limits (so the memory controller
/// charges them) and require every stop to succeed and leave no cgroup behind.
/// Regression test for fleetr-project/fleetr-runtime#6 (EBUSY on cgroup rmdir).
#[test]
fn repeated_start_stop_leaves_no_cgroup() {
    let Some(root) = rootfs() else { return };
    let (mut rt, _) = runtime("loop");
    let limits = Limits {
        cpu_millis: 500,
        memory_bytes: 64 << 20,
        pids_max: 16,
    };
    for i in 0..200 {
        let id = format!("{}-{i}", id("loop"));
        let mut s = spec(root, "sleep");
        s.limits = limits;
        rt.start(&id, &s).unwrap();
        let cg = rt.layout().plan("fleetr", &id, limits);
        assert!(!cg.procs.is_empty(), "no cgroup controllers detected");
        rt.stop(&id, Duration::ZERO)
            .unwrap_or_else(|e| panic!("stop #{i} failed: {e}"));
        assert!(rt.list().is_empty());
        for p in &cg.procs {
            assert!(
                !p.parent().unwrap().exists(),
                "cgroup left after stop #{i}: {}",
                p.display()
            );
        }
    }
}

/// When the cgroup cannot be removed (a stray child group keeps it busy), `stop`
/// reports the error but keeps the container registered, and a second `stop`
/// finishes the cleanup once the obstacle is gone.
#[test]
fn failed_cgroup_removal_can_be_retried() {
    let Some(root) = rootfs() else { return };
    let (mut rt, state) = runtime("retry");
    let id = id("retry");
    let limits = Limits {
        cpu_millis: 500,
        memory_bytes: 64 << 20,
        pids_max: 16,
    };
    let mut s = spec(root, "sleep");
    s.limits = limits;
    rt.start(&id, &s).unwrap();
    let cg = rt.layout().plan("fleetr", &id, limits);
    assert!(!cg.procs.is_empty(), "no cgroup controllers detected");
    let leaf = cg.procs[0].parent().unwrap().to_path_buf();
    let obstacle = leaf.join("obstacle");
    std::fs::create_dir(&obstacle).unwrap();

    let err = rt.stop(&id, Duration::ZERO).unwrap_err();
    assert!(err.to_string().contains("busy") || err.raw_os_error() == Some(libc::EBUSY));
    let info = rt.list().pop().expect("container stays registered");
    assert_eq!(info.id, id);
    assert!(matches!(info.state, State::Exited(_)), "{:?}", info.state);

    std::fs::remove_dir(&obstacle).unwrap();
    rt.stop(&id, Duration::ZERO).unwrap();
    assert!(rt.list().is_empty());
    assert!(!state.join(&id).exists());
    for p in &cg.procs {
        assert!(!p.parent().unwrap().exists(), "{}", p.display());
    }
}

/// A failing cgroup apply must make `start` return `Err` promptly, not hang
/// (fleetr-runtime#9), and clean up after itself.
#[test]
fn failed_cgroup_apply_returns_err_instead_of_hanging() {
    let Some(rootfs) = rootfs() else { return };
    let (tx, rx) = std::sync::mpsc::channel();
    let name = id("apply-fails");
    let rootfs = rootfs.to_path_buf();
    std::thread::spawn(move || {
        let (rt, dir) = runtime("apply-fails");
        // A root that does not exist: creating the group directories fails.
        let layout = fleetr_runtime::Layout::V2 {
            root: dir.join("no-such-cgroup-root"),
            controllers: vec![],
        };
        let mut rt = rt.with_cgroup_layout(layout);
        let started = rt.start(&name, &spec(&rootfs, "sleep"));
        let _ = tx.send((started.is_err(), rt.list().len(), dir.join(&name).exists()));
    });
    let (is_err, listed, leftover_dir) = rx
        .recv_timeout(Duration::from_secs(20))
        .expect("start hung after a failed cgroup apply");
    assert!(is_err, "start must fail when the cgroup cannot be set up");
    assert_eq!(listed, 0, "a failed start must not stay registered");
    // The child is killed and reaped (waitpid) before `start` returns, so a
    // cleaned-up state dir shows the failure path ran to the end.
    assert!(!leftover_dir, "a failed start must clean up its state dir");
}

/// Env var that marks the re-executed test binary running inside the new
/// user + mount namespace.
const USERNS_CHILD: &str = "FLEETR_TEST_USERNS_CHILD";

/// Env var set by the bridge-e2e CI workflow (fleetr-runtime#32): when
/// present, `pod_netns_veth_bridge_end_to_end` must actually run — every
/// skip path panics instead of returning, so a bridge-less runner fails
/// instead of reporting green-with-skip. The child inherits it from the
/// parent's environment.
const REQUIRE_BRIDGE: &str = "FLEETR_REQUIRE_BRIDGE";

fn require_bridge_from(value: Option<&std::ffi::OsStr>) -> bool {
    value.is_some_and(|v| v != "0")
}

fn bridge_required() -> bool {
    require_bridge_from(std::env::var_os(REQUIRE_BRIDGE).as_deref())
}

#[test]
fn require_bridge_env_parsing() {
    use std::ffi::OsStr;
    assert!(!require_bridge_from(None));
    assert!(!require_bridge_from(Some(OsStr::new("0"))));
    assert!(require_bridge_from(Some(OsStr::new("1"))));
    assert!(require_bridge_from(Some(OsStr::new("yes"))));
}

/// Runs `test` (an exact test name of this binary) in a fresh mount namespace
/// with a clean proc mounted, then in a non-init user namespace, so that the
/// inherited `/proc` mount is locked, as in a nested sandbox. Returns the
/// child's exit status and output.
fn run_in_userns(test: &str, extra_setup: fn(), netns: bool) -> std::process::Output {
    use std::os::unix::process::CommandExt;
    let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
    cmd.args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(USERNS_CHILD, "1");
    // SAFETY: runs in the forked child before exec, single-threaded, and only
    // calls async-signal-safe libc functions (plus `extra_setup`, which also
    // only makes syscalls).
    unsafe {
        cmd.pre_exec(move || {
            let check = |rc: libc::c_int| {
                if rc == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            };
            check(libc::unshare(libc::CLONE_NEWNS))?;
            check(libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            ))?;
            check(libc::mount(
                c"proc".as_ptr(),
                c"/proc".as_ptr(),
                c"proc".as_ptr(),
                0,
                std::ptr::null(),
            ))?;
            extra_setup();
            check(libc::unshare(libc::CLONE_NEWUSER))?;
            for (path, map) in [
                (c"/proc/self/setgroups", &b"deny"[..]),
                (c"/proc/self/uid_map", &b"0 0 1"[..]),
                (c"/proc/self/gid_map", &b"0 0 1"[..]),
            ] {
                let fd = libc::open(path.as_ptr(), libc::O_WRONLY);
                if fd < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let n = libc::write(fd, map.as_ptr().cast(), map.len());
                libc::close(fd);
                if n != map.len() as isize {
                    return Err(std::io::Error::last_os_error());
                }
            }
            // After the user namespace, so the new netns is owned by it
            // and bridge/veth creation inside is permitted where the
            // kernel supports it.
            if netns {
                check(libc::unshare(libc::CLONE_NEWNET))?;
            }
            Ok(())
        });
    }
    cmd.output().unwrap()
}

fn no_extra_setup() {}

/// Body of the container run inside the user namespace: the workload must see
/// its own proc (`procs=1`) and be able to read `/proc/sys/kernel/hostname`.
#[test]
fn proc_mounts_in_nested_user_namespace() {
    if std::env::var_os(USERNS_CHILD).is_none() {
        // Outer run: re-execute this very test inside the namespaces.
        if rootfs().is_none() {
            return;
        }
        let out = run_in_userns(
            "proc_mounts_in_nested_user_namespace",
            no_extra_setup,
            false,
        );
        assert!(
            out.status.success(),
            "stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }
    let root = rootfs().expect("root inside the user namespace");
    let (mut rt, _) = runtime("userns");
    let id = id("userns");
    rt.start(&id, &spec(root, "")).unwrap();
    assert_eq!(wait_exit(&rt, &id), 0);
    let log = std::fs::read_to_string(rt.log_path(&id).unwrap()).unwrap();
    assert!(
        log.contains(&format!("pid=1 host={id} procs=1 env=hi")),
        "log: {log}"
    );
    rt.stop(&id, Duration::ZERO).unwrap();
}

/// Masks `/proc/interrupts` with a bind of `/dev/null` (Docker-style) before
/// the user namespace is entered, which locks the mask.
fn mask_proc_file() {
    // SAFETY: syscall boundary; both paths are NUL-terminated literals.
    unsafe {
        libc::mount(
            c"/dev/null".as_ptr(),
            c"/proc/interrupts".as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        );
    }
}

/// With a masked parent `/proc` the kernel refuses a fresh proc mount in any
/// order. The runtime must say why instead of a bare EPERM.
#[test]
fn masked_parent_proc_gives_a_clear_error() {
    if std::env::var_os(USERNS_CHILD).is_none() {
        if rootfs().is_none() {
            return;
        }
        let out = run_in_userns(
            "masked_parent_proc_gives_a_clear_error",
            mask_proc_file,
            false,
        );
        assert!(
            out.status.success(),
            "stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }
    let root = rootfs().expect("root inside the user namespace");
    let (mut rt, _) = runtime("masked");
    let err = rt.start(&id("masked"), &spec(root, "")).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("mount /proc"), "{msg}");
    assert!(msg.contains("masked paths"), "{msg}");
}

#[test]
fn rejects_symlinked_proc_in_rootfs() {
    let Some(root) = rootfs() else { return };
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("symlink-proc-rootfs");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::copy(root.join("w"), dir.join("w")).unwrap();
    std::os::unix::fs::symlink("/tmp/x", dir.join("proc")).unwrap();
    let (mut rt, _) = runtime("symproc");
    let err = rt.start(&id("symproc"), &spec(&dir, "")).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{err}");
    assert!(err.to_string().contains("symlink"), "{err}");
    assert!(rt.list().is_empty());
}

/// fleetr-runtime#12: a container started by one `Runtime` is re-adopted by
/// a new `Runtime` on the same state dir after the first dies without
/// cleanup (`mem::forget` skips `Drop`, like an agent SIGKILL): listed
/// Running with the same pid, spec and log reachable, its id refused for a
/// new start, and `stop` on the new instance terminates it.
#[test]
fn readopts_container_after_runtime_death() {
    let Some(root) = rootfs() else { return };
    let (mut rt, state) = runtime("readopt");
    let id = id("readopt");
    let s = spec(root, "sleep");
    rt.start(&id, &s).unwrap();
    let pid = rt.list().pop().unwrap().pid;
    assert!(state.join(&id).join("record.json").exists());
    std::mem::forget(rt);

    let mut rt = Runtime::new(&state).unwrap();
    let info = rt.list().pop().expect("adopted container is listed");
    assert_eq!(info.id, id);
    assert_eq!(info.pid, pid);
    assert_eq!(info.state, State::Running);
    assert_eq!(rt.spec(&id), Some(&s));
    assert!(rt.log_path(&id).unwrap().exists());
    // The adopted id cannot be reused while it is still running.
    let dup = rt.start(&id, &s).unwrap_err();
    assert_eq!(dup.kind(), ErrorKind::AlreadyExists);
    assert!(state.join(&id).join("record.json").exists());

    rt.stop(&id, Duration::from_secs(2)).unwrap();
    assert!(rt.list().is_empty());
    assert!(!state.join(&id).exists());
    // The process is gone or a zombie: it is still this test process's
    // child (the forgotten runtime never reaped it), so reap it here; in a
    // real agent restart its parent is init, which reaps it.
    let mut status = 0;
    // SAFETY: `pid` is our child; waitpid reaps it (or fails if already gone).
    let reaped = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
    assert!(reaped == pid || reaped == -1, "waitpid returned {reaped}");
    if reaped == 0 {
        // Still running would mean stop did not terminate it.
        panic!("adopted container pid {pid} still running after stop");
    }
}

#[test]
fn working_dir_is_the_container_cwd_and_must_be_absolute() {
    let Some(root) = rootfs() else { return };
    std::fs::create_dir_all(root.join("app")).unwrap();
    let (mut rt, _) = runtime("workdir");

    // A relative working_dir is rejected before anything starts.
    let mut s = spec(root, "");
    s.working_dir = PathBuf::from("app");
    let err = rt.start(&id("workdir-rel"), &s).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{err}");
    assert!(rt.list().is_empty());

    // An absolute one becomes the workload's cwd inside the rootfs.
    s.working_dir = PathBuf::from("/app");
    let id = id("workdir");
    rt.start(&id, &s).unwrap();
    assert_eq!(wait_exit(&rt, &id), 0);
    let log = std::fs::read_to_string(rt.log_path(&id).unwrap()).unwrap();
    assert!(log.contains("cwd=/app"), "log: {log}");
    rt.stop(&id, Duration::ZERO).unwrap();
}

fn iface_exists(name: &str) -> bool {
    std::fs::read_to_string("/proc/net/dev")
        .map(|dev| {
            dev.lines()
                .skip(2)
                .any(|l| l.split(':').next().map(str::trim) == Some(name))
        })
        .unwrap_or(false)
}

/// Poll a container log until it contains `needle`.
fn wait_log(rt: &Runtime, id: &str, needle: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let log = std::fs::read_to_string(rt.log_path(id).unwrap()).unwrap_or_default();
        if log.contains(needle) {
            return log;
        }
        assert!(
            Instant::now() < deadline,
            "log of {id} never contained {needle:?}: {log}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// fleetr-runtime#28 acceptance, run inside a fresh user+net namespace
/// so the bridge and veths live in a throwaway netns: two Pods bind the
/// same TCP port simultaneously, Pod A reaches Pod B by IP, a Join
/// sibling shares Pod A's localhost and sees only lo+eth0, and stopping
/// the Pods leaves no orphan host veth (the bridge stays). Skips with a
/// stated reason where bridge creation is not permitted (e.g. a kernel
/// without CONFIG_BRIDGE, as in the dev VM — see the PoC comment on the
/// Issue); on a normal node kernel this is the root-Linux verification.
#[test]
fn pod_netns_veth_bridge_end_to_end() {
    if std::env::var_os(USERNS_CHILD).is_none() {
        if rootfs().is_none() {
            assert!(
                !bridge_required(),
                "{REQUIRE_BRIDGE} is set but the test is not running as root; \
                 the bridge path was NOT verified"
            );
            return;
        }
        let out = run_in_userns("pod_netns_veth_bridge_end_to_end", no_extra_setup, true);
        // Forward the child's output: its skip message otherwise stays
        // captured here and never reaches the CI log (fleetr-runtime#32).
        eprint!("{}", String::from_utf8_lossy(&out.stdout));
        eprint!("{}", String::from_utf8_lossy(&out.stderr));
        assert!(
            out.status.success(),
            "stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }
    let root = rootfs().expect("root inside the user namespace");
    let (mut rt, _state) = runtime("podnet");
    let slice = Ipv4Net::new("10.244.250.0".parse().unwrap(), 24).unwrap();
    let gateway: std::net::Ipv4Addr = "10.244.250.1".parse().unwrap();
    // No bridge yet: a New start fails visibly, never a silent
    // host-network fallback, and registers nothing.
    let mut early = spec(root, "sleep");
    early.pod = Some(id("earlypod"));
    early.network = Network::New {
        ip: "10.244.250.2".parse().unwrap(),
        gateway,
        prefix_len: 24,
        mtu: 1500,
    };
    let err = rt.start(&id("early"), &early).unwrap_err();
    assert!(err.to_string().contains("fleetr0"), "{err}");
    assert!(rt.list().is_empty());
    // Cluster IPs need the bridge too (fleetr#121): syncing before
    // ensure_bridge fails visibly instead of inventing an interface.
    let cluster: std::collections::BTreeSet<std::net::Ipv4Addr> =
        ["10.96.0.1".parse().unwrap()].into_iter().collect();
    assert_eq!(
        rt.sync_cluster_ips(&cluster).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
    if let Err(e) = rt.ensure_bridge(slice, gateway, 1500) {
        // Skip only where bridge creation is impossible here (no
        // CONFIG_BRIDGE -> Unsupported, no CAP_NET_ADMIN ->
        // PermissionDenied). Any other error is a real regression on a
        // bridge-capable node and must fail, not skip green.
        assert!(
            matches!(
                e.kind(),
                std::io::ErrorKind::Unsupported | std::io::ErrorKind::PermissionDenied
            ),
            "ensure_bridge failed for a reason other than missing bridge support: {e}"
        );
        assert!(
            !bridge_required(),
            "{REQUIRE_BRIDGE} is set but ensure_bridge is not permitted here: {e}; \
             the bridge path was NOT verified"
        );
        eprintln!("skipping pod networking test: ensure_bridge not permitted here: {e}");
        return;
    }
    // Idempotent: a second ensure (agent reconcile tick) also succeeds.
    rt.ensure_bridge(slice, gateway, 1500).unwrap();
    // Service cluster IP as a /32 on the bridge (fleetr#121): the first
    // sync reports it added (the proxy binds/rebinds its listener), the
    // steady-state sync reports nothing, the address is local enough to
    // listen on, and syncing the empty set (Service deleted) removes it
    // so the address is no longer local.
    assert_eq!(rt.sync_cluster_ips(&cluster).unwrap(), cluster);
    assert!(rt.sync_cluster_ips(&cluster).unwrap().is_empty());
    let listener = std::net::TcpListener::bind("10.96.0.1:0").unwrap();
    drop(listener);
    assert!(rt
        .sync_cluster_ips(&std::collections::BTreeSet::new())
        .unwrap()
        .is_empty());
    assert!(std::net::TcpListener::bind("10.96.0.1:0").is_err());

    let pod_spec = |pod: &str, ip: &str, arg: &str| {
        let mut s = spec(root, arg);
        s.pod = Some(pod.to_string());
        s.container = Some("main".into());
        s.network = Network::New {
            ip: ip.parse().unwrap(),
            gateway,
            prefix_len: 24,
            mtu: 1500,
        };
        s
    };
    let (pod_a, pod_b) = (id("poda"), id("podb"));
    let (a_id, b_id) = (format!("{pod_a}.main"), format!("{pod_b}.main"));
    // Same port in two Pods: only possible with separate netns.
    rt.start(&a_id, &pod_spec(&pod_a, "10.244.250.2", "listen:8080"))
        .unwrap();
    rt.start(&b_id, &pod_spec(&pod_b, "10.244.250.3", "listen:8080"))
        .unwrap();
    wait_log(&rt, &a_id, "listening 8080");
    wait_log(&rt, &b_id, "listening 8080");
    // Host veths exist under their deterministic names, bridge too.
    // (/proc/net/dev, not /sys/class/net: sysfs here was mounted in the
    // parent netns and would list its interfaces, not this netns's.)
    for pod in [&pod_a, &pod_b] {
        assert!(iface_exists(&host_veth_name(pod)), "host veth for {pod}");
    }
    assert!(iface_exists("fleetr0"));
    // The host (gateway netns) reaches Pod B by IP through the bridge.
    {
        use std::io::Read;
        let mut stream = std::net::TcpStream::connect("10.244.250.3:8080").unwrap();
        let mut buf = String::new();
        stream.read_to_string(&mut buf).unwrap();
        assert_eq!(buf.trim(), "hello");
    }
    // A Join sibling of Pod A shares its netns: it reaches Pod B by IP,
    // reaches Pod A's listener on localhost, and sees only lo+eth0.
    let join_id = format!("{pod_a}.side");
    let mut join = spec(root, "connect:10.244.250.3:8080");
    join.pod = Some(pod_a.clone());
    join.container = Some("side".into());
    join.network = Network::Join {
        sibling_id: a_id.clone(),
    };
    rt.start(&join_id, &join).unwrap();
    assert_eq!(wait_exit(&rt, &join_id), 0);
    let log = wait_log(&rt, &join_id, "connected 10.244.250.3:8080");
    assert!(log.contains("got=hello"), "{log}");
    assert!(log.contains("ifaces=lo,eth0"), "{log}");
    rt.stop(&join_id, Duration::ZERO).unwrap();
    // Stopping the side container must not delete Pod A's host veth
    // while its main container still holds the netns.
    assert!(iface_exists(&host_veth_name(&pod_a)));

    let mut join_local = join.clone();
    join_local.args = vec!["/w".into(), "connect:127.0.0.1:8080".into()];
    rt.start(&join_id, &join_local).unwrap();
    assert_eq!(wait_exit(&rt, &join_id), 0);
    let log = wait_log(&rt, &join_id, "connected 127.0.0.1:8080");
    assert!(log.contains("got=hello"), "{log}");
    rt.stop(&join_id, Duration::ZERO).unwrap();

    rt.stop(&a_id, Duration::ZERO).unwrap();
    rt.stop(&b_id, Duration::ZERO).unwrap();
    // No orphan veths; the bridge is never deleted by the runtime.
    for pod in [&pod_a, &pod_b] {
        assert!(
            !iface_exists(&host_veth_name(pod)),
            "orphan host veth for {pod}"
        );
    }
    assert!(iface_exists("fleetr0"));
}

/// fleetr-runtime#61: exec runs inside the running container's
/// namespaces/root with its env, reports exit status and bounded
/// output, distinguishes not-found/timeout/not-running, and kills a
/// timed-out command instead of leaving it in the container.
#[test]
fn exec_runs_inside_running_container() {
    let Some(root) = rootfs() else { return };
    let (mut rt, _) = runtime("exec");
    let id = id("exec");

    // Unknown container and bad requests are typed errors, and
    // nothing runs for them.
    assert!(matches!(
        rt.exec(&id, &["/w".into()], Duration::from_secs(1)),
        Err(ExecError::NotRunning(_))
    ));
    assert!(matches!(
        rt.exec(&id, &[], Duration::from_secs(1)),
        Err(ExecError::InvalidInput(_))
    ));

    let mut container_spec = spec(root, "sleep");
    container_spec
        .env
        .insert("PATH".to_string(), "/".to_string());
    rt.start(&id, &container_spec).unwrap();

    // Exit status, stdout/stderr, container hostname (UTS ns), env,
    // and a PID inside the container's PID namespace (not pid 1,
    // which is the workload itself).
    let out = match rt.exec(&id, &["/w".into(), "exit3".into()], Duration::from_secs(5)) {
        Ok(out) => out,
        Err(ExecError::NamespaceEntry(msg)) => {
            // Environment cannot enter namespaces (the dev VM's
            // seccomp profile refuses setns outright): the typed
            // degradation is the assertion (fleetr-runtime#61),
            // unless the exec e2e workflow demands real entry.
            assert!(
                std::env::var_os("FLEETR_REQUIRE_EXEC").is_none(),
                "FLEETR_REQUIRE_EXEC set but namespace entry refused: {msg}"
            );
            eprintln!("skipping exec assertions: namespace entry refused: {msg}");
            rt.stop(&id, Duration::ZERO).unwrap();
            return;
        }
        Err(e) => panic!("exec /w exit3: {e}"),
    };
    assert_eq!(out.exit_code, 3);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(&format!("host={id}")), "{stdout}");
    assert!(stdout.contains("env=hi"), "{stdout}");
    assert!(stdout.contains("cwd=/"), "{stdout}");
    let exec_pid: u32 = stdout
        .split_whitespace()
        .find_map(|f| f.strip_prefix("pid="))
        .and_then(|p| p.parse().ok())
        .expect("workload prints its pid");
    assert!(
        exec_pid > 1,
        "exec pid {exec_pid} must not be container pid 1"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("to-stderr"),
        "stderr captured separately"
    );
    assert!(!out.stdout_truncated && !out.stderr_truncated);

    // Bare names resolve on the container's PATH (here `/`).
    let out = rt
        .exec(&id, &["w".into(), "exit3".into()], Duration::from_secs(5))
        .unwrap();
    assert_eq!(out.exit_code, 3);

    // Missing commands are CommandNotFound, by path and by PATH.
    for argv in [vec!["/nope".to_string()], vec!["nope-cmd".to_string()]] {
        assert!(
            matches!(
                rt.exec(&id, &argv, Duration::from_secs(5)),
                Err(ExecError::CommandNotFound(_))
            ),
            "{argv:?} must be CommandNotFound"
        );
    }

    // Output is bounded: excess is drained and flagged, and the
    // command still completes instead of blocking on a full pipe.
    let out = rt
        .exec(&id, &["/w".into(), "spew".into()], Duration::from_secs(5))
        .unwrap();
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout.len(), EXEC_MAX_OUTPUT_BYTES);
    assert!(out.stdout_truncated);

    // Timeout kills the command: partial output is carried, the
    // call returns promptly, and no sleeper is left behind (the
    // next exec sees exactly pid 1 plus itself in /proc).
    let started = Instant::now();
    let err = rt
        .exec(
            &id,
            &["/w".into(), "sleep".into()],
            Duration::from_millis(300),
        )
        .unwrap_err();
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "timeout must not hang"
    );
    match err {
        ExecError::Timeout { stdout, .. } => {
            assert!(
                String::from_utf8_lossy(&stdout).contains("pid="),
                "partial output carried on timeout"
            );
        }
        other => panic!("expected Timeout, got {other:?}"),
    }
    let out = rt
        .exec(&id, &["/w".into(), "exit3".into()], Duration::from_secs(5))
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("procs=2"),
        "timed-out command left behind: {stdout}"
    );

    // A stopped container is NotRunning again.
    rt.stop(&id, Duration::ZERO).unwrap();
    assert!(matches!(
        rt.exec(&id, &["/w".into()], Duration::from_secs(1)),
        Err(ExecError::NotRunning(_))
    ));
}
