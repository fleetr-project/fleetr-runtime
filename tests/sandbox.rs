//! End-to-end sandbox tests. They need root (namespaces, mounts, cgroups) and
//! skip with a message otherwise. The workload is a static binary compiled
//! here with `rustc -C target-feature=+crt-static`, placed alone in a rootfs.

use fleetr_runtime::{Limits, RootfsMode, Runtime, Spec, State};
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
    println!("pid={} host={} procs={} env={}", std::process::id(), host.trim(), procs,
        std::env::var("GREETING").unwrap_or_default());
    eprintln!("to-stderr");
    std::fs::write("/written", "x").unwrap();
    match arg.as_str() {
        "sleep" => loop { std::thread::sleep(std::time::Duration::from_secs(60)) },
        "exit3" => std::process::exit(3),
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
        limits: Limits::default(),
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

#[test]
fn runs_on_copy_fallback() {
    run_to_completion(Some(RootfsMode::Copy), "copy");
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
    // shortcut: host networking; revisit when the CNI-like network phase lands.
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
