//! CRIU checkpoint/restore PoC (fleetr-runtime#40): a stateful
//! workload's in-memory counter survives dump + restore on the same
//! host, continuing its sequence instead of restarting at 1.
//!
//! Gated like the bridge verification (fleetr-runtime#34): without
//! CRIU (library, kernel support, privilege) the test skips with the
//! named reasons, unless `FLEETR_REQUIRE_CRIU=1` is set, in which case
//! a skip is a failure. `.github/workflows/criu-e2e.yml` installs CRIU
//! on `ubuntu-latest`, runs this as root with the env set, and also
//! fails if the log says "skipping". `scripts/criu-poc.sh` is the
//! manual equivalent for a real host. Never silently skipped.

use fleetr_runtime::checkpoint::{
    capability, dump, restore, DumpOptions, ImageDir, RestoreOptions,
};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn require_criu_from(value: Option<&str>) -> bool {
    matches!(value, Some(v) if !v.is_empty() && v != "0")
}

fn require_criu() -> bool {
    require_criu_from(std::env::var("FLEETR_REQUIRE_CRIU").ok().as_deref())
}

fn read_counts(path: &Path) -> Vec<u64> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.trim().parse().ok())
        .collect()
}

fn wait_for_counts(path: &Path, at_least: usize, what: &str) -> Vec<u64> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let counts = read_counts(path);
        if counts.len() >= at_least {
            return counts;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {what}: counts so far {counts:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn kill(pid: i32) {
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    // SAFETY: kill(2) with a pid we restored and SIGKILL; no pointers.
    unsafe { kill(pid, 9) };
}

fn build_counter(dir: &Path) -> PathBuf {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/counter.rs");
    let out = dir.join("counter");
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let status = Command::new(rustc)
        .arg("-O")
        .arg(&src)
        .arg("-o")
        .arg(&out)
        .status()
        .expect("run rustc for counter workload");
    assert!(status.success(), "counter workload must compile");
    out
}

#[test]
fn checkpoint_restore_preserves_counter_state() {
    let cap = capability();
    if !cap.available() {
        if require_criu() {
            panic!("FLEETR_REQUIRE_CRIU=1 but {cap}");
        }
        eprintln!("skipping CRIU PoC: {cap}");
        return;
    }
    eprintln!("{cap}");

    let dir =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("criu-poc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let counter = build_counter(&dir);
    let state = dir.join("counts.txt");

    let mut child: Child = Command::new(&counter)
        .arg(&state)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn counter workload");
    let pid = child.id() as i32;
    let before = wait_for_counts(&state, 5, "workload to count before dump");
    let max_before = *before.iter().max().unwrap();

    let image = ImageDir::create(dir.join("image")).expect("image dir");
    dump(
        pid,
        &image,
        DumpOptions {
            shell_job: true,
            ..DumpOptions::default()
        },
    )
    .unwrap_or_else(|e| panic!("dump failed: {e}; image inventory: {:?}", image.inventory()));
    // The dump stopped the source (leave_running=false): at most one
    // copy ever executes.
    let _ = child.wait();
    let inventory = image.inventory().expect("inventory");
    assert!(
        inventory.iter().any(|(name, _)| name.starts_with("core-")),
        "checkpoint image must contain core files: {inventory:?}"
    );
    eprintln!(
        "checkpoint image: {} files, {} bytes",
        inventory.len(),
        image.total_bytes().unwrap_or(0)
    );

    let restored_pid = restore(&image, RestoreOptions { shell_job: true })
        .unwrap_or_else(|e| panic!("restore failed: {e}"));
    assert!(restored_pid > 1);

    // State continuity: the sequence continues past the pre-dump
    // maximum with no restart (a restart would repeat 1..=max_before).
    let after = wait_for_counts(
        &state,
        before.len() + 4,
        "restored workload to keep counting",
    );
    kill(restored_pid);
    let expected: Vec<u64> = (1..=after.len() as u64).collect();
    assert_eq!(
        after, expected,
        "counter sequence must be consecutive across checkpoint/restore \
         (max before dump: {max_before}); a restart or lost state breaks this"
    );
    assert!(
        *after.iter().max().unwrap() > max_before,
        "restored workload must advance past the pre-dump count"
    );

    image.cleanup().expect("image cleanup");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn require_criu_env_parsing() {
    // Mirrors the bridge gate: only an explicit non-zero value makes a
    // skip a failure.
    assert!(!require_criu_from(None));
    assert!(!require_criu_from(Some("")));
    assert!(!require_criu_from(Some("0")));
    assert!(require_criu_from(Some("1")));
    assert!(require_criu_from(Some("yes")));
}
