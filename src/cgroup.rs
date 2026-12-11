//! cgroup layout detection and limit planning.
//!
//! [`Layout::detect`] and [`Layout::plan`] are pure over a directory tree, so
//! they are tested against fake trees; [`apply`] and [`remove`] do the file I/O.

use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Controllers the runtime sets limits on.
const CONTROLLERS: [&str; 3] = ["memory", "pids", "cpu"];
/// CFS period used for CPU quotas, in microseconds.
const CPU_PERIOD_US: u64 = 100_000;

/// Resource limits for one container. Zero means "no limit".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Limits {
    pub cpu_millis: u64,
    pub memory_bytes: u64,
    pub pids_max: u64,
}

/// Where the cgroup controllers live on this host (docs/poc-runtime.md).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Layout {
    /// Unified hierarchy rooted here.
    V2(PathBuf),
    /// One hierarchy per controller, `(controller, mount point)`. A hybrid
    /// host (v1 controllers plus an empty `unified` v2 mount) lands here.
    V1(Vec<(&'static str, PathBuf)>),
}

/// The filesystem changes that put one process into a limited cgroup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// Group directories to create, parents first.
    pub dirs: Vec<PathBuf>,
    /// `(file, value)` writes, in order, after the dirs exist.
    pub writes: Vec<(PathBuf, String)>,
    /// `cgroup.procs` files the pid is written to.
    pub procs: Vec<PathBuf>,
}

impl Layout {
    /// Detect the layout under `root` (normally `/sys/fs/cgroup`). Pure v2 if
    /// `root/cgroup.controllers` exists; otherwise v1 for each controller
    /// with a hierarchy directory. v2 under `root/unified` is ignored on a
    /// hybrid host because controllers bound to v1 are absent there.
    pub fn detect(root: &Path) -> Layout {
        if root.join("cgroup.controllers").is_file() {
            return Layout::V2(root.to_path_buf());
        }
        Layout::V1(
            CONTROLLERS
                .iter()
                .map(|c| (*c, root.join(c)))
                .filter(|(_, p)| p.is_dir())
                .collect(),
        )
    }

    /// Plan the group `parent/name` with `limits`. Limits for a controller the
    /// layout lacks are dropped silently (degrade, RULES.md #9).
    pub fn plan(&self, parent: &str, name: &str, limits: Limits) -> Plan {
        let mut plan = Plan {
            dirs: vec![],
            writes: vec![],
            procs: vec![],
        };
        match self {
            Layout::V2(root) => {
                let group = root.join(parent).join(name);
                plan.dirs = vec![root.join(parent), group.clone()];
                // Enable the controllers for children of the root and of `parent`.
                // hypothesis: correct on a pure-v2 host; untested here (hybrid
                // host). Verify with the PoC probe on a v2-only VM.
                let enable = "+memory +pids +cpu".to_string();
                plan.writes
                    .push((root.join("cgroup.subtree_control"), enable.clone()));
                plan.writes
                    .push((root.join(parent).join("cgroup.subtree_control"), enable));
                if limits.memory_bytes > 0 {
                    plan.writes
                        .push((group.join("memory.max"), limits.memory_bytes.to_string()));
                }
                if limits.pids_max > 0 {
                    plan.writes
                        .push((group.join("pids.max"), limits.pids_max.to_string()));
                }
                if limits.cpu_millis > 0 {
                    let quota = limits.cpu_millis * CPU_PERIOD_US / 1000;
                    plan.writes
                        .push((group.join("cpu.max"), format!("{quota} {CPU_PERIOD_US}")));
                }
                plan.procs.push(group.join("cgroup.procs"));
            }
            Layout::V1(hierarchies) => {
                for (ctl, mount) in hierarchies {
                    let group = mount.join(parent).join(name);
                    plan.dirs.push(mount.join(parent));
                    plan.dirs.push(group.clone());
                    match *ctl {
                        "memory" if limits.memory_bytes > 0 => plan.writes.push((
                            group.join("memory.limit_in_bytes"),
                            limits.memory_bytes.to_string(),
                        )),
                        "pids" if limits.pids_max > 0 => plan
                            .writes
                            .push((group.join("pids.max"), limits.pids_max.to_string())),
                        "cpu" if limits.cpu_millis > 0 => {
                            let quota = limits.cpu_millis * CPU_PERIOD_US / 1000;
                            plan.writes
                                .push((group.join("cpu.cfs_period_us"), CPU_PERIOD_US.to_string()));
                            plan.writes
                                .push((group.join("cpu.cfs_quota_us"), quota.to_string()));
                        }
                        _ => {}
                    }
                    plan.procs.push(group.join("cgroup.procs"));
                }
            }
        }
        plan
    }
}

/// Create the groups, write the limits and move `pid` in.
pub fn apply(plan: &Plan, pid: i32) -> io::Result<()> {
    for d in &plan.dirs {
        match std::fs::create_dir(d) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(ctx(e, d)),
            _ => {}
        }
    }
    for (file, value) in &plan.writes {
        std::fs::write(file, value).map_err(|e| ctx(e, file))?;
    }
    for file in &plan.procs {
        std::fs::write(file, pid.to_string()).map_err(|e| ctx(e, file))?;
    }
    Ok(())
}

/// Remove the leaf groups of `plan`. Retries briefly: a group stays busy until
/// the kernel has finished reaping its last process.
pub fn remove(plan: &Plan) -> io::Result<()> {
    for proc_file in &plan.procs {
        let group = proc_file.parent().expect("cgroup.procs has a parent");
        let mut tries = 0;
        loop {
            match std::fs::remove_dir(group) {
                Ok(()) => break,
                Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                Err(e) if tries < 100 => {
                    let _ = e;
                    tries += 1;
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => return Err(ctx(e, group)),
            }
        }
    }
    Ok(())
}

fn ctx(e: io::Error, p: &Path) -> io::Error {
    io::Error::new(e.kind(), format!("{}: {e}", p.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(dirs: &[&str], files: &[&str]) -> tempdir::Dir {
        let t = tempdir::Dir::new();
        for d in dirs {
            std::fs::create_dir_all(t.0.join(d)).unwrap();
        }
        for f in files {
            std::fs::write(t.0.join(f), "").unwrap();
        }
        t
    }

    #[test]
    fn detects_pure_v2() {
        let t = tree(&["memory"], &["cgroup.controllers"]);
        assert_eq!(Layout::detect(&t.0), Layout::V2(t.0.clone()));
    }

    #[test]
    fn detects_hybrid_as_v1_and_ignores_missing_controllers() {
        // Like the PoC host, minus the cpu hierarchy.
        let t = tree(
            &["memory", "pids", "unified", "freezer"],
            &["unified/cgroup.controllers"],
        );
        assert_eq!(
            Layout::detect(&t.0),
            Layout::V1(vec![
                ("memory", t.0.join("memory")),
                ("pids", t.0.join("pids"))
            ])
        );
    }

    #[test]
    fn plans_v1_limits_per_hierarchy() {
        let r = Path::new("/cg");
        let layout = Layout::V1(vec![
            ("memory", r.join("memory")),
            ("pids", r.join("pids")),
            ("cpu", r.join("cpu")),
        ]);
        let limits = Limits {
            cpu_millis: 250,
            memory_bytes: 64 << 20,
            pids_max: 32,
        };
        let p = layout.plan("fleetr", "c1", limits);
        assert_eq!(
            p.writes,
            vec![
                (
                    r.join("memory/fleetr/c1/memory.limit_in_bytes"),
                    "67108864".into()
                ),
                (r.join("pids/fleetr/c1/pids.max"), "32".into()),
                (r.join("cpu/fleetr/c1/cpu.cfs_period_us"), "100000".into()),
                (r.join("cpu/fleetr/c1/cpu.cfs_quota_us"), "25000".into()),
            ]
        );
        assert_eq!(p.procs.len(), 3);
        assert_eq!(p.dirs[0], r.join("memory/fleetr"));
        assert_eq!(p.dirs[1], r.join("memory/fleetr/c1"));
    }

    #[test]
    fn plans_v2_limits_in_one_group_and_skips_zero() {
        let r = Path::new("/cg");
        let limits = Limits {
            cpu_millis: 1500,
            memory_bytes: 0,
            pids_max: 10,
        };
        let p = Layout::V2(r.into()).plan("fleetr", "c1", limits);
        assert_eq!(p.dirs, vec![r.join("fleetr"), r.join("fleetr/c1")]);
        assert_eq!(
            p.writes[2..],
            [
                (r.join("fleetr/c1/pids.max"), "10".into()),
                (r.join("fleetr/c1/cpu.max"), "150000 100000".into()),
            ]
        );
        assert_eq!(p.procs, vec![r.join("fleetr/c1/cgroup.procs")]);
    }

    #[test]
    fn apply_and_remove_on_a_fake_tree() {
        let t = tree(&["pids"], &[]);
        let layout = Layout::detect(&t.0);
        let limits = Limits {
            pids_max: 5,
            ..Limits::default()
        };
        let p = layout.plan("fleetr", "c1", limits);
        apply(&p, 42).unwrap();
        let g = t.0.join("pids/fleetr/c1");
        assert_eq!(std::fs::read_to_string(g.join("pids.max")).unwrap(), "5");
        assert_eq!(
            std::fs::read_to_string(g.join("cgroup.procs")).unwrap(),
            "42"
        );
        // A real cgroup dir has only kernel files; a fake one must be emptied first.
        std::fs::remove_file(g.join("pids.max")).unwrap();
        std::fs::remove_file(g.join("cgroup.procs")).unwrap();
        remove(&p).unwrap();
        assert!(!g.exists());
    }
}

#[cfg(test)]
pub(crate) mod tempdir {
    //! Minimal self-deleting temp dir; avoids a dependency for tests.
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    pub struct Dir(pub PathBuf);

    impl Dir {
        pub fn new() -> Dir {
            static N: AtomicU32 = AtomicU32::new(0);
            let p = std::env::temp_dir().join(format!(
                "fleetr-rt-test-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&p).unwrap();
            Dir(p)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}
