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
/// `EBUSY` errno, spelled out so this module needs no libc (see `apply`).
const EBUSY: i32 = 16;
/// Pin the hand-spelled value to libc's on the only platform with cgroupfs,
/// so a wrong edit fails compilation instead of silently breaking the
/// soft-write path in `apply`.
#[cfg(target_os = "linux")]
const _: () = assert!(EBUSY == libc::EBUSY);

/// Resource limits for one container. Zero means "no limit".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Limits {
    pub cpu_millis: u64,
    pub memory_bytes: u64,
    pub pids_max: u64,
}

/// Resource usage of one container cgroup (fleetr#146). Each field is
/// `None` when its controller/file is unavailable or unparsable: missing
/// data is a gap for the caller to record as absent, never a zero.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// Cumulative CPU time consumed, microseconds (counter; resets when
    /// the cgroup is recreated, e.g. on container restart).
    pub cpu_usage_usec: Option<u64>,
    /// Current memory usage in bytes (gauge).
    pub memory_bytes: Option<u64>,
}

/// Where the cgroup controllers live on this host (docs/poc-runtime.md).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Layout {
    /// Unified hierarchy rooted at `root`. `controllers` are the runtime's
    /// controllers (a subset of [`CONTROLLERS`]) that `root/cgroup.controllers`
    /// lists; only those are enabled and limited (degrade, RULES.md #9).
    V2 {
        root: PathBuf,
        controllers: Vec<&'static str>,
    },
    /// One hierarchy per controller, `(controller, mount point)`. A hybrid
    /// host (v1 controllers plus an empty `unified` v2 mount) lands here.
    V1(Vec<(&'static str, PathBuf)>),
}

/// The filesystem changes that put one process into a limited cgroup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// Group directories to create, parents first.
    pub dirs: Vec<PathBuf>,
    /// `(file, value)` writes, in order, after the dirs exist. Any failure is an error.
    pub writes: Vec<(PathBuf, String)>,
    /// cgroup v2 controller enables and limits, written in order after `writes`.
    /// [`apply`] skips one that fails with ENOENT (controller not enabled for
    /// this group) or EBUSY (a group with processes cannot delegate controllers,
    /// the no-internal-process rule), so the container starts without that limit.
    pub soft_writes: Vec<(PathBuf, String)>,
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
            let listed =
                std::fs::read_to_string(root.join("cgroup.controllers")).unwrap_or_default();
            let controllers = CONTROLLERS
                .iter()
                .copied()
                .filter(|c| listed.split_whitespace().any(|l| l == *c))
                .collect();
            return Layout::V2 {
                root: root.to_path_buf(),
                controllers,
            };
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
            soft_writes: vec![],
            procs: vec![],
        };
        match self {
            Layout::V2 { root, controllers } => {
                let group = root.join(parent).join(name);
                plan.dirs = vec![root.join(parent), group.clone()];
                let has = |c: &str| controllers.contains(&c);
                // Enable the available controllers for children of the root and
                // of `parent`; with none available there is nothing to write.
                if !controllers.is_empty() {
                    let enable = controllers
                        .iter()
                        .map(|c| format!("+{c}"))
                        .collect::<Vec<_>>()
                        .join(" ");
                    plan.soft_writes
                        .push((root.join("cgroup.subtree_control"), enable.clone()));
                    plan.soft_writes
                        .push((root.join(parent).join("cgroup.subtree_control"), enable));
                }
                if limits.memory_bytes > 0 && has("memory") {
                    plan.soft_writes
                        .push((group.join("memory.max"), limits.memory_bytes.to_string()));
                }
                if limits.pids_max > 0 && has("pids") {
                    plan.soft_writes
                        .push((group.join("pids.max"), limits.pids_max.to_string()));
                }
                if limits.cpu_millis > 0 && has("cpu") {
                    let quota = limits.cpu_millis * CPU_PERIOD_US / 1000;
                    plan.soft_writes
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

impl Layout {
    /// Read usage for the group `parent/name` planned by [`Layout::plan`].
    /// Pure over the directory tree, like `detect`/`plan`, so tests use
    /// fake trees. v2 reads `cpu.stat` (`usage_usec`) and
    /// `memory.current`; v1 reads `cpuacct.usage` (nanoseconds) from the
    /// cpu hierarchy (or a sibling `cpuacct` hierarchy) and
    /// `memory.usage_in_bytes`. Unreadable/malformed files yield `None`
    /// for that field only.
    pub fn stats(&self, parent: &str, name: &str) -> Stats {
        fn read_u64(path: &Path) -> Option<u64> {
            std::fs::read_to_string(path).ok()?.trim().parse().ok()
        }
        match self {
            Layout::V2 { root, .. } => {
                let group = root.join(parent).join(name);
                let cpu_usage_usec = std::fs::read_to_string(group.join("cpu.stat"))
                    .ok()
                    .and_then(|text| {
                        text.lines().find_map(|line| {
                            line.strip_prefix("usage_usec ")
                                .and_then(|v| v.trim().parse().ok())
                        })
                    });
                Stats {
                    cpu_usage_usec,
                    memory_bytes: read_u64(&group.join("memory.current")),
                }
            }
            Layout::V1(hierarchies) => {
                let mut stats = Stats::default();
                for (ctl, mount) in hierarchies {
                    let group = mount.join(parent).join(name);
                    match *ctl {
                        "memory" => {
                            stats.memory_bytes = read_u64(&group.join("memory.usage_in_bytes"));
                        }
                        "cpu" => {
                            // cpuacct may be co-mounted with cpu or a
                            // sibling hierarchy of the cpu mount.
                            let candidates = [
                                group.join("cpuacct.usage"),
                                mount
                                    .parent()
                                    .map(|p| {
                                        p.join("cpuacct")
                                            .join(parent)
                                            .join(name)
                                            .join("cpuacct.usage")
                                    })
                                    .unwrap_or_default(),
                            ];
                            stats.cpu_usage_usec = candidates
                                .iter()
                                .find_map(|p| read_u64(p))
                                .map(|ns| ns / 1_000);
                        }
                        _ => {}
                    }
                }
                stats
            }
        }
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
    for (file, value) in &plan.soft_writes {
        match std::fs::write(file, value) {
            // ENOENT (controller not enabled for this group) and EBUSY
            // (no-internal-process rule) are soft failures. Matched by kind
            // and raw errno so this module needs no libc and stays portable
            // (EBUSY is 16 on Linux and macOS; cgroupfs only exists on
            // Linux, where the value is exact).
            Err(e) if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(EBUSY) => {}
            Err(e) => return Err(ctx(e, file)),
            Ok(()) => {}
        }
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
        assert_eq!(
            Layout::detect(&t.0),
            Layout::V2 {
                root: t.0.clone(),
                controllers: vec![]
            }
        );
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
        let layout = Layout::V2 {
            root: r.into(),
            controllers: vec!["memory", "pids", "cpu"],
        };
        let p = layout.plan("fleetr", "c1", limits);
        assert_eq!(p.dirs, vec![r.join("fleetr"), r.join("fleetr/c1")]);
        assert_eq!(
            p.soft_writes[..2],
            [
                (
                    r.join("cgroup.subtree_control"),
                    "+memory +pids +cpu".into()
                ),
                (
                    r.join("fleetr/cgroup.subtree_control"),
                    "+memory +pids +cpu".into()
                ),
            ]
        );
        assert_eq!(
            p.soft_writes[2..],
            [
                (r.join("fleetr/c1/pids.max"), "10".into()),
                (r.join("fleetr/c1/cpu.max"), "150000 100000".into()),
            ]
        );
        assert_eq!(p.procs, vec![r.join("fleetr/c1/cgroup.procs")]);
    }

    #[test]
    fn v2_without_controllers_plans_no_enable_or_limit_writes() {
        let t = tree(&[], &[]);
        std::fs::write(t.0.join("cgroup.controllers"), "\n").unwrap();
        let layout = Layout::detect(&t.0);
        let limits = Limits {
            cpu_millis: 500,
            memory_bytes: 1 << 20,
            pids_max: 8,
        };
        let p = layout.plan("fleetr", "c1", limits);
        assert!(p.writes.is_empty() && p.soft_writes.is_empty(), "{p:?}");
        assert_eq!(p.procs, vec![t.0.join("fleetr/c1/cgroup.procs")]);
    }

    #[test]
    fn v2_enables_and_limits_only_listed_controllers() {
        let t = tree(&[], &[]);
        // Unlisted names are ignored; only memory and pids are known and listed.
        std::fs::write(t.0.join("cgroup.controllers"), "cpuset io memory pids\n").unwrap();
        let layout = Layout::detect(&t.0);
        let limits = Limits {
            cpu_millis: 500,
            memory_bytes: 4096,
            pids_max: 8,
        };
        let p = layout.plan("fleetr", "c1", limits);
        let g = t.0.join("fleetr/c1");
        assert_eq!(
            p.soft_writes,
            vec![
                (t.0.join("cgroup.subtree_control"), "+memory +pids".into()),
                (
                    t.0.join("fleetr/cgroup.subtree_control"),
                    "+memory +pids".into()
                ),
                (g.join("memory.max"), "4096".into()),
                (g.join("pids.max"), "8".into()),
            ]
        );
    }

    #[test]
    fn apply_skips_unavailable_v2_writes_but_not_hard_failures() {
        let t = tree(&["fleetr/c1"], &[]);
        let g = t.0.join("fleetr/c1");
        let plan = Plan {
            dirs: vec![],
            writes: vec![],
            // Missing file: ENOENT, skipped. Directory as file: EISDIR, fatal.
            soft_writes: vec![(g.join("missing/memory.max"), "1".into())],
            procs: vec![g.join("cgroup.procs")],
        };
        apply(&plan, 7).unwrap();
        assert_eq!(
            std::fs::read_to_string(g.join("cgroup.procs")).unwrap(),
            "7"
        );
        let bad = Plan {
            soft_writes: vec![(g.clone(), "1".into())],
            ..plan
        };
        assert!(apply(&bad, 7).is_err());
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
    #[test]
    fn stats_reads_v2_cpu_and_memory_and_gaps_missing() {
        let t = tree(&["fleetr/c1"], &["cgroup.controllers"]);
        std::fs::write(
            t.0.join("fleetr/c1/cpu.stat"),
            "usage_usec 123456\nuser_usec 1\n",
        )
        .unwrap();
        std::fs::write(t.0.join("fleetr/c1/memory.current"), "4096\n").unwrap();
        let layout = Layout::V2 {
            root: t.0.clone(),
            controllers: vec![],
        };
        assert_eq!(
            layout.stats("fleetr", "c1"),
            Stats {
                cpu_usage_usec: Some(123456),
                memory_bytes: Some(4096)
            }
        );
        // Missing group: gaps, not zeros.
        assert_eq!(layout.stats("fleetr", "gone"), Stats::default());
        // Malformed memory does not hide a good CPU reading.
        std::fs::write(t.0.join("fleetr/c1/memory.current"), "max\n").unwrap();
        assert_eq!(layout.stats("fleetr", "c1").memory_bytes, None);
        assert_eq!(layout.stats("fleetr", "c1").cpu_usage_usec, Some(123456));
    }

    #[test]
    fn stats_reads_v1_cpuacct_ns_and_memory() {
        let t = tree(&["cpu/fleetr/c1", "memory/fleetr/c1"], &[]);
        std::fs::write(t.0.join("cpu/fleetr/c1/cpuacct.usage"), "2000000\n").unwrap();
        std::fs::write(t.0.join("memory/fleetr/c1/memory.usage_in_bytes"), "8192\n").unwrap();
        let layout = Layout::V1(vec![
            ("cpu", t.0.join("cpu")),
            ("memory", t.0.join("memory")),
        ]);
        assert_eq!(
            layout.stats("fleetr", "c1"),
            Stats {
                cpu_usage_usec: Some(2000),
                memory_bytes: Some(8192)
            }
        );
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
