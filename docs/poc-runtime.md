# PoC: container isolation primitives in this environment

Issue: fleetr-project/fleetr-runtime#1. Probe: `poc/isolation` (standalone crate, raw syscalls and
rtnetlink via `libc`, no external commands). Each probe runs in a forked child so nothing leaks to
the host; netlink probes run inside a fresh network namespace.

Reproduce (as root): `cargo run --release --manifest-path poc/isolation/Cargo.toml`

## Environment
- Date: 2026-12-11. Kernel `6.18.44-fc-v1523`, running as uid 0 with the full capability set
  (`CapEff=000001fffeffffff`). Root filesystem: ext4 on `/dev/vda`.
- cgroups: **hybrid** layout. v1 hierarchies are mounted at `/sys/fs/cgroup/{cpu,cpuacct,cpuset,memory,devices,freezer,blkio,pids}`;
  cgroup2 is mounted at `/sys/fs/cgroup/unified` with only `hugetlb` in `cgroup.controllers`.

## Results

| Primitive | Result | Detail |
|---|---|---|
| unshare CLONE_NEWPID | works | first child after unshare has `getpid() == 1` |
| unshare CLONE_NEWNS | works | |
| unshare CLONE_NEWUTS | works | `sethostname` succeeds inside the new UTS ns |
| unshare CLONE_NEWIPC | works | |
| unshare CLONE_NEWNET | works | |
| unshare CLONE_NEWUSER | works | (as root; unprivileged not tested) |
| unshare CLONE_NEWCGROUP | works | |
| pivot_root | works | into a tmpfs in a private mount ns; old root detached with `umount2(MNT_DETACH)` |
| overlayfs | works | lower/upper/work on tmpfs; lower file readable, new file lands in upper |
| cgroup v1 limit | works | `memory.limit_in_bytes` and `pids.max` written, read back, process joined, cgroup removed |
| cgroup v2 limit | fails, EACCES (errno 13) | writing `pids.max` fails: the `pids` controller is bound to v1, so the file does not exist in the v2 group |
| cgroup v2 create + join | works | mkdir under `/sys/fs/cgroup/unified` and write to `cgroup.procs` succeed (no limits possible) |
| veth pair via netlink | works | `RTM_NEWLINK` kind `veth` with `VETH_INFO_PEER` acked; peer visible via `if_nametoindex` |
| bridge via netlink | works | `RTM_NEWLINK` kind `bridge` acked |

Raw probe output:
```
WORKS | unshare CLONE_NEWPID | ok
WORKS | unshare CLONE_NEWNS | ok
WORKS | unshare CLONE_NEWUTS | ok, sethostname in new UTS ns
WORKS | unshare CLONE_NEWIPC | ok
WORKS | unshare CLONE_NEWNET | ok
WORKS | unshare CLONE_NEWUSER | ok
WORKS | unshare CLONE_NEWCGROUP | ok
WORKS | pid namespace: child is pid 1 | getpid() == 1
WORKS | pivot_root into tmpfs rootfs | ok, /marker visible and old root detached
WORKS | overlayfs mount (upper on tmpfs) | ok, lower file readable, write lands in upper
WORKS | cgroup v1 memory+pids limit | ok, /sys/fs/cgroup/memory/fleetr-poc-3489; ok, /sys/fs/cgroup/pids/fleetr-poc-3489
FAILS | cgroup v2 pids limit | write pids.max: Permission denied (os error 13); /sys/fs/cgroup/unified/cgroup.controllers = "hugetlb"
WORKS | cgroup v2 create+join, no limit | ok, /sys/fs/cgroup/unified/fleetr-poc-3492
WORKS | netlink veth pair (in new netns) | ok, RTM_NEWLINK acked
WORKS | netlink bridge (in new netns) | ok, RTM_NEWLINK acked
```

## Decisions and fallbacks
- **Namespaces, pivot_root, overlayfs**: usable as designed. The runtime always makes `/` recursively
  private (`MS_REC|MS_PRIVATE`) before any mount, so nothing propagates to the host.
- **cgroups**: the runtime must detect the layout at startup (RULES.md #9). Detection rule: if
  `/sys/fs/cgroup/cgroup.controllers` exists, pure v2; else if a v1 hierarchy exists for a controller,
  use v1 for that controller; v2 under `/sys/fs/cgroup/unified` is used only for controllers listed in
  its `cgroup.controllers`. Here that means: limits via v1 (memory, pids, cpu); v2 is ignored.
  Fallback for the failing primitive (v2 limits): none needed in this environment; pure-v2 support is
  written against the kernel interface but stays **untested here** (hypothesis: it works on a pure-v2
  host; verify by running this probe on a v2-only VM, e.g. a current Fedora or Ubuntu cloud image).
- **veth/bridge**: netlink works, so Phase 2 networking (RULES.md #8 PoC) can use rtnetlink directly.
  Only creation inside a fresh netns was tested; moving a veth end across namespaces (`IFLA_NET_NS_FD`)
  and assigning addresses is left to the Phase 2 networking PoC.

## Limits of this PoC
- Everything ran as real root with all capabilities. Rootless operation (user namespace with uid
  mapping) was not tested.
- Hypothesis: the scheduled runner VM is the same image as this session. Verify by re-running the
  probe at the start of the runtime Issue (fleetr-project/fleetr-runtime#2).

## Re-verification (fleetr-project/fleetr-runtime#2)
- 2026-12-11, same kernel and hybrid cgroup layout: `tests/sandbox.rs` exercises PID/mount/UTS/IPC/cgroup
  namespaces, overlayfs and the copy fallback, pivot_root, `/proc`, v1 memory/pids/cpu limits (the
  memory limit OOM-kills a workload) and cleanup, as root. The hypothesis "the runner VM matches the
  PoC session" held for this run. Pure-v2 limits remain untested here (hypothesis above).
