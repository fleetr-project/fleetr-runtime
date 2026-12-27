# Checkpoint/restore (CRIU PoC, fleetr-runtime#40)

Design: fleetr `docs/live-migration.md` (decided by fleetr#148). This
repo owns checkpoint/restore of a process tree it started;
`fleetr-migrate` owns orchestration (pre-copy, cutover, rollback).

## Mechanism

CRIU through its library interface (`libcriu`), loaded dynamically at
runtime (`src/checkpoint.rs`). No link-time dependency and no `criu`
CLI shell-out: the crate builds and `scripts/check.sh` passes without
CRIU installed, and RULES.md #1 is not quietly bent. If a future host
only offers the CLI, that is a RULES.md exception a human approves
explicitly first (design doc); this PoC does not implement a CLI
fallback.

`FLEETR_LIBCRIU_PATH` pins an exact library path and disables the
default search (`libcriu.so.2`, `libcriu.so`, then the usual multiarch
lib dirs).

## Capability and privilege requirements

`checkpoint::capability()` probes, and names every failing reason:

- Linux (CRIU, namespaces, ptrace have no equivalent elsewhere);
- `libcriu` loadable from the searched names/paths;
- `criu_check` passes (kernel checkpoint/restore support: e.g.
  `CONFIG_CHECKPOINT_RESTORE`, ptrace, socket-diag, and the other
  features CRIU probes);
- `CAP_SYS_ADMIN` effective (or euid 0): dump/restore needs privilege
  over the target's namespaces and ptrace access to its processes.
  These privileges live in the agent/runtime, never in the Pod.

The agent reports this as a Node capability so the scheduler and the
migration precheck reject targets up front, never mid-cutover.
Cross-architecture migration is impossible (register state) and is
rejected by the precheck, not here; see the design doc.

## Checkpoint images

An image is process memory in cleartext. `ImageDir` creates the image
directory `0700`, refuses a non-empty directory (stale images must not
mix with a new checkpoint), inventories files/bytes for the transfer
layer, and `cleanup()` deletes only a directory carrying our marker.
Encryption at rest, mTLS transfer, and audit are orchestration
concerns (fleetr-project/fleetr-migrate#3). `dump.log` / `restore.log`
land in the image dir and carry CRIU's own diagnosis on failure.

## Verification

- Unit tests (`src/checkpoint.rs`): capability assessment with fakes,
  `CapEff` parsing, library search order, image-dir privacy/inventory/
  guarded cleanup, invalid-pid rejection. These run everywhere.
- Gated PoC test (`tests/checkpoint.rs`): a workload whose counter
  exists only in memory is dumped and restored on the same host; the
  appended count sequence must stay consecutive past the pre-dump
  maximum (a restart repeats low values and fails). Without CRIU it
  skips with the named reasons; `FLEETR_REQUIRE_CRIU=1` turns a skip
  into a failure.
- CI: `.github/workflows/criu-e2e.yml` installs CRIU on free
  `ubuntu-latest` (RULES.md #12) and runs the gated test as root,
  skip = failure, on PRs touching the checkpoint code and on manual
  dispatch.
- Manual, on a real host: `sudo bash scripts/criu-poc.sh`.

Confirmed on free `ubuntu-latest` (first workflow run,
2026-12-27, run 52041320810): CRIU 4.2 (`libcriu.so.2` in
`/usr/lib/x86_64-linux-gnu/`), `criu check` reports "Looks good", and
the gated test dumped and restored the counter workload (checkpoint
image: 14 files, 218539 bytes) with the count sequence consecutive
across the restore. Note `criu_get_criu_version` was not reported by
that library build, so `Capability::version` was `None` there; the
precheck must not require a version value. A manual host run
(`scripts/criu-poc.sh`) remains the evidence for any specific real
Node, whose kernel/privileges may differ from the runner's.
