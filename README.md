# fleetr-runtime

Own OCI runtime: namespaces, cgroup v1/v2, pivot_root, overlayfs. No external runc/mount/ip commands.

Part of [fleetr](https://github.com/fleetr-project/fleetr). Goals, rules and the task queue live in the integration repo:
[GOAL.md](https://github.com/fleetr-project/fleetr/blob/main/GOAL.md), [RULES.md](https://github.com/fleetr-project/fleetr/blob/main/RULES.md), [Issues](https://github.com/fleetr-project/fleetr/issues).

Run the quality gate with `bash scripts/check.sh`.

`fleetr_runtime::registry::pull` pulls an image by reference (`name[:tag][@digest]`) from an OCI registry, digest-verifying every blob into a local layout; `fleetr_runtime::cache::ImageCache` adds the content-addressed blob/rootfs cache, pull policy (`always` / `if-not-present` / `never`), size-cap eviction of unreferenced images, and private-registry credentials from a docker-style config (`$FLEETR_REGISTRY_CONFIG`, else `$DOCKER_CONFIG/config.json`, else `~/.docker/config.json`); `fleetr_runtime::oci::unpack_layout` unpacks such a layout into a rootfs. `fleetr_runtime::oci::write_layout` packages a static binary as a one-layer OCI image layout (no registry, no external tools). `testdata/workload.rs` is the static test workload: it prints its address, answers TCP connections on the given port, and exits 0 on SIGTERM.
