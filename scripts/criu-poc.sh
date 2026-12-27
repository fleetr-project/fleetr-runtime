#!/usr/bin/env bash
# Manual CRIU checkpoint/restore PoC verification (fleetr-runtime#40)
# for a real host, where CI may not be able to run CRIU. Run as root:
#   sudo bash scripts/criu-poc.sh
# A skip is a failure here (FLEETR_REQUIRE_CRIU=1): this script exists
# to produce evidence, not a green check that proves nothing.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "kernel: $(uname -r)"
if command -v criu >/dev/null 2>&1; then
  criu --version || true
  criu check || echo "criu check failed (see above); the gated test will name the reason"
else
  echo "criu CLI not found; libcriu may still be present (the code uses the library, not the CLI)"
fi
ldconfig -p 2>/dev/null | grep -i criu || echo "no libcriu in ldconfig cache"

export FLEETR_REQUIRE_CRIU=1
cargo test --test checkpoint checkpoint_restore_preserves_counter_state \
  -- --exact --nocapture --test-threads=1
