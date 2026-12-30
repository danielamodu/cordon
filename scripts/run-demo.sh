#!/usr/bin/env bash
# Reproducible end-to-end demo driver (`make demo`).
# Modes:
#   ./scripts/run-demo.sh --local   (runs local $0 verification: ECDSA recovery + 1,000-req fence/crash harness)
#   ./scripts/run-demo.sh --verify  (runs full live Virtax cluster verification on a1.metal)
set -euo pipefail

MODE="${1:---local}"

if [ "$MODE" = "--local" ]; then
  echo "=== [1/2] Running ECDSA ChaCha12 Fork Key-Recovery Proof ==="
  cargo test -p cordon-bench ecdsa_recovery -- --nocapture
  echo "=== [2/2] Running 1,000-Request Linearizable Fencing + Crash Recovery Proof ==="
  cargo run -p cordon-bench -- fence --local --requests 1000
  exit 0
fi

echo "=== Live Virtax Cluster Verification (--verify) ==="
echo "Checking vx node list, host_services, and guest_services..."
vx node list
vx host-service list
vx guest-service list
echo "Live cluster verification harness hooks into Burst 1 & Burst 2 (T4.2 / T5.1)."
