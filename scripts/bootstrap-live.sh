#!/usr/bin/env bash
# Single-command idempotent bootstrap for a fresh Linux KVM host (Virtax 0.1.28 + Cordon).
# Chains the proven order: preflight -> toolchain -> Virtax install -> OCI build/push -> deploy -> smoke check.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "=== [0/5] Preflight checks (KVM, kernel >= 6.17, free disk >= 30 GiB) ==="
if [[ ! -e /dev/kvm ]]; then
  echo "ERROR: /dev/kvm not found. Virtax requires a Linux host with KVM enabled." >&2
  exit 1
fi

KVER="$(uname -r | cut -d- -f1)"
KMAJ="$(echo "$KVER" | cut -d. -f1)"
KMIN="$(echo "$KVER" | cut -d. -f2)"
if (( KMAJ < 6 || (KMAJ == 6 && KMIN < 17) )); then
  echo "ERROR: Kernel ${KVER} < 6.17 (Virtax requires Linux >= 6.17)." >&2
  exit 1
fi

FREE_GB="$(df -BG --output=avail / | tail -n1 | tr -dc '0-9')"
if (( FREE_GB < 30 )); then
  echo "ERROR: Only ${FREE_GB} GiB free on / (recommend >= 64 GiB EBS / >= 30 GiB free for Virtax pool.img)." >&2
  exit 1
fi

PRIVATE_IP="${VIRTAX_API:-$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')}"
if [[ -z "${PRIVATE_IP}" ]]; then
  echo "ERROR: Could not auto-detect private ENI IP. Set VIRTAX_API=<ip> and retry." >&2
  exit 1
fi
echo "Preflight OK: kernel=${KVER}, /dev/kvm present, free_disk=${FREE_GB} GiB, private_ip=${PRIVATE_IP}"

echo "=== [1/5] Toolchain & local registry setup ==="
bash "${SCRIPT_DIR}/setup-a1-metal.sh"

echo "=== [2/5] Installing single-node Virtax 0.1.28 ==="
bash "${SCRIPT_DIR}/install-virtax-one.sh"

echo "=== [3/5] Building static musl binaries & pushing OCI images to ${PRIVATE_IP}:5000 ==="
bash "${SCRIPT_DIR}/push-images.sh" "${PRIVATE_IP}:5000"

echo "=== [4/5] Deploying upstream-ledger, Virtax secrets, cordon-host, and cordon-agent ==="
bash "${SCRIPT_DIR}/deploy-cordon-live.sh"

echo "=== [5/5] Smoke check ==="
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
export VIRTAX_API="${PRIVATE_IP}"
export VIRTAX_API_KEY="${VIRTAX_API_KEY:-$(cat "$HOME/virtax-one/.virtax-state/api-key")}"
vx node list
vx host-service list
vx guest-service list
echo "BOOTSTRAP_LIVE_OK: Run 'make demo' or 'make verify-live' next."
