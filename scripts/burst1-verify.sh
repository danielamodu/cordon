#!/usr/bin/env bash
set -euo pipefail
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
export VIRTAX_API="${VIRTAX_API:-$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')}"
export VIRTAX_API_KEY="${VIRTAX_API_KEY:-$(cat "$HOME/virtax-one/.virtax-state/api-key")}"

mkdir -p "$HOME/cordon/artifacts/burst1"
LOG="$HOME/cordon/artifacts/burst1/verify.log"
exec > >(tee "$LOG") 2>&1

BENCH="$HOME/cordon/target/x86_64-unknown-linux-musl/release/cordon-bench"
CTL="$HOME/cordon/target/x86_64-unknown-linux-musl/release/cordon-ctl"

WDISK=$(vx disk list --json | jq -r '.disks[]? // .[] | select(.name=="cordon-workload-base") | .id' | head -n1)
echo "WDISK=$WDISK"

# Ensure upstream-ledger is running and get its overlay IP & public port
LEDGER_MCH=$(vx machine list --json | jq -r '.machines[]? // .[] | select(.name=="upstream-ledger") | .id' | head -n1)
echo "=== [0] Checking upstream-ledger ($LEDGER_MCH) ==="
vx machine start "$LEDGER_MCH" 2>/dev/null || vx machine wake "$LEDGER_MCH" 2>/dev/null || true
sleep 2
vx machine get "$LEDGER_MCH"
LEDGER_IP=$(vx machine get "$LEDGER_MCH" --json | jq -r '.nets[0].address // .devices[]?.net?.address // empty' | head -n1)
echo "LEDGER_OVERLAY_IP=$LEDGER_IP"
curl -sS "http://${LEDGER_IP}:8080/healthz" && echo " (host -> ledger overlay OK)" || echo " (host -> ledger overlay failed)"

# Create a fresh test network for Cordon workloads
NET=$(vx network create --name "cordon-test-$(date +%s)" --json | jq -r .id)
echo "TEST_NET=$NET"

# Helper: copy disk and wait
copy_disk() {
  local src="$1" name="$2"
  local d
  d=$(vx disk copy "$src" --name "$name" --json | jq -r .id)
  vx disk wait "$d" >/dev/null
  echo "$d"
}

echo ""
echo "=== [1] LIVE ECDSA EXPLOIT: NAIVE FORK (NO CORDON) ==="
D_NAIVE=$(copy_disk "$WDISK" "naive-signer-boot")
M_NAIVE=$(vx machine create "$D_NAIVE" --name naive-signer --cpus 1 --memory 512M \
  --net "eth0=${NET}" --wait --json -- /usr/local/bin/ecdsa-signer --listen 0.0.0.0:8081 | jq -r .id)
sleep 1
P_NAIVE=$(vx machine capture "$M_NAIVE" --name naive-signer-pnt --json | jq -r .id)
vx point wait "$P_NAIVE"
P_NAIVE_DISK=$(vx point get "$P_NAIVE" --json | jq -r '.disks[] | select(.name=="boot") | .disk')

D_NF1=$(copy_disk "$P_NAIVE_DISK" "naive-fork-1-boot")
D_NF2=$(copy_disk "$P_NAIVE_DISK" "naive-fork-2-boot")
M_NF1=$(vx machine create "$D_NF1" --point "$P_NAIVE" --name naive-fork-1 --net "eth0=${NET}" --wait --json | jq -r .id)
M_NF2=$(vx machine create "$D_NF2" --point "$P_NAIVE" --name naive-fork-2 --net "eth0=${NET}" --wait --json | jq -r .id)
IP_NF1=$(vx machine get "$M_NF1" --json | jq -r '.nets[0].address // .devices[]?.net?.address // empty' | head -n1)
IP_NF2=$(vx machine get "$M_NF2" --json | jq -r '.nets[0].address // .devices[]?.net?.address // empty' | head -n1)
echo "Naive forks: $M_NF1 ($IP_NF1) and $M_NF2 ($IP_NF2)"
echo "Running live ECDSA key-recovery attack against naive Virtax forks..."
"$BENCH" ecdsa --fork1 "http://${IP_NF1}:8081" --fork2 "http://${IP_NF2}:8081" | tee "$HOME/cordon/artifacts/burst1/ecdsa-naive.json"

echo ""
echo "=== [2] LIVE ECDSA DEFENSE + HOOKS + WHOIS: CORDON-PROTECTED FORK ==="
D_CORD=$(copy_disk "$WDISK" "cordon-signer-boot")
M_CORD=$(vx machine create "$D_CORD" --name cordon-signer --cpus 1 --memory 512M \
  --label "cordon.workload=ecdsa-signer" \
  --net "eth0=${NET}" --egress "eth0=none" \
  --service "cordon-agent={\"host_url\":\"http://169.254.169.250\",\"reseed_signal\":1,\"freeze_on_capture\":true}" \
  --wait --json -- /usr/local/bin/ecdsa-signer --listen 0.0.0.0:8081 | jq -r .id)
sleep 1
MID_PARENT=$(vx machine exec "$M_CORD" -- cat /etc/machine-id 2>/dev/null || echo "none")
echo "Parent $M_CORD /etc/machine-id=$MID_PARENT"
echo "Parent WhoAmI via 169.254.169.250 (egress=none!):"
vx machine exec "$M_CORD" -- curl -sS http://169.254.169.250/v1/whoami && echo ""

P_CORD=$(vx machine capture "$M_CORD" --name cordon-signer-pnt --json | jq -r .id)
vx point wait "$P_CORD"
P_CORD_DISK=$(vx point get "$P_CORD" --json | jq -r '.disks[] | select(.name=="boot") | .disk')

D_CF1=$(copy_disk "$P_CORD_DISK" "cordon-fork-1-boot")
D_CF2=$(copy_disk "$P_CORD_DISK" "cordon-fork-2-boot")
M_CF1=$(vx machine create "$D_CF1" --point "$P_CORD" --name cordon-fork-1 --label "cordon.workload=ecdsa-signer" --net "eth0=${NET}" --egress "eth0=none" --wait --json | jq -r .id)
M_CF2=$(vx machine create "$D_CF2" --point "$P_CORD" --name cordon-fork-2 --label "cordon.workload=ecdsa-signer" --net "eth0=${NET}" --egress "eth0=none" --wait --json | jq -r .id)
sleep 2
IP_CF1=$(vx machine get "$M_CF1" --json | jq -r '.nets[0].address // .devices[]?.net?.address // empty' | head -n1)
IP_CF2=$(vx machine get "$M_CF2" --json | jq -r '.nets[0].address // .devices[]?.net?.address // empty' | head -n1)
MID_CF1=$(vx machine exec "$M_CF1" -- cat /etc/machine-id 2>/dev/null || echo "none")
MID_CF2=$(vx machine exec "$M_CF2" -- cat /etc/machine-id 2>/dev/null || echo "none")
echo "Cordon forks: $M_CF1 ($IP_CF1, mid=$MID_CF1) and $M_CF2 ($IP_CF2, mid=$MID_CF2)"
echo "Running live ECDSA key-recovery attack against Cordon-protected Virtax forks..."
"$BENCH" ecdsa --fork1 "http://${IP_CF1}:8081" --fork2 "http://${IP_CF2}:8081" | tee "$HOME/cordon/artifacts/burst1/ecdsa-cordon.json"

echo "=== Cordon Host Status (WhoIs + Lineage + Attestation) ==="
"$CTL" status | tee "$HOME/cordon/artifacts/burst1/cordon-status.json"

echo ""
echo "=== [3] EMPIRICAL RUNTIME FORK-PRNG MATRIX (Node.js + Python 3) ==="
# Node.js probe
D_NODE=$(copy_disk "$WDISK" "node-probe-boot")
M_NODE=$(vx machine create "$D_NODE" --name node-probe --cpus 1 --memory 512M --net "eth0=${NET}" --wait --json -- node /opt/cordon/probe.js | jq -r .id)
sleep 1
P_NODE=$(vx machine capture "$M_NODE" --name node-probe-pnt --json | jq -r .id)
vx point wait "$P_NODE"
P_NODE_D=$(vx point get "$P_NODE" --json | jq -r '.disks[] | select(.name=="boot") | .disk')
M_N1=$(vx machine create "$(copy_disk "$P_NODE_D" node-f1)" --point "$P_NODE" --name node-f1 --net "eth0=${NET}" --wait --json | jq -r .id)
M_N2=$(vx machine create "$(copy_disk "$P_NODE_D" node-f2)" --point "$P_NODE" --name node-f2 --net "eth0=${NET}" --wait --json | jq -r .id)
IP_N1=$(vx machine get "$M_N1" --json | jq -r '.nets[0].address // .devices[]?.net?.address // empty' | head -n1)
IP_N2=$(vx machine get "$M_N2" --json | jq -r '.nets[0].address // .devices[]?.net?.address // empty' | head -n1)
echo "Node fork1: $(curl -sS http://${IP_N1}:8082/)"
echo "Node fork2: $(curl -sS http://${IP_N2}:8082/)"

# Python 3 probe
D_PY=$(copy_disk "$WDISK" "py-probe-boot")
M_PY=$(vx machine create "$D_PY" --name py-probe --cpus 1 --memory 512M --net "eth0=${NET}" --wait --json -- python3 /opt/cordon/probe.py | jq -r .id)
sleep 1
P_PY=$(vx machine capture "$M_PY" --name py-probe-pnt --json | jq -r .id)
vx point wait "$P_PY"
P_PY_D=$(vx point get "$P_PY" --json | jq -r '.disks[] | select(.name=="boot") | .disk')
M_P1=$(vx machine create "$(copy_disk "$P_PY_D" py-f1)" --point "$P_PY" --name py-f1 --net "eth0=${NET}" --wait --json | jq -r .id)
M_P2=$(vx machine create "$(copy_disk "$P_PY_D" py-f2)" --point "$P_PY" --name py-f2 --net "eth0=${NET}" --wait --json | jq -r .id)
IP_P1=$(vx machine get "$M_P1" --json | jq -r '.nets[0].address // .devices[]?.net?.address // empty' | head -n1)
IP_P2=$(vx machine get "$M_P2" --json | jq -r '.nets[0].address // .devices[]?.net?.address // empty' | head -n1)
echo "Python fork1: $(curl -sS http://${IP_P1}:8083/)"
echo "Python fork2: $(curl -sS http://${IP_P2}:8083/)"

echo "=== BURST 1 VERIFY COMPLETE ==="
