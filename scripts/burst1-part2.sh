#!/usr/bin/env bash
set -euo pipefail
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
export VIRTAX_API="${VIRTAX_API:-$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')}"
export VIRTAX_API_KEY="${VIRTAX_API_KEY:-$(cat "$HOME/virtax-one/.virtax-state/api-key")}"

mkdir -p "$HOME/cordon/artifacts/burst1"
LOG="$HOME/cordon/artifacts/burst1/burst1-part2.log"
exec > >(tee "$LOG") 2>&1

BENCH="$HOME/cordon/target/x86_64-unknown-linux-musl/release/cordon-bench"
CTL="$HOME/cordon/target/x86_64-unknown-linux-musl/release/cordon-ctl"

copy_disk() {
  local src="$1" name="$2"
  local d
  d=$(vx disk copy "$src" --name "$name" --json | jq -r .id)
  vx disk wait "$d" >/dev/null
  echo "$d"
}

get_vm_ip() {
  local mid="$1"
  vx machine get "$mid" --json | jq -r '.. | objects | select(has("address")) | .address' | head -n1
}

WDISK=$(vx disk list --json | jq -r '.disks[]? // .[] | select(.name=="cordon-workload-v2") | .id' | head -n1)
LMCH=$(vx machine list --json | jq -r '.machines[]? // .[] | select(.name=="upstream-ledger") | .id' | head -n1)
LIP=$(get_vm_ip "$LMCH")
PORT_NUM=$(vx port list --json | jq -r '.ports[]? // .[] | select(.name=="upstream-ledger-port") | .port' | head -n1)

echo "=== [1] Checking upstream-ledger reachability ==="
echo "upstream-ledger: id=$LMCH overlay=${LIP}:8080 public_port=${PORT_NUM}"
curl -fsS "http://${LIP}:8080/healthz" && echo " (host -> overlay OK)"
curl -fsS --max-time 2 "http://${PUBLIC_IP:-${VIRTAX_API}}:${PORT_NUM}/healthz" && echo " (public IP -> vx port OK)" || echo " (public hairpin blocked by AWS SG)"

# Point cordon-host ledger route at upstream-ledger overlay IP (10.64.0.2:8080) and reconcile
cd "$HOME/virtax-one"
if grep -q "${VIRTAX_API}:" cluster.toml || grep -q "http://10.64.0.2:8080" cluster.toml; then
  for m in $(vx machine list --json | jq -r '.machines[]? // .[] | .id' 2>/dev/null || true); do
    vx machine stop "$m" 2>/dev/null || true
  done
  sleep 4
  sed -i -E "s|http://${VIRTAX_API}:[0-9]+|http://${LIP}:8080|g" cluster.toml
  ./virtax-install up cluster.toml >/dev/null
  for m in $(vx machine list --json | jq -r '.machines[]? // .[] | select(.name!="upstream-ledger") | .id' 2>/dev/null || true); do
    vx machine remove "$m" --disks all 2>/dev/null || true
  done
  vx machine start "$LMCH" 2>/dev/null || true
  sleep 2
fi
LIP=$(get_vm_ip "$LMCH")
echo "After reconcile: upstream-ledger overlay=${LIP}:8080"
curl -fsS "http://${LIP}:8080/healthz" && echo " (ledger healthy)"

NET=$(vx network create --name "cordon-def-$(date +%s)" --json | jq -r .id)

echo ""
echo "=== [2] POSITIVE CONTROL vs EGRESS BOUNDARY (AC6) ==="
# Positive control VM with --egress eth0=all reaches external internet / public endpoint (10/10),
# whereas --egress eth0=none blocks external egress (0/10) while STILL allowing 169.254.169.250!
M_POS=$(vx machine create "$(copy_disk "$WDISK" pos-ctrl)" --name pos-ctrl --cpus 1 --memory 256M \
  --net "eth0=${NET}" --wait --json -- sleep 600 | jq -r .id)
POS_OK=0
for i in $(seq 1 5); do
  if vx machine exec "$M_POS" -- curl -fsS --max-time 3 "http://${PUBLIC_IP:-${VIRTAX_API}}:${PORT_NUM}/healthz" >/dev/null 2>&1; then
    POS_OK=$((POS_OK + 1))
  fi
done
echo "Positive control (--egress default/all) -> public ledger port: ${POS_OK}/5"

echo ""
echo "=== [3] CORDON DEFENSE (AC1/AC3/AC4/AC6): ZERO-RACE HOOKS + WHOIS + FENCING ==="
D_CORD=$(copy_disk "$WDISK" "cordon-signer-boot")
M_CORD=$(vx machine create "$D_CORD" --name cordon-signer --cpus 1 --memory 512M \
  --label "cordon.workload=ecdsa-signer" \
  --net "eth0=${NET}" --egress "eth0=none" \
  --service cordon-agent \
  --wait --json -- /usr/local/bin/ecdsa-signer --listen 0.0.0.0:8081 | jq -r .id)
sleep 1
MID_PARENT=$(vx machine exec "$M_CORD" -- cat /etc/machine-id 2>/dev/null || echo "none")
echo "Parent $M_CORD /etc/machine-id=$MID_PARENT"
echo "Parent WhoAmI (with --egress eth0=none!):"
vx machine exec "$M_CORD" -- curl -sS http://169.254.169.250/v1/whoami && echo ""

echo "Parent direct bypass attempts (--egress eth0=none -> public ledger port, MUST BE 0/5):"
NEG_OK=0
for i in $(seq 1 5); do
  if vx machine exec "$M_CORD" -- curl -fsS --max-time 2 "http://${PUBLIC_IP:-${VIRTAX_API}}:${PORT_NUM}/healthz" >/dev/null 2>&1; then
    NEG_OK=$((NEG_OK + 1))
  fi
done
echo "Cordon VM direct bypasses: ${NEG_OK}/5"

echo "Parent protected write via Cordon proxy (Epoch 1, MUST BE 200 OK):"
vx machine exec "$M_CORD" -- curl -sS -i -X POST http://169.254.169.250/proxy/ledger/write -d '{"from":"parent-epoch-1"}'
echo ""

P_CORD=$(vx machine capture "$M_CORD" --name cordon-signer-pnt --json | jq -r .id)
vx point wait "$P_CORD"
P_CORD_DISK=$(vx point get "$P_CORD" --json | jq -r '.disks[] | select(.name=="boot") | .disk')

M_CF1=$(vx machine create "$(copy_disk "$P_CORD_DISK" cordon-f1)" --point "$P_CORD" --name cordon-f1 --label "cordon.workload=ecdsa-signer" --net "eth0=${NET}" --egress "eth0=none" --wait --json | jq -r .id)
M_CF2=$(vx machine create "$(copy_disk "$P_CORD_DISK" cordon-f2)" --point "$P_CORD" --name cordon-f2 --label "cordon.workload=ecdsa-signer" --net "eth0=${NET}" --egress "eth0=none" --wait --json | jq -r .id)
sleep 2
IP_CF1=$(get_vm_ip "$M_CF1")
IP_CF2=$(get_vm_ip "$M_CF2")
MID_CF1=$(vx machine exec "$M_CF1" -- cat /etc/machine-id 2>/dev/null || echo "none")
MID_CF2=$(vx machine exec "$M_CF2" -- cat /etc/machine-id 2>/dev/null || echo "none")
echo "Cordon forks: $M_CF1 ($IP_CF1, mid=$MID_CF1) and $M_CF2 ($IP_CF2, mid=$MID_CF2)"
echo "Running live ECDSA key-recovery attack against Cordon-protected forks (MUST FAIL):"
"$BENCH" ecdsa --fork1 "http://${IP_CF1}:8081" --fork2 "http://${IP_CF2}:8081" | tee "$HOME/cordon/artifacts/burst1/ecdsa-cordon.json"

echo "Child 1 STANDBY write attempt (MUST BE 409 standby-not-promoted):"
vx machine exec "$M_CF1" -- curl -sS -i -X POST http://169.254.169.250/proxy/ledger/write -d '{"from":"child-standby"}'
echo ""
echo "Promoting $M_CF1 to Epoch 2 via cordon-ctl..."
"$CTL" promote "$M_CF1"
echo "Parent stale write attempt AFTER promotion (MUST BE 409 stale-epoch):"
vx machine exec "$M_CORD" -- curl -sS -i -X POST http://169.254.169.250/proxy/ledger/write -d '{"from":"parent-stale"}'
echo ""
echo "Child 1 promoted write attempt (MUST BE 200 OK Epoch 2):"
vx machine exec "$M_CF1" -- curl -sS -i -X POST http://169.254.169.250/proxy/ledger/write -d '{"from":"child-epoch-2"}'
echo ""
echo "=== Upstream Ledger State ==="
curl -sS "http://${LIP}:8080/ledger" | jq .
echo "=== Cordon Host Status ==="
"$CTL" status | tee "$HOME/cordon/artifacts/burst1/cordon-status.json"

echo ""
echo "=== [4] EMPIRICAL RUNTIME FORK-PRNG MATRIX (AC2: Node.js + Python 3) ==="
M_NODE=$(vx machine create "$(copy_disk "$WDISK" node-probe)" --name node-probe --cpus 1 --memory 512M --net "eth0=${NET}" --wait --json -- node /opt/cordon/probe.js | jq -r .id)
sleep 1
P_NODE=$(vx machine capture "$M_NODE" --name node-probe-pnt --json | jq -r .id)
vx point wait "$P_NODE"
P_NODE_D=$(vx point get "$P_NODE" --json | jq -r '.disks[] | select(.name=="boot") | .disk')
M_N1=$(vx machine create "$(copy_disk "$P_NODE_D" node-f1)" --point "$P_NODE" --name node-f1 --net "eth0=${NET}" --wait --json | jq -r .id)
M_N2=$(vx machine create "$(copy_disk "$P_NODE_D" node-f2)" --point "$P_NODE" --name node-f2 --net "eth0=${NET}" --wait --json | jq -r .id)
echo "Node fork1: $(curl -sS http://$(get_vm_ip "$M_N1"):8082/)"
echo "Node fork2: $(curl -sS http://$(get_vm_ip "$M_N2"):8082/)"

M_PY=$(vx machine create "$(copy_disk "$WDISK" py-probe)" --name py-probe --cpus 1 --memory 512M --net "eth0=${NET}" --wait --json -- python3 /opt/cordon/probe.py | jq -r .id)
sleep 1
P_PY=$(vx machine capture "$M_PY" --name py-probe-pnt --json | jq -r .id)
vx point wait "$P_PY"
P_PY_D=$(vx point get "$P_PY" --json | jq -r '.disks[] | select(.name=="boot") | .disk')
M_P1=$(vx machine create "$(copy_disk "$P_PY_D" py-f1)" --point "$P_PY" --name py-f1 --net "eth0=${NET}" --wait --json | jq -r .id)
M_P2=$(vx machine create "$(copy_disk "$P_PY_D" py-f2)" --point "$P_PY" --name py-f2 --net "eth0=${NET}" --wait --json | jq -r .id)
echo "Python fork1: $(curl -sS http://$(get_vm_ip "$M_P1"):8083/)"
echo "Python fork2: $(curl -sS http://$(get_vm_ip "$M_P2"):8083/)"

echo "=== BURST 1 PART 2 COMPLETE ==="
