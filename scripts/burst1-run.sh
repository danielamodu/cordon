#!/usr/bin/env bash
set -euo pipefail
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
export VIRTAX_API="${VIRTAX_API:-$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')}"
export VIRTAX_API_KEY="${VIRTAX_API_KEY:-$(cat "$HOME/virtax-one/.virtax-state/api-key")}"

mkdir -p "$HOME/cordon/artifacts/burst1"
LOG="$HOME/cordon/artifacts/burst1/burst1-live.log"
exec > >(tee "$LOG") 2>&1

BENCH="$HOME/cordon/target/x86_64-unknown-linux-musl/release/cordon-bench"
CTL="$HOME/cordon/target/x86_64-unknown-linux-musl/release/cordon-ctl"

echo "=== [0] Rebuilding cordon-workload:2 with CMD [/bin/sh] ==="
cat > "$HOME/cordon/deploy/Dockerfile.workload" <<'DF'
FROM alpine:3.20
RUN apk add --no-cache nodejs python3 ca-certificates iproute2 curl
COPY ecdsa-signer /usr/local/bin/ecdsa-signer
COPY upstream-ledger /usr/local/bin/upstream-ledger
COPY prng-probes/probe.js /opt/cordon/probe.js
COPY prng-probes/probe.py /opt/cordon/probe.py
COPY prng-probes/probe.go /opt/cordon/probe.go
CMD ["/bin/sh"]
DF

WDIR=$(mktemp -d)
BIN_DIR="$HOME/cordon/target/x86_64-unknown-linux-musl/release"
cp "${BIN_DIR}/ecdsa-signer" "${WDIR}/ecdsa-signer"
cp "${BIN_DIR}/upstream-ledger" "${WDIR}/upstream-ledger"
cp -r "$HOME/cordon/workloads/prng-probes" "${WDIR}/prng-probes"
cp "$HOME/cordon/deploy/Dockerfile.workload" "${WDIR}/Dockerfile"
sudo docker build -t ${VIRTAX_API}:5000/cordon-workload:2 "${WDIR}"
sudo docker push ${VIRTAX_API}:5000/cordon-workload:2
rm -rf "${WDIR}"

# Clean up any prior test VMs
for m in $(vx machine list --json | jq -r '.machines[]? // .[] | .id' 2>/dev/null || true); do
  vx machine stop "$m" 2>/dev/null || true
  vx machine remove "$m" --disks all 2>/dev/null || true
done

WDISK=$(vx disk list --json | jq -r '.disks[]? // .[] | select(.name=="cordon-workload-v2") | .id' | head -n1 || true)
if [ -z "$WDISK" ]; then
  WDISK=$(vx disk from-image ${VIRTAX_API}:5000/cordon-workload:2 --name cordon-workload-v2 --json | jq -r .id)
  vx disk wait "$WDISK"
fi
echo "WDISK=$WDISK"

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

echo ""
echo "=== [1] Starting isolated upstream-ledger VM & verifying vx port ==="
UNET=$(vx network list --json | jq -r '.networks[]? // .[] | select(.name=="cordon-upstream") | .id' | head -n1)
LDISK=$(copy_disk "$WDISK" "upstream-ledger-v2-$(date +%s)")
SENTINEL=$(cat "$HOME/virtax-one/sentinel-cordon.txt")
LMCH=$(vx machine create "$LDISK" --name upstream-ledger --cpus 1 --memory 512M \
  --net "eth0=${UNET}" --env "LEDGER_SECRET=${SENTINEL}" --wait --json \
  -- /usr/local/bin/upstream-ledger --listen 0.0.0.0:8080 | jq -r .id)
LIP=$(get_vm_ip "$LMCH")
PORT_ID=$(vx port list --json | jq -r '.ports[]? // .[] | select(.name=="upstream-ledger-port") | .id' | head -n1)
vx port route "$PORT_ID" --to "${LMCH}:eth0:8080"
PORT_NUM=$(vx port get "$PORT_ID" --json | jq -r .port)
sleep 1
echo "upstream-ledger: id=${LMCH} overlay=${LIP}:8080 public=${VIRTAX_API}:${PORT_NUM}"
curl -fsS "http://${VIRTAX_API}:${PORT_NUM}/healthz" && echo " (public port OK)"

NET=$(vx network create --name "cordon-burst1-$(date +%s)" --json | jq -r .id)
echo "TEST_NET=$NET"

echo ""
echo "=== [2] LIVE EXPLOIT (AC1 BASELINE): NAIVE VIRTAX FORK -> PRIVATE KEY THEFT ==="
D_NAIVE=$(copy_disk "$WDISK" "naive-signer-boot")
M_NAIVE=$(vx machine create "$D_NAIVE" --name naive-signer --cpus 1 --memory 512M \
  --net "eth0=${NET}" --wait --json \
  -- /usr/local/bin/ecdsa-signer --listen 0.0.0.0:8081 | jq -r .id)
sleep 1
P_NAIVE=$(vx machine capture "$M_NAIVE" --name naive-signer-pnt --json | jq -r .id)
vx point wait "$P_NAIVE"
P_NAIVE_DISK=$(vx point get "$P_NAIVE" --json | jq -r '.disks[] | select(.name=="boot") | .disk')

M_NF1=$(vx machine create "$(copy_disk "$P_NAIVE_DISK" naive-f1)" --point "$P_NAIVE" --name naive-f1 --net "eth0=${NET}" --wait --json | jq -r .id)
M_NF2=$(vx machine create "$(copy_disk "$P_NAIVE_DISK" naive-f2)" --point "$P_NAIVE" --name naive-f2 --net "eth0=${NET}" --wait --json | jq -r .id)
IP_NF1=$(get_vm_ip "$M_NF1")
IP_NF2=$(get_vm_ip "$M_NF2")
echo "Naive forks: $M_NF1 ($IP_NF1) and $M_NF2 ($IP_NF2)"
"$BENCH" ecdsa --fork1 "http://${IP_NF1}:8081" --fork2 "http://${IP_NF2}:8081" | tee "$HOME/cordon/artifacts/burst1/ecdsa-naive.json"

echo ""
echo "=== [3] CORDON DEFENSE (AC1/AC3/AC6): ZERO-RACE HOOKS + WHOIS + EGRESS BOUNDARY ==="
D_CORD=$(copy_disk "$WDISK" "cordon-signer-boot")
M_CORD=$(vx machine create "$D_CORD" --name cordon-signer --cpus 1 --memory 512M \
  --label "cordon.workload=ecdsa-signer" \
  --net "eth0=${NET}" --egress "eth0=none" \
  --service "cordon-agent={\"host_url\":\"http://169.254.169.250\",\"reseed_signal\":1,\"freeze_on_capture\":true}" \
  --wait --json -- /usr/local/bin/ecdsa-signer --listen 0.0.0.0:8081 | jq -r .id)
sleep 1
MID_PARENT=$(vx machine exec "$M_CORD" -- cat /etc/machine-id 2>/dev/null || echo "none")
echo "Parent $M_CORD /etc/machine-id=$MID_PARENT"
echo "Parent WhoAmI (with --egress eth0=none!):"
vx machine exec "$M_CORD" -- curl -sS http://169.254.169.250/v1/whoami && echo ""
echo "Parent protected write via Cordon proxy (Epoch 1):"
vx machine exec "$M_CORD" -- curl -sS -i -X POST http://169.254.169.250/proxy/ledger/write -d '{"from":"parent-epoch-1"}' | head -n 12
echo ""
echo "Parent direct bypass attempt to upstream-ledger (MUST FAIL with --egress eth0=none):"
vx machine exec "$M_CORD" -- curl -sS --max-time 2 "http://${VIRTAX_API}:${PORT_NUM}/healthz" && echo "UNEXPECTED_BYPASS" || echo "DIRECT_BYPASS_BLOCKED_OK"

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
"$BENCH" ecdsa --fork1 "http://${IP_CF1}:8081" --fork2 "http://${IP_CF2}:8081" | tee "$HOME/cordon/artifacts/burst1/ecdsa-cordon.json"

echo "Child 1 STANDBY write attempt (MUST BE 409 standby-not-promoted):"
vx machine exec "$M_CF1" -- curl -sS -i -X POST http://169.254.169.250/proxy/ledger/write -d '{"from":"child-standby"}' | head -n 8
echo ""
echo "Promoting $M_CF1 to Epoch 2 via cordon-ctl..."
"$CTL" promote "$M_CF1"
echo "Parent stale write attempt AFTER promotion (MUST BE 409 stale-epoch):"
vx machine exec "$M_CORD" -- curl -sS -i -X POST http://169.254.169.250/proxy/ledger/write -d '{"from":"parent-stale"}' | head -n 8
echo ""
echo "Child 1 promoted write attempt (MUST BE 200 OK Epoch 2):"
vx machine exec "$M_CF1" -- curl -sS -i -X POST http://169.254.169.250/proxy/ledger/write -d '{"from":"child-epoch-2"}' | head -n 10
echo ""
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

echo "=== ALL BURST 1 LIVE PROOFS COMPLETE ==="
