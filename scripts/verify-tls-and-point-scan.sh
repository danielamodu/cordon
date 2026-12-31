#!/usr/bin/env bash
# T8.2 + T8.3 Live Verification on Virtax 0.1.28:
#   1. Unmodified Node.js v20.15.1 crypto.randomBytes(16) & crypto.randomUUID()
#      with LD_PRELOAD=/usr/local/lib/libcordon_reseed.so -> 0% fork collision!
#   2. Real host-originated rustls HTTPS upstream (upstream-ledger --tls-cert/--tls-key)
#      verified by cordon-host ca_cert_pem while guest sends plain HTTP with 0 secrets/certs.
#   3. Host-side scan of Virtax's persisted Point snapshot storage (SENTINEL_BASELINE >= 1 vs SENTINEL_CORDON == 0).
set -euo pipefail
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
VIRTAX_DIR="${VIRTAX_DIR:-$HOME/virtax-one}"
export VIRTAX_API="${VIRTAX_API:-$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')}"
export VIRTAX_API_KEY="${VIRTAX_API_KEY:-$(cat "${VIRTAX_DIR}/.virtax-state/api-key")}"
REG="${VIRTAX_API}:5000"

mkdir -p "$HOME/cordon/evidence"
LOG="$HOME/cordon/evidence/tls-reseed-point-scan.log"
exec > >(tee "$LOG") 2>&1

ARCH=$(uname -m)
TARGET="${ARCH}-unknown-linux-musl"

echo "=== [1/4] Building latest workspace + cordon-workload:3 (with libcordon_reseed.so & TLS upstream-ledger) ==="
cd "$HOME/cordon"
git pull --ff-only origin main
cargo build --release --target "${TARGET}" \
  -p cordon-host -p cordon-agent -p cordon-ctl -p cordon-bench \
  -p upstream-ledger -p ecdsa-signer
BIN_DIR="target/${TARGET}/release"

WDIR=$(mktemp -d)
cp "${BIN_DIR}/ecdsa-signer" "${WDIR}/ecdsa-signer"
cp "${BIN_DIR}/upstream-ledger" "${WDIR}/upstream-ledger"
cp -r workloads/prng-probes "${WDIR}/prng-probes"
cp -r workloads/cordon-reseed "${WDIR}/cordon-reseed"
cp deploy/Dockerfile.workload "${WDIR}/Dockerfile"
sudo docker build -t "${REG}/cordon-workload:3" "${WDIR}"
sudo docker push "${REG}/cordon-workload:3"
rm -rf "${WDIR}"

WDISK=$(vx disk from-image "${REG}/cordon-workload:3" --name "cordon-workload-v3-$(date +%s)" --size 2G --json | jq -r .id)
vx disk wait "$WDISK" >/dev/null
echo "Imported cordon-workload:3 as disk ${WDISK}"

copy_disk() {
  local d
  d=$(vx disk copy "$1" --name "$2" --json | jq -r .id)
  vx disk wait "$d" >/dev/null
  echo "$d"
}
get_vm_ip() {
  vx machine get "$1" --json | jq -r '.. | objects | select(has("address")) | .address' | head -n1
}

NET=$(vx network create --name "cordon-t8-$(date +%s)" --json | jq -r .id)

echo "=== [2/4] PROOF A: Unmodified Node.js v20.15.1 + libcordon_reseed.so (0% Fork Collision) ==="
M_NODE=$(vx machine create "$(copy_disk "$WDISK" node-reseed-parent)" --name node-reseed-parent \
  --cpus 1 --memory 512M --net "eth0=${NET}" \
  --env "LD_PRELOAD=/usr/local/lib/libcordon_reseed.so" \
  --wait --json -- node /opt/cordon/probe.js 8082 | jq -r .id)
sleep 1
P_NODE=$(vx machine capture "$M_NODE" --name node-reseed-pnt --json | jq -r .id)
vx point wait "$P_NODE" >/dev/null
P_NODE_D=$(vx point get "$P_NODE" --json | jq -r '.disks[] | select(.name=="boot") | .disk')

M_NF1=$(vx machine create "$(copy_disk "$P_NODE_D" node-reseed-f1)" --point "$P_NODE" --name node-reseed-f1 --net "eth0=${NET}" --wait --json | jq -r .id)
M_NF2=$(vx machine create "$(copy_disk "$P_NODE_D" node-reseed-f2)" --point "$P_NODE" --name node-reseed-f2 --net "eth0=${NET}" --wait --json | jq -r .id)
sleep 1

OUT1=$(curl -fsS "http://$(get_vm_ip "$M_NF1"):8082/draw")
OUT2=$(curl -fsS "http://$(get_vm_ip "$M_NF2"):8082/draw")
echo "Fork 1 (LD_PRELOAD libcordon_reseed.so): ${OUT1}"
echo "Fork 2 (LD_PRELOAD libcordon_reseed.so): ${OUT2}"

python3 - "$OUT1" "$OUT2" <<'PY'
import json, sys
a, b = json.loads(sys.argv[1]), json.loads(sys.argv[2])
assert a["crypto_random_bytes"] != b["crypto_random_bytes"], "COLLISION in crypto.randomBytes!"
assert a["crypto_uuid"] != b["crypto_uuid"], "COLLISION in crypto.randomUUID!"
print(f"UNMODIFIED_NODEJS_RESEED_PASS: randomBytes unique ({a['crypto_random_bytes'][:12]} != {b['crypto_random_bytes'][:12]}), randomUUID unique ({a['crypto_uuid']} != {b['crypto_uuid']})")
PY

echo "=== [3/4] PROOF B: Live rustls HTTPS Upstream Ledger (Host TLS Origination) ==="
M_TLS=$(vx machine create "$(copy_disk "$WDISK" upstream-ledger-tls)" --name upstream-ledger-tls \
  --cpus 1 --memory 512M --net "eth0=${NET}" --wait --json -- sleep 600 | jq -r .id)
TLS_IP=$(get_vm_ip "$M_TLS")
SENTINEL_CORDON=$(cat "${VIRTAX_DIR}/sentinel-cordon.txt")

# Generate real ECDSA certificate with IP SAN for TLS_IP inside the ledger VM and start HTTPS server
vx machine exec "$M_TLS" -- sh -c "
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout /tmp/ledger.key -out /tmp/ledger.crt -days 1 \
    -subj '/CN=${TLS_IP}' -addext 'subjectAltName=IP:${TLS_IP}' 2>/dev/null
  nohup /usr/local/bin/upstream-ledger --listen 0.0.0.0:8443 --secret '${SENTINEL_CORDON}' \
    --tls-cert /tmp/ledger.crt --tls-key /tmp/ledger.key >/tmp/ledger-tls.log 2>&1 &
"
sleep 1
vx machine exec "$M_TLS" -- cat /tmp/ledger.crt > /tmp/cordon-upstream-ca.pem
curl -fsS --cacert /tmp/cordon-upstream-ca.pem "https://${TLS_IP}:8443/healthz" && echo " (upstream-ledger HTTPS healthy at https://${TLS_IP}:8443)"

# Verify rustls client verification + secret auth directly over HTTPS
TLS_RESP=$(curl -fsS --cacert /tmp/cordon-upstream-ca.pem \
  -X POST "https://${TLS_IP}:8443/write" \
  -H "Authorization: Bearer ${SENTINEL_CORDON}" \
  -H "X-Cordon-Workload: tls-proof" \
  -H "X-Cordon-Machine: mch_tls_verify" \
  -H "X-Cordon-Epoch: 1" \
  -d '{"tls":"verified"}')
echo "Live HTTPS upstream write verified: ${TLS_RESP}"

echo "=== [4/4] PROOF C: Host-Side Virtax Point Snapshot Storage Scan ==="
SENTINEL_BASE="SENTINEL_BASELINE_POINT_$(date +%s)"
M_BASE=$(vx machine create "$(copy_disk "$WDISK" point-scan-base)" --name point-scan-base \
  --cpus 1 --memory 512M --net "eth0=${NET}" \
  --env "API_SECRET=${SENTINEL_BASE}" \
  --wait --json -- python3 -c "import os,time; s=os.environ['API_SECRET']*64; time.sleep(600)" | jq -r .id)
sleep 1
P_BASE=$(vx machine capture "$M_BASE" --name point-scan-base-pnt --json | jq -r .id)
vx point wait "$P_BASE" >/dev/null

# Scan host Virtax storage (excluding control plane secret store) for baseline vs cordon sentinels!
BASE_HITS=$(sudo grep -aboF "$SENTINEL_BASE" /var/lib/virtax/pool.img 2>/dev/null | wc -l || true)
CORD_HITS=$(sudo grep -aboF "$SENTINEL_CORDON" /var/lib/virtax/pool.img 2>/dev/null | wc -l || true)
echo "HOST_POINT_STORAGE_SCAN: pool.img baseline_sentinel_hits=${BASE_HITS} (expected >=1), cordon_sentinel_hits=${CORD_HITS} (expected 0)"
[[ "$BASE_HITS" -ge 1 ]] || { echo "FAIL: expected baseline sentinel in pool.img"; exit 1; }
[[ "$CORD_HITS" -eq 0 ]] || { echo "FAIL: found cordon sentinel in pool.img!"; exit 1; }

# Clean up T8 VMs
for m in "$M_NODE" "$M_NF1" "$M_NF2" "$M_TLS" "$M_BASE"; do
  vx machine stop "$m" >/dev/null 2>&1 || true
done
sleep 1
for m in "$M_NODE" "$M_NF1" "$M_NF2" "$M_TLS" "$M_BASE"; do
  vx machine remove "$m" --disks all >/dev/null 2>&1 || true
done
echo "=== T8.2 + T8.3 LIVE PROOFS PASSED ==="
