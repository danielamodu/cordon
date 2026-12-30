#!/usr/bin/env bash
# Live 1,000-request concurrent cross-VM fencing + Hosted/Call attestation verification on real Virtax 0.1.28!
set -euo pipefail
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
VIRTAX_DIR="${VIRTAX_DIR:-$HOME/virtax-one}"
export VIRTAX_API="${VIRTAX_API:-$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')}"
export VIRTAX_API_KEY="${VIRTAX_API_KEY:-$(cat "${VIRTAX_DIR}/.virtax-state/api-key")}"
REG="${VIRTAX_API}:5000"

mkdir -p "$HOME/cordon/evidence"
LOG="$HOME/cordon/evidence/live-1000-fence.log"
exec > >(tee "$LOG") 2>&1

ARCH=$(uname -m)
TARGET="${ARCH}-unknown-linux-musl"
CTL="$HOME/cordon/target/${TARGET}/release/cordon-ctl"

echo "=== [1/4] Updating repo & pushing cordon-host:2 + cordon-agent:2 (Hosted/Call verified attest) ==="
cd "$HOME/cordon"
git pull --ff-only origin main
cargo build --release --target "${TARGET}" -p cordon-host -p cordon-agent -p cordon-ctl
BIN_DIR="target/${TARGET}/release"

push_scratch_v2() {
  local name="$1" bin_path="$2"
  local tmpdir
  tmpdir=$(mktemp -d)
  cp "${bin_path}" "${tmpdir}/${name}"
  chmod +x "${tmpdir}/${name}"
  tar -cf "${tmpdir}/layer.tar" -C "${tmpdir}" "${name}"
  crane append --insecure -f "${tmpdir}/layer.tar" -t "${REG}/${name}:2"
  crane mutate --insecure --entrypoint "/${name}" "${REG}/${name}:2"
  rm -rf "${tmpdir}"
  echo "Pushed ${REG}/${name}:2"
}
push_scratch_v2 "cordon-host" "${BIN_DIR}/cordon-host"
push_scratch_v2 "cordon-agent" "${BIN_DIR}/cordon-agent"

echo "=== [2/4] Reconciling Virtax cluster to cordon-host:2 & cordon-agent:2 ==="
for m in $(vx machine list --json | jq -r '.machines[]? | .id' 2>/dev/null || true); do
  vx machine stop "$m" --force >/dev/null 2>&1 || vx machine stop "$m" >/dev/null 2>&1 || true
done
for _ in $(seq 1 20); do
  RUNNING=$(vx machine list --json | jq '[.machines[]? | select(.phase == "running")] | length')
  [ "$RUNNING" = "0" ] && break
  sleep 0.5
done
cd "${VIRTAX_DIR}"
sed -i -e "s|cordon-host:[0-9]\+|cordon-host:2|g" -e "s|cordon-agent:[0-9]\+|cordon-agent:2|g" cluster.toml
./virtax-install up cluster.toml >/dev/null

# Restart upstream-ledger and clean up old test VMs
for m in $(vx machine list --json | jq -r '.machines[]? // .[] | select(.name!="upstream-ledger") | .id' 2>/dev/null || true); do
  vx machine remove "$m" --disks all >/dev/null 2>&1 || true
done
LMCH=$(vx machine list --json | jq -r '.machines[]? // .[] | select(.name=="upstream-ledger") | .id' | head -n1)
vx machine start "$LMCH" >/dev/null 2>&1 || true
sleep 2
LIP=$(vx machine get "$LMCH" --json | jq -r '.. | objects | select(has("address")) | .address' | head -n1)
curl -fsS "http://${LIP}:8080/healthz" && echo " (upstream-ledger healthy at ${LIP}:8080)"

copy_disk() {
  local d
  d=$(vx disk copy "$1" --name "$2" --json | jq -r .id)
  vx disk wait "$d" >/dev/null
  echo "$d"
}

WDISK=$(vx disk list --json | jq -r '.disks[]? // .[] | select(.name=="cordon-workload-v2") | .id' | head -n1)
NET=$(vx network create --name "cordon-fence1k-$(date +%s)" --json | jq -r .id)
WL="live-fence-1k-$(date +%s)"

echo "=== [3/4] Live Hosted/Call Attestation + Spoof Rejection Test ==="
M_P=$(vx machine create "$(copy_disk "$WDISK" fence-parent)" --name fence-parent --cpus 1 --memory 512M \
  --label "cordon.workload=${WL}" --net "eth0=${NET}" --egress "eth0=none" --service cordon-agent \
  --wait --json -- sleep 600 | jq -r .id)
sleep 1
# Establish parent Epoch 1
vx machine exec "$M_P" -- curl -fsS -X POST http://169.254.169.250/proxy/ledger/write -d '{"init":"parent"}' && echo ""

P_SNAP=$(vx machine capture "$M_P" --name fence-parent-pnt --json | jq -r .id)
vx point wait "$P_SNAP" >/dev/null
P_DISK=$(vx point get "$P_SNAP" --json | jq -r '.disks[] | select(.name=="boot") | .disk')

M_C=$(vx machine create "$(copy_disk "$P_DISK" fence-child)" --point "$P_SNAP" --name fence-child \
  --label "cordon.workload=${WL}" --net "eth0=${NET}" --egress "eth0=none" --wait --json | jq -r .id)
sleep 2

# Confirm cordon-agent auto-attested via Hosted/Call Inspect!
CHILD_STATE=$("$CTL" status | jq -r --arg id "$M_C" '.incarnations[$id].state')
echo "Child $M_C state after real Hosted/Call Inspect verification: ${CHILD_STATE} (expected STANDBY)"
[[ "$CHILD_STATE" == "STANDBY" ]] || { echo "FAIL: expected STANDBY, got ${CHILD_STATE}"; exit 1; }

# Rogue guest process tries to spoof /v1/attest with bad format & mismatched 32-hex hash
SPOOF_BAD_FMT=$(vx machine exec "$M_C" -- curl -sS -o /dev/null -w "%{http_code}" -X POST http://169.254.169.250/v1/attest -H 'content-type: application/json' -d '{"new_machine_id_hash":"deadbeef","sockets_destroyed":0,"signaled_pids":[],"hook_moment":"FAKE","hygiene_ms":0,"freeze_mode":"none"}')
SPOOF_MISMATCH=$(vx machine exec "$M_C" -- curl -sS -o /dev/null -w "%{http_code}" -X POST http://169.254.169.250/v1/attest -H 'content-type: application/json' -d '{"new_machine_id_hash":"ffffffffffffffffffffffffffffffff","sockets_destroyed":0,"signaled_pids":[],"hook_moment":"FAKE","hygiene_ms":0,"freeze_mode":"none"}')
echo "Live spoof tests: bad_format_http=${SPOOF_BAD_FMT} (expected 400), mismatched_hosted_call_http=${SPOOF_MISMATCH} (expected 403)"
[[ "$SPOOF_BAD_FMT" == "400" ]] || { echo "FAIL: expected 400, got ${SPOOF_BAD_FMT}"; exit 1; }
[[ "$SPOOF_MISMATCH" == "403" ]] || { echo "FAIL: expected 403, got ${SPOOF_MISMATCH}"; exit 1; }

echo "=== [4/4] LIVE 1,000-REQUEST CONCURRENT FENCING ACROSS REAL VIRTAX VMs ==="
SPAM_PY='
import concurrent.futures, urllib.request, urllib.error, json, sys, time
role = sys.argv[1]
n = int(sys.argv[2])
counts = {"200": 0, "409": 0, "other": 0}
def one(i):
    req = urllib.request.Request(
        "http://169.254.169.250/proxy/ledger/write",
        data=json.dumps({"role": role, "i": i}).encode(),
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=4) as r:
            r.read()
            return str(r.status)
    except urllib.error.HTTPError as e:
        return str(e.code)
    except Exception:
        return "other"

with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
    for code in ex.map(one, range(n)):
        counts[code if code in counts else "other"] += 1
print(json.dumps({"role": role, "n": n, "counts": counts}))
'

vx machine exec "$M_P" -- python3 -c "$SPAM_PY" parent 500 > /tmp/fence-parent.out &
PID_P=$!
vx machine exec "$M_C" -- python3 -c "$SPAM_PY" child 500 > /tmp/fence-child.out &
PID_C=$!

# Trigger atomic promotion mid-race while both real VMs are hammering 169.254.169.250!
sleep 0.35
echo "Triggering cordon-ctl promote $M_C MID-RACE..."
"$CTL" promote "$M_C"

wait "$PID_P"
wait "$PID_C"
cat /tmp/fence-parent.out
cat /tmp/fence-child.out

# Verify strict monotonic epochs & 0 stale writes directly from upstream-ledger!
python3 - "$LIP" "$WL" <<'PY'
import urllib.request, json, sys
lip, wl = sys.argv[1], sys.argv[2]
data = json.loads(urllib.request.urlopen(f"http://{lip}:8080/ledger", timeout=5).read())
entries = [e for e in data["entries"] if e["workload"] == wl]
max_ep = 0
stale = 0
ep1 = 0
ep2 = 0
for e in entries:
    ep = e["epoch"]
    if ep < max_ep:
        stale += 1
    if ep > max_ep:
        max_ep = ep
    if ep == 1: ep1 += 1
    if ep == 2: ep2 += 1
print(f"LIVE_1000_FENCE_VERIFIED: workload={wl} total_accepted={len(entries)} epoch1_writes={ep1} epoch2_writes={ep2} ledger_stale_rejections={data['stale_rejections']} stale_writes_accepted={stale}")
assert stale == 0, f"Found {stale} stale writes!"
assert data["stale_rejections"] == 0, f"Ledger saw {data['stale_rejections']} stale rejections!"
assert ep2 > 0, "Expected epoch 2 writes from promoted child!"
PY

# Clean up fence VMs
vx machine stop "$M_P" "$M_C" >/dev/null 2>&1 || true
sleep 1
vx machine remove "$M_P" --disks all >/dev/null 2>&1 || true
vx machine remove "$M_C" --disks all >/dev/null 2>&1 || true
echo "=== T7.2 LIVE 1,000-REQ FENCING & HOSTED/CALL ATTESTATION PASSED ==="
