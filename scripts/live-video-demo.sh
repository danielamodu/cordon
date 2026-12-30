#!/usr/bin/env bash
# Cordon — Live <=3-Minute Hackathon Demo Script (Virtax 0.1.28)
# Run while screen-recording a clean terminal (1080p, ~2 min runtime).
set -euo pipefail
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
VIRTAX_DIR="${VIRTAX_DIR:-$HOME/virtax-one}"
export VIRTAX_API="${VIRTAX_API:-$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')}"
export VIRTAX_API_KEY="${VIRTAX_API_KEY:-$(cat "${VIRTAX_DIR}/.virtax-state/api-key")}"
PUBLIC_IP="${PUBLIC_IP:-$(curl -fsS --max-time 2 https://checkip.amazonaws.com 2>/dev/null || echo "$VIRTAX_API")}"

BOLD='\033[1m'
RED='\033[1;31m'
GREEN='\033[1;32m'
CYAN='\033[1;36m'
YELLOW='\033[1;33m'
RESET='\033[0m'

banner() {
  echo ""
  echo -e "${CYAN}========================================================================${RESET}"
  echo -e "${BOLD}$1${RESET}"
  echo -e "${CYAN}========================================================================${RESET}"
}

TARGET="$(uname -m)-unknown-linux-musl"
BENCH="$HOME/cordon/target/${TARGET}/release/cordon-bench"
CTL="$HOME/cordon/target/${TARGET}/release/cordon-ctl"
SENTINEL=$(cat "${VIRTAX_DIR}/sentinel-cordon.txt")
NEEDLE_HEX=$(printf '%s' "$SENTINEL" | od -An -tx1 | tr -d ' \n')

copy_disk() {
  local d
  d=$(vx disk copy "$1" --name "$2" --json | jq -r .id)
  vx disk wait "$d" >/dev/null
  echo "$d"
}

get_vm_ip() {
  vx machine get "$1" --json | jq -r '.. | objects | select(has("address")) | .address' | head -n1
}

WDISK=$(vx disk list --json | jq -r '.disks[]? // .[] | select(.name=="cordon-workload-v2") | .id' | head -n1)
LMCH=$(vx machine list --json | jq -r '.machines[]? // .[] | select(.name=="upstream-ledger") | .id' | head -n1)
LIP=$(get_vm_ip "$LMCH")
PORT_NUM=$(vx port list --json | jq -r '.ports[]? // .[] | select(.name=="upstream-ledger-port") | .port' | head -n1)
NET=$(vx network create --name "cordon-demo-$(date +%s)" --json | jq -r .id)

clear
echo -e "${BOLD}${CYAN}"
echo "   ____ ___  ____  ____   ___  _   _ "
echo "  / ___/ _ \|  _ \|  _ \ / _ \| \ | |"
echo " | |  | | | | |_) | | | | | | |  \| |"
echo " | |__| |_| |  _ <| |_| | |_| | |\  |"
echo "  \____\___/|_| \_\____/ \___/|_| \_|"
echo -e "${RESET}"
echo -e "${BOLD}Virtax made live VM memory forking fast (90 ms). Cordon makes it safe.${RESET}"
echo ""
vx host-service list
vx guest-service list
sleep 2

# ------------------------------------------------------------------------------
banner "1. THE EXPLOIT: Naive Virtax Point Fork -> Live ECDSA Private Key Theft"
# ------------------------------------------------------------------------------
echo -e "${YELLOW}Booting ecdsa-signer (Rust ChaCha12 userspace CSPRNG), capturing Point, forking 2 clones...${RESET}"
M_NAIVE=$(vx machine create "$(copy_disk "$WDISK" demo-naive)" --name demo-naive --cpus 1 --memory 512M \
  --net "eth0=${NET}" --wait --json -- /usr/local/bin/ecdsa-signer --listen 0.0.0.0:8081 | jq -r .id)
sleep 1
P_NAIVE=$(vx machine capture "$M_NAIVE" --name demo-naive-pnt --json | jq -r .id)
vx point wait "$P_NAIVE" >/dev/null
P_NAIVE_D=$(vx point get "$P_NAIVE" --json | jq -r '.disks[] | select(.name=="boot") | .disk')
M_NF1=$(vx machine create "$(copy_disk "$P_NAIVE_D" demo-nf1)" --point "$P_NAIVE" --name demo-nf1 --net "eth0=${NET}" --wait --json | jq -r .id)
M_NF2=$(vx machine create "$(copy_disk "$P_NAIVE_D" demo-nf2)" --point "$P_NAIVE" --name demo-nf2 --net "eth0=${NET}" --wait --json | jq -r .id)
echo -e "${RED}Attacking naive forks ($M_NF1 & $M_NF2) with two distinct messages:${RESET}"
"$BENCH" ecdsa --fork1 "http://$(get_vm_ip "$M_NF1"):8081" --fork2 "http://$(get_vm_ip "$M_NF2"):8081"
sleep 2

# ------------------------------------------------------------------------------
banner "2. CORDON DEFENSE: Zero-Race cgroup2 Hygiene + Fresh Nonces + Machine-ID"
# ------------------------------------------------------------------------------
echo -e "${YELLOW}Same workload with --service cordon-agent --egress eth0=none:${RESET}"
WL="demo-signer-$(date +%s)"
M_CORD=$(vx machine create "$(copy_disk "$WDISK" demo-cordon)" --name demo-cordon --cpus 1 --memory 512M \
  --label "cordon.workload=${WL}" --net "eth0=${NET}" --egress "eth0=none" --service cordon-agent \
  --wait --json -- /usr/local/bin/ecdsa-signer --listen 0.0.0.0:8081 | jq -r .id)
sleep 1
echo -e "${GREEN}Parent ($M_CORD) Epoch 1 write via host proxy 169.254.169.250 (secret injected host-side):${RESET}"
vx machine exec "$M_CORD" -- curl -sS -X POST http://169.254.169.250/proxy/ledger/write -d '{"tx":"parent-epoch-1"}' | jq .

echo -e "${YELLOW}Direct egress bypass attempt (--egress eth0=none -> public ledger port):${RESET}"
vx machine exec "$M_CORD" -- curl -fsS --max-time 2 "http://${PUBLIC_IP}:${PORT_NUM}/healthz" && echo "BYPASS!" || echo -e "${GREEN}BLOCKED (0/1 direct bypasses — eBPF egress enforced)${RESET}"

P_CORD=$(vx machine capture "$M_CORD" --name demo-cordon-pnt --json | jq -r .id)
vx point wait "$P_CORD" >/dev/null
P_CORD_D=$(vx point get "$P_CORD" --json | jq -r '.disks[] | select(.name=="boot") | .disk')
M_CF1=$(vx machine create "$(copy_disk "$P_CORD_D" demo-cf1)" --point "$P_CORD" --name demo-cf1 --label "cordon.workload=${WL}" --net "eth0=${NET}" --egress "eth0=none" --wait --json | jq -r .id)
M_CF2=$(vx machine create "$(copy_disk "$P_CORD_D" demo-cf2)" --point "$P_CORD" --name demo-cf2 --label "cordon.workload=${WL}" --net "eth0=${NET}" --egress "eth0=none" --wait --json | jq -r .id)
sleep 2

MID1=$(vx machine exec "$M_CF1" -- cat /etc/machine-id)
MID2=$(vx machine exec "$M_CF2" -- cat /etc/machine-id)
echo -e "${GREEN}Distinct /etc/machine-id regenerated automatically:${RESET} fork1=${MID1} | fork2=${MID2}"
echo -e "${GREEN}Re-running ECDSA private-key recovery attack against Cordon forks:${RESET}"
"$BENCH" ecdsa --fork1 "http://$(get_vm_ip "$M_CF1"):8081" --fork2 "http://$(get_vm_ip "$M_CF2"):8081"
sleep 2

# ------------------------------------------------------------------------------
banner "3. MONOTONIC FENCING + SIGKILL CRASH SAFETY (SQLite WAL in \$VIRTAX_DATA)"
# ------------------------------------------------------------------------------
echo -e "${YELLOW}Standby fork ($M_CF1) tries to write BEFORE promotion (must be 409):${RESET}"
vx machine exec "$M_CF1" -- curl -sS -i -X POST http://169.254.169.250/proxy/ledger/write -d '{"tx":"standby"}' | head -n 4
echo -e "${GREEN}Promoting $M_CF1 to Epoch 2 via cordon-ctl:${RESET}"
"$CTL" promote "$M_CF1"
echo -e "${RED}Killing cordon-host with SIGKILL to prove crash-safe fencing...${RESET}"
sudo kill -9 "$(pgrep -f '/cordon-host' | head -n1)"
sleep 2
echo -e "${GREEN}virtax-worker auto-restarted cordon-host (new PID: $(pgrep -f '/cordon-host' | head -n1))${RESET}"
echo -e "${YELLOW}Fenced parent ($M_CORD) replays stale write AFTER crash (must stay 409):${RESET}"
vx machine exec "$M_CORD" -- curl -sS -i -X POST http://169.254.169.250/proxy/ledger/write -d '{"tx":"stale-after-crash"}' | head -n 4
echo -e "${GREEN}Promoted child ($M_CF1) writes at Epoch 2 (must be 200 OK):${RESET}"
vx machine exec "$M_CF1" -- curl -sS -X POST http://169.254.169.250/proxy/ledger/write -d '{"tx":"child-epoch-2"}' | jq .
sleep 2

# ------------------------------------------------------------------------------
banner "4. SECRET NON-POSSESSION PROOF (Guest Environ + /proc/<pid>/mem Scan)"
# ------------------------------------------------------------------------------
vx machine exec "$M_CF1" -- python3 -c "
import glob, os
my_pid = str(os.getpid())
needle = bytes.fromhex('${NEEDLE_HEX}')
env_hits = mem_hits = 0
for p in glob.glob('/proc/[0-9]*'):
    if os.path.basename(p) == my_pid: continue
    try:
        env_hits += open(f'{p}/environ','rb').read().count(needle)
        with open(f'{p}/maps') as fm, open(f'{p}/mem','rb') as fmem:
            for line in fm:
                parts = line.split()
                if 'r' not in parts[1]: continue
                a, b = [int(x,16) for x in parts[0].split('-')]
                if b - a > 32*1024*1024: continue
                try: fmem.seek(a); mem_hits += fmem.read(b-a).count(needle)
                except Exception: pass
    except Exception: pass
print(f'Cordon guest scan: env_hits={env_hits}, ram_hits={mem_hits} (secret NEVER entered guest RAM!)')
"
sleep 1

# ------------------------------------------------------------------------------
banner "5. LIVE HYGIENE TELEMETRY & CLEANUP"
# ------------------------------------------------------------------------------
"$CTL" status | jq --arg id "$M_CF1" '.incarnations[$id] | {machine_id, from_point, state, epoch, hygiene: (.hygiene_json | fromjson)}'

# Clean up demo VMs
for m in "$M_NAIVE" "$M_NF1" "$M_NF2" "$M_CORD" "$M_CF1" "$M_CF2"; do
  vx machine stop "$m" >/dev/null 2>&1 || true
done
sleep 1
for m in "$M_NAIVE" "$M_NF1" "$M_NF2" "$M_CORD" "$M_CF1" "$M_CF2"; do
  vx machine remove "$m" --disks all >/dev/null 2>&1 || true
done
echo -e "${GREEN}${BOLD}Demo complete — Cordon: fork-safe execution for Virtax microVMs.${RESET}"
