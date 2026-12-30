#!/usr/bin/env bash
set -euo pipefail
export PATH="$HOME/.local/bin:$PATH"
export VIRTAX_API="${VIRTAX_API:-$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')}"
export VIRTAX_API_KEY="${VIRTAX_API_KEY:-$(cat "$HOME/virtax-one/.virtax-state/api-key")}"

SENTINEL=$(cat "$HOME/virtax-one/sentinel-cordon.txt")
NEEDLE_HEX=$(printf '%s' "$SENTINEL" | od -An -tx1 | tr -d ' \n')
M_CF1=$(vx machine list --json | jq -r '.machines[]? // .[] | select(.name=="cordon-f1") | .id' | head -n1)
WDISK=$(vx disk list --json | jq -r '.disks[]? // .[] | select(.name=="cordon-workload-v2") | .id' | head -n1)
NET=$(vx network list --json | jq -r '.networks[]? // .[] | select(.name | startswith("cordon-def-")) | .id' | head -n1)
LMCH=$(vx machine list --json | jq -r '.machines[]? // .[] | select(.name=="upstream-ledger") | .id' | head -n1)
LIP=$(vx machine get "$LMCH" --json | jq -r '.. | objects | select(has("address")) | .address' | head -n1)

echo "=== [AC7] Clean Guest Memory Scan on Cordon VM ($M_CF1), excluding scanner self-PID ==="
vx machine exec "$M_CF1" -- python3 -c "
import glob, os
my_pid = str(os.getpid())
needle = bytes.fromhex('${NEEDLE_HEX}')
env_hits = 0
mem_hits = 0
scanned = []
for p in glob.glob('/proc/[0-9]*'):
    pid = os.path.basename(p)
    if pid == my_pid:
        continue
    try:
        env = open(f'{p}/environ', 'rb').read()
        env_hits += env.count(needle)
        scanned.append(pid)
        with open(f'{p}/maps') as fm, open(f'{p}/mem', 'rb') as fmem:
            for line in fm:
                parts = line.split()
                if 'r' not in parts[1]:
                    continue
                a, b = [int(x, 16) for x in parts[0].split('-')]
                if b - a > 32 * 1024 * 1024:
                    continue
                try:
                    fmem.seek(a)
                    mem_hits += fmem.read(b - a).count(needle)
                except Exception:
                    pass
    except Exception:
        pass
print(f'AC7_CORDON_GUEST: scanned_pids={scanned} env_hits={env_hits} mem_hits={mem_hits}')
"

echo ""
echo "=== [AC8] Zombie Keep-Alive Socket Recovery: Naive Fork vs Cordon Fork ==="
copy_disk() {
  local d
  d=$(vx disk copy "$1" --name "$2" --json | jq -r .id)
  vx disk wait "$d" >/dev/null
  echo "$d"
}

# Python server inside guest that holds a persistent TCP keep-alive socket to 169.254.169.250:80
# and on GET /probe tries to reuse that socket (with 3s timeout), falling back to a fresh socket on reset!
PROBE_SCRIPT='
import http.server, socket, signal, time, json

sock = socket.create_connection(("169.254.169.250", 80), timeout=3.0)
sock.sendall(b"GET /healthz HTTP/1.1\r\nHost: cordon\r\nConnection: keep-alive\r\n\r\n")
sock.recv(1024)
pool_reset = False

def on_sighup(_sig, _frame):
    global sock, pool_reset
    pool_reset = True
    try:
        sock.close()
    except Exception:
        pass
    sock = None

signal.signal(signal.SIGHUP, on_sighup)

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        global sock, pool_reset
        t0 = time.perf_counter()
        reused_err = None
        if sock is None:
            sock = socket.create_connection(("169.254.169.250", 80), timeout=3.0)
            sock.sendall(b"GET /healthz HTTP/1.1\r\nHost: cordon\r\nConnection: keep-alive\r\n\r\n")
            sock.recv(1024)
        else:
            try:
                sock.settimeout(3.0)
                sock.sendall(b"GET /healthz HTTP/1.1\r\nHost: cordon\r\nConnection: keep-alive\r\n\r\n")
                data = sock.recv(1024)
                if not data:
                    raise ConnectionResetError("eof")
            except Exception as e:
                reused_err = type(e).__name__
                try: sock.close()
                except Exception: pass
                sock = socket.create_connection(("169.254.169.250", 80), timeout=3.0)
                sock.sendall(b"GET /healthz HTTP/1.1\r\nHost: cordon\r\nConnection: keep-alive\r\n\r\n")
                sock.recv(1024)
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        body = json.dumps({"elapsed_ms": ms, "stale_socket_err": reused_err, "cordon_pool_reset": pool_reset}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass

http.server.HTTPServer(("0.0.0.0", 8089), H).serve_forever()
'

# 1. Naive fork (no Cordon socket teardown -> zombie socket hangs until 3,000 ms timeout!)
M_ZN=$(vx machine create "$(copy_disk "$WDISK" zn-parent)" --name zn-parent --cpus 1 --memory 256M \
  --net "eth0=${NET}" --wait --json -- python3 -c "$PROBE_SCRIPT" | jq -r .id)
sleep 1
P_ZN=$(vx machine capture "$M_ZN" --name zn-pnt --json | jq -r .id)
vx point wait "$P_ZN"
P_ZND=$(vx point get "$P_ZN" --json | jq -r '.disks[] | select(.name=="boot") | .disk')
M_ZNC=$(vx machine create "$(copy_disk "$P_ZND" zn-child)" --point "$P_ZN" --name zn-child --net "eth0=${NET}" --wait --json | jq -r .id)
IP_ZNC=$(vx machine get "$M_ZNC" --json | jq -r '.. | objects | select(has("address")) | .address' | head -n1)
echo "AC8 Naive fork (zombie keep-alive): $(curl -sS http://${IP_ZNC}:8089/)"

# 2. Cordon fork (Netlink SOCK_DESTROY aborts stale socket -> instant ECONNRESET + <15ms reconnect!)
M_ZC=$(vx machine create "$(copy_disk "$WDISK" zc-parent)" --name zc-parent --cpus 1 --memory 256M \
  --label "cordon.workload=zs-cordon" --net "eth0=${NET}" --service cordon-agent --wait --json -- python3 -c "$PROBE_SCRIPT" | jq -r .id)
sleep 1
P_ZC=$(vx machine capture "$M_ZC" --name zc-pnt --json | jq -r .id)
vx point wait "$P_ZC"
P_ZCD=$(vx point get "$P_ZC" --json | jq -r '.disks[] | select(.name=="boot") | .disk')
M_ZCC=$(vx machine create "$(copy_disk "$P_ZCD" zc-child)" --point "$P_ZC" --name zc-child --label "cordon.workload=zs-cordon" --net "eth0=${NET}" --wait --json | jq -r .id)
sleep 1
IP_ZCC=$(vx machine get "$M_ZCC" --json | jq -r '.. | objects | select(has("address")) | .address' | head -n1)
echo "AC8 Cordon fork (Netlink SOCK_DESTROY): $(curl -sS http://${IP_ZCC}:8089/)"
"$HOME/cordon/target/x86_64-unknown-linux-musl/release/cordon-ctl" status | jq --arg id "$M_ZCC" '.incarnations[$id].hygiene_json'

# Clean up zombie-socket test VMs
for m in "$M_ZN" "$M_ZNC" "$M_ZC" "$M_ZCC"; do
  vx machine stop "$m" 2>/dev/null || true
done
sleep 1
for m in "$M_ZN" "$M_ZNC" "$M_ZC" "$M_ZCC"; do
  vx machine remove "$m" --disks all 2>/dev/null || true
done
