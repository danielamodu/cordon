#!/usr/bin/env bash
set -euo pipefail
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
export VIRTAX_API="${VIRTAX_API:-$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')}"
export VIRTAX_API_KEY="${VIRTAX_API_KEY:-$(cat "$HOME/virtax-one/.virtax-state/api-key")}"

IP="${VIRTAX_API}"
REG="${IP}:5000"

echo "[1/6] Registering local crane registry credential (${REG})..."
if ! vx registry-credential list --json | jq -e --arg r "$REG" '.[] | select(.registry == $r)' >/dev/null 2>&1; then
  printf 'cordon\n' | vx registry-credential create "$REG" --username cordon --password-stdin --name local-crane --json
fi

echo "[2/6] Creating Virtax secret store & SENTINEL_CORDON secret..."
STORE_ID=$(vx secret store list --json | jq -r '.[] | select(.name=="cordon-secrets") | .id' | head -n1 || true)
if [ -z "$STORE_ID" ]; then
  STORE_ID=$(vx secret store create --name cordon-secrets --json | jq -r .id)
fi
SENTINEL_CORDON="SENTINEL_CORDON_$(cat /proc/sys/kernel/random/uuid)"
printf '%s' "$SENTINEL_CORDON" | vx secret set "${STORE_ID}/ledger-secret"
printf '%s\n' "$SENTINEL_CORDON" > "$HOME/virtax-one/sentinel-cordon.txt"
chmod 600 "$HOME/virtax-one/sentinel-cordon.txt"
echo "STORE_ID=${STORE_ID}"

echo "[3/6] Creating workload base disk from ${REG}/cordon-workload:1..."
WDISK=$(vx disk list --json | jq -r '.[] | select(.name=="cordon-workload-base") | .id' | head -n1 || true)
if [ -z "$WDISK" ]; then
  WDISK=$(vx disk from-image "${REG}/cordon-workload:1" --name cordon-workload-base --json | jq -r .id)
  vx disk wait "$WDISK"
fi
echo "WDISK=${WDISK}"

echo "[4/6] Starting isolated upstream-ledger microVM + public port (off Destination::ThisHost per D1)..."
UNET=$(vx network list --json | jq -r '.[] | select(.name=="cordon-upstream") | .id' | head -n1 || true)
if [ -z "$UNET" ]; then
  UNET=$(vx network create --name cordon-upstream --json | jq -r .id)
fi
LEDGER_MCH=$(vx machine list --json | jq -r '.[] | select(.name=="upstream-ledger") | .id' | head -n1 || true)
if [ -z "$LEDGER_MCH" ]; then
  LEDGER_DISK=$(vx disk copy "$WDISK" --name upstream-ledger-boot --json | jq -r .id)
  vx disk wait "$LEDGER_DISK"
  LEDGER_MCH=$(vx machine create "$LEDGER_DISK" \
    --name upstream-ledger \
    --cpus 1 --memory 512M \
    --net "eth0=${UNET}" \
    --env "LEDGER_SECRET=${SENTINEL_CORDON}" \
    --wait --json \
    -- /usr/local/bin/upstream-ledger --listen 0.0.0.0:8080 | jq -r .id)
fi
echo "LEDGER_MCH=${LEDGER_MCH}"

LEDGER_PORT_JSON=$(vx port list --json | jq -c '.[] | select(.name=="upstream-ledger-port")' | head -n1 || true)
if [ -z "$LEDGER_PORT_JSON" ]; then
  LEDGER_PORT_JSON=$(vx port allocate ports tcp --name upstream-ledger-port --to "${LEDGER_MCH}:eth0:8080" --json)
fi
LEDGER_ADDR=$(echo "$LEDGER_PORT_JSON" | jq -r '.address // empty')
LEDGER_PORT=$(echo "$LEDGER_PORT_JSON" | jq -r '.port // empty')
echo "LEDGER_ENDPOINT=${LEDGER_ADDR}:${LEDGER_PORT}"
sleep 1
curl -fsS "http://${LEDGER_ADDR}:${LEDGER_PORT}/healthz" && echo " (upstream-ledger healthy!)"

echo "[5/6] Reconciling cordon-host (169.254.169.250) and cordon-agent into ~/virtax-one/cluster.toml..."
cd "$HOME/virtax-one"
# Strip any previous CORDON block for idempotency
sed -i '/# === CORDON SERVICES BEGIN ===/,$d' cluster.toml
cat >> cluster.toml <<TOML

# === CORDON SERVICES BEGIN ===
[[cluster.host_services]]
name = "cordon-host"
at = "169.254.169.250"
image = "${REG}/cordon-host:1"
command = ["/cordon-host"]
config = { on_fork = "standby", require_attest = false, upstream_timeout_ms = 2000, promote_drain_ms = 100, max_body_bytes = 10485760, admin_bind = "127.0.0.1:9400", routes = { ledger = { upstream = "http://${LEDGER_ADDR}:${LEDGER_PORT}", fenced = true, secret_header = "Authorization", secret_env = "LEDGER_SECRET", secret_prefix = "Bearer " } } }
variables = { RUST_LOG = "info", LEDGER_SECRET = { store = "${STORE_ID}", name = "ledger-secret" } }

[[cluster.guest_services]]
name = "cordon-agent"
image = "${REG}/cordon-agent:1"
command = ["/cordon-agent"]
hooks = ["before-capture", "after-start-from-point", "after-wake"]
TOML

./virtax-install up cluster.toml

echo "[6/6] Verifying live Cordon services..."
vx node list
vx host-service list
vx guest-service list
sleep 2
curl -fsS http://127.0.0.1:9400/admin/status | jq .
echo "=== T4.1 LIVE VERIFICATION PASSED ==="
