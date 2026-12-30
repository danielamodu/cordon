#!/usr/bin/env bash
# Burst-1 AWS a1.metal (Ubuntu 24.04 ARM64, >=64 GiB GP3 EBS) bootstrap for Virtax + Cordon.
set -euo pipefail

echo "[1/6] Setting 180-minute safety auto-shutdown timer (AWS cost discipline)..."
sudo shutdown -h +180 || true

echo "[2/6] Checking architecture, kernel, /dev/kvm, and disk space..."
uname -m
uname -r
ls -l /dev/kvm
df -h /

KVER_MAJOR=$(uname -r | cut -d. -f1)
KVER_MINOR=$(uname -r | cut -d. -f2)
if [ "$KVER_MAJOR" -lt 6 ] || { [ "$KVER_MAJOR" -eq 6 ] && [ "$KVER_MINOR" -lt 17 ]; }; then
  echo "Kernel $(uname -r) < 6.17! Installing linux-generic-hwe-24.04..."
  sudo apt-get update -y
  sudo apt-get install -y linux-generic-hwe-24.04
  echo "REBOOT REQUIRED: run 'sudo reboot' and re-run this script once kernel >= 6.17 is active."
  exit 2
fi

echo "[3/6] Installing build & OCI tools (musl-tools, docker.io, jq, crane, rustup)..."
sudo apt-get update -y
sudo apt-get install -y build-essential musl-tools pkg-config curl jq docker.io
sudo usermod -aG docker "$USER" || true

ARCH=$(uname -m)
if [ "$ARCH" = "x86_64" ]; then
  RUST_TARGET="x86_64-unknown-linux-musl"
  CRANE_ARCH="x86_64"
else
  RUST_TARGET="aarch64-unknown-linux-musl"
  CRANE_ARCH="arm64"
fi

if ! command -v cargo >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
  source "$HOME/.cargo/env"
fi
rustup target add "${RUST_TARGET}"

if ! command -v crane >/dev/null 2>&1; then
  CRANE_VER="v0.20.2"
  curl -fsSL "https://github.com/google/go-containerregistry/releases/download/${CRANE_VER}/go-containerregistry_Linux_${CRANE_ARCH}.tar.gz" \
    | sudo tar -xz -C /usr/local/bin crane
fi

echo "[4/6] Installing vx and virtax-install..."
if ! command -v vx >/dev/null 2>&1; then
  curl -fsSL https://storage.googleapis.com/virtax-releases/install-vx.sh | sh
fi

echo "[5/6] Starting host-private crane OCI registry on <PRIVATE_ENI_IP>:5000 (D9)..."
PRIVATE_IP=$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')
echo "Detected PRIVATE_IP=${PRIVATE_IP}"
if ! pgrep -f "crane registry serve" >/dev/null 2>&1; then
  nohup crane registry serve --address "${PRIVATE_IP}:5000" >/tmp/crane-registry.log 2>&1 &
  sleep 1
fi

echo "[6/6] Ready! Next: run ./scripts/push-images.sh ${PRIVATE_IP}:5000"
