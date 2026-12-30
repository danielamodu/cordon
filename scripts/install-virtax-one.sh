#!/usr/bin/env bash
set -euo pipefail
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"

echo "[1/5] Setting up local passwordless SSH key for virtax-install..."
if [ ! -f "$HOME/.ssh/id_ed25519" ]; then
  ssh-keygen -t ed25519 -N '' -f "$HOME/.ssh/id_ed25519" </dev/null
  cat "$HOME/.ssh/id_ed25519.pub" >> "$HOME/.ssh/authorized_keys"
  chmod 600 "$HOME/.ssh/authorized_keys"
fi

NIC=$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}')
IP=$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')
echo "Detected NIC=${NIC} PRIVATE_IP=${IP}"

ssh -o StrictHostKeyChecking=no -o BatchMode=yes -o ConnectTimeout=5 "ubuntu@${IP}" "echo local-ssh-ok"

echo "[2/5] Configuring Docker insecure registry for ${IP}:5000..."
printf '{"insecure-registries":["%s:5000"]}\n' "${IP}" | sudo tee /etc/docker/daemon.json >/dev/null
sudo systemctl restart docker

echo "[3/5] Installing virtax-install and generating single-node cluster.toml..."
mkdir -p "$HOME/virtax-one"
cd "$HOME/virtax-one"
if [ ! -x ./virtax-install ]; then
  curl -fsSL https://storage.googleapis.com/virtax-releases/install-virtax-install.sh | sh
fi
rm -f cluster.toml
./virtax-install init --example single-node

sed -i \
  -e 's|version = "latest"|version = "0.1.28"|g' \
  -e "s|ubuntu@203.0.113.10|ubuntu@${IP}|g" \
  -e "s|ubuntu@192.0.2.10|ubuntu@${IP}|g" \
  -e "s|203.0.113.10|${IP}|g" \
  -e "s|192.0.2.10|${IP}|g" \
  -e "s|eth0|${NIC}|g" \
  -e "s|64GiB|28GiB|g" \
  cluster.toml

echo "=== cluster.toml ==="
cat cluster.toml

echo "[4/5] Running virtax-install dry-run..."
./virtax-install up cluster.toml --dry-run

echo "[5/5] Bringing up Virtax single-node cluster..."
./virtax-install up cluster.toml
echo "=== VIRTAX INSTALL COMPLETE ==="
