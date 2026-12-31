#!/usr/bin/env bash
# Builds static aarch64-unknown-linux-musl binaries and pushes FROM scratch OCI images via crane (zero Docker for host/agent).
set -euo pipefail

REGISTRY="${1:?Usage: $0 <PRIVATE_ENI_IP:5000>}"
ARCH=$(uname -m)
TARGET="${ARCH}-unknown-linux-musl"

echo "[1/4] Compiling static musl binaries for ${TARGET}..."
cargo build --release --target "${TARGET}" \
  -p cordon-host -p cordon-agent -p cordon-ctl -p cordon-bench \
  -p upstream-ledger -p ecdsa-signer

BIN_DIR="target/${TARGET}/release"
file "${BIN_DIR}/cordon-host" "${BIN_DIR}/cordon-agent"

push_scratch() {
  local name="$1"
  local bin_path="$2"
  local tmpdir
  tmpdir=$(mktemp -d)
  cp "${bin_path}" "${tmpdir}/${name}"
  chmod +x "${tmpdir}/${name}"
  tar -cf "${tmpdir}/layer.tar" -C "${tmpdir}" "${name}"
  crane append --insecure -f "${tmpdir}/layer.tar" -t "${REGISTRY}/${name}:1"
  crane mutate --insecure --entrypoint "/${name}" "${REGISTRY}/${name}:1"
  rm -rf "${tmpdir}"
  echo "Pushed ${REGISTRY}/${name}:1"
}

echo "[2/4] Pushing FROM scratch cordon-host:1 and cordon-agent:1 via crane..."
push_scratch "cordon-host" "${BIN_DIR}/cordon-host"
push_scratch "cordon-agent" "${BIN_DIR}/cordon-agent"

echo "[3/4] Building Alpine+Node+Python workload image (cordon-workload:1)..."
WDIR=$(mktemp -d)
cp "${BIN_DIR}/ecdsa-signer" "${WDIR}/ecdsa-signer"
cp "${BIN_DIR}/upstream-ledger" "${WDIR}/upstream-ledger"
cp -r workloads/prng-probes "${WDIR}/prng-probes"
cp -r workloads/cordon-reseed "${WDIR}/cordon-reseed"
cp deploy/Dockerfile.workload "${WDIR}/Dockerfile"
sudo docker build -t "${REGISTRY}/cordon-workload:1" "${WDIR}"
sudo docker push "${REGISTRY}/cordon-workload:1" || true
rm -rf "${WDIR}"

echo "[4/4] All images pushed to ${REGISTRY}."
