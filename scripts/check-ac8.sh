#!/usr/bin/env bash
set -euo pipefail
export PATH="$HOME/.local/bin:$PATH"
export VIRTAX_API="${VIRTAX_API:-$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')}"
export VIRTAX_API_KEY="${VIRTAX_API_KEY:-$(cat "$HOME/virtax-one/.virtax-state/api-key")}"
M_CF1=$(vx machine list --json | jq -r '.machines[]? // .[] | select(.name=="cordon-f1") | .id' | head -n1)
echo "M_CF1=$M_CF1"
vx machine exec "$M_CF1" -- sh -c 'ss -K dst 169.254.169.250 2>&1; echo "SS_EXIT=$?"; cat /proc/net/tcp'
