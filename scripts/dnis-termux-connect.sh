#!/bin/sh
# ElysiumX2 Termux SSH Connector over DNIS Localhost/ProxyCommand Bridge
set -eu

HANDLE="${1:-mynode}"
DISTRIBUTED_ID="${2:-}"
PORT="${3:-2222}"

if [ -z "${DISTRIBUTED_ID}" ]; then
  echo "Usage: dnis-termux-connect.sh <handle> <label.14charBase58> [port]" >&2
  exit 1
fi

mkdir -p "${HOME}/.ssh/config.d"
CONF_PATH="${HOME}/.ssh/config.d/elysium-${HANDLE}.conf"

cat > "${CONF_PATH}" <<EOF
Host elysium-${HANDLE}
  HostName 127.0.0.1
  Port ${PORT}
  User elysium
  IdentityFile ${HOME}/.ssh/elysium_${HANDLE}_ed25519
  IdentitiesOnly yes
  PasswordAuthentication no
  KbdInteractiveAuthentication no
  StrictHostKeyChecking accept-new
  ServerAliveInterval 20
  ServerAliveCountMax 3
  # Distributed ID: ${DISTRIBUTED_ID}
EOF

chmod 600 "${CONF_PATH}"
echo "[ElysiumX2 Termux] Wrote key-only localhost SSH config to ${CONF_PATH}"
echo "[ElysiumX2 Termux] Connect with: ssh -F ${CONF_PATH} elysium-${HANDLE}"
