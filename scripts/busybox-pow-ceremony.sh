#!/bin/sh
# ElysiumX2 Phase 1.5 — BusyBox PoW & Distributed Node ID Ceremony
# Runs inside the sealed ~2-4 MB BusyBox container over localhost SSH / DNIS bridge.
set -eu

LABEL="${1:-mynode}"
TIER_MB="${2:-250}"
STATE_DIR="${DNIS_STATE_DIR:-/var/lib/elysium-dnis}"

mkdir -p "${STATE_DIR}"

echo "[ElysiumX2 BusyBox] Locking resolver strictly to synthetic DNIS bridge (100.64.0.53)..."
if [ -w /etc/resolv.conf ]; then
  printf 'nameserver 100.64.0.53\noptions edns0\n' > /etc/resolv.conf
fi

echo "[ElysiumX2 BusyBox] Normalizing container timezone to UTC..."
export TZ=UTC

echo "[ElysiumX2 BusyBox] Invoking DNIS PoW & High-Level ZK-TLS ceremony for label='${LABEL}', tier='${TIER_MB}MB'..."
if command -v dnisctl >/dev/null 2>&1; then
  dnisctl autobuild "${LABEL}" "${TIER_MB}" alpine nginx none > "${STATE_DIR}/ceremony.json"
  echo "[ElysiumX2 BusyBox] Ceremony output written to ${STATE_DIR}/ceremony.json"
else
  echo "[ElysiumX2 BusyBox] dnisctl bridge helper not found in PATH; export DNIS_BRIDGE_SOCK to invoke host daemon."
fi
