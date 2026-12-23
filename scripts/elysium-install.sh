#!/bin/sh
# ElysiumX2 Phase 2 — Deterministic Flavor Installer (elysium-install)
# Installs one of the 5 supported Linux flavors strictly through preformatted .dnis mirrors.
set -eu

FLAVOR="${1:-alpine}"
WEB_STACK="${2:-nginx}"
MAIL_STACK="${3:-none}"
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"

case "${FLAVOR}" in
  alpine|void-musl|debian-slim|ubuntu-minimal|devuan-slim)
    ;;
  *)
    echo "Unsupported flavor: ${FLAVOR}" >&2
    echo "Supported: alpine | void-musl | debian-slim | ubuntu-minimal | devuan-slim" >&2
    exit 1
    ;;
esac

echo "[elysium-install] Flavor=${FLAVOR} Web=${WEB_STACK} Mail=${MAIL_STACK}"
echo "[elysium-install] Enforcing UTC clock and synthetic DNIS resolver (100.64.0.53)..."
export TZ=UTC

FLAVOR_SCRIPT="${SCRIPT_DIR}/flavors/${FLAVOR}.sh"
if [ ! -x "${FLAVOR_SCRIPT}" ]; then
  echo "Missing flavor script: ${FLAVOR_SCRIPT}" >&2
  exit 1
fi

exec "${FLAVOR_SCRIPT}" "${WEB_STACK}" "${MAIL_STACK}"
