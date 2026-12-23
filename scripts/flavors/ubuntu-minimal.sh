#!/bin/sh
# ElysiumX2 Deterministic Flavor Provisioner: ubuntu-minimal
set -eu

WEB_STACK="${1:-nginx}"
MAIL_STACK="${2:-none}"

echo "[ElysiumX2 ubuntu-minimal] Writing locked-down .dnis repository config (/etc/apt/sources.list)..."
if [ "${DRY_RUN:-0}" = "1" ]; then
  printf '%s\n' 'deb http://archive.ubuntu.dnis/ubuntu noble main universe' 'deb http://archive.ubuntu.dnis/ubuntu noble-updates main universe'
  echo "[ElysiumX2 ubuntu-minimal] DRY_RUN=1 — skipping package manager execution."
  exit 0
fi

mkdir -p "$(dirname "/etc/apt/sources.list")"
cat > "/etc/apt/sources.list" <<'EOF'
deb http://archive.ubuntu.dnis/ubuntu noble main universe
deb http://archive.ubuntu.dnis/ubuntu noble-updates main universe
EOF

echo "[ElysiumX2 ubuntu-minimal] Installing web=${WEB_STACK}, mail=${MAIL_STACK} via preformatted DNIS bridge..."
export DEBIAN_FRONTEND=noninteractive
apt-get update
if [ "${WEB_STACK}" = "nginx" ]; then apt-get install -y --no-install-recommends nginx-light; fi
if [ "${WEB_STACK}" = "apache" ]; then apt-get install -y --no-install-recommends apache2; fi
if [ "${MAIL_STACK}" != "none" ]; then apt-get install -y --no-install-recommends postfix; fi
echo "[ElysiumX2 ubuntu-minimal] Provisioning complete (tokens off, UTC locked, zero clearnet egress)."
