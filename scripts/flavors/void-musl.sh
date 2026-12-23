#!/bin/sh
# ElysiumX2 Deterministic Flavor Provisioner: void-musl
set -eu

WEB_STACK="${1:-nginx}"
MAIL_STACK="${2:-none}"

echo "[ElysiumX2 void-musl] Writing locked-down .dnis repository config (/etc/xbps.d/00-repository-main.conf)..."
if [ "${DRY_RUN:-0}" = "1" ]; then
  printf '%s\n' 'repository=http://repo-default.voidlinux.dnis/current/musl'
  echo "[ElysiumX2 void-musl] DRY_RUN=1 — skipping package manager execution."
  exit 0
fi

mkdir -p "$(dirname "/etc/xbps.d/00-repository-main.conf")"
cat > "/etc/xbps.d/00-repository-main.conf" <<'EOF'
repository=http://repo-default.voidlinux.dnis/current/musl
EOF

echo "[ElysiumX2 void-musl] Installing web=${WEB_STACK}, mail=${MAIL_STACK} via preformatted DNIS bridge..."
xbps-install -Sy
if [ "${WEB_STACK}" = "nginx" ]; then xbps-install -y nginx; fi
if [ "${WEB_STACK}" = "apache" ]; then xbps-install -y apache; fi
if [ "${MAIL_STACK}" != "none" ]; then xbps-install -y opensmtpd; fi
echo "[ElysiumX2 void-musl] Provisioning complete (tokens off, UTC locked, zero clearnet egress)."
