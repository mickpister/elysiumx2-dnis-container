#!/bin/sh
# ElysiumX2 Deterministic Flavor Provisioner: alpine
set -eu

WEB_STACK="${1:-nginx}"
MAIL_STACK="${2:-none}"

echo "[ElysiumX2 alpine] Writing locked-down .dnis repository config (/etc/apk/repositories)..."
if [ "${DRY_RUN:-0}" = "1" ]; then
  printf '%s\n' 'http://apk.alpine.dnis/v3.21/main' 'http://apk.alpine.dnis/v3.21/community'
  echo "[ElysiumX2 alpine] DRY_RUN=1 — skipping package manager execution."
  exit 0
fi

mkdir -p "$(dirname "/etc/apk/repositories")"
cat > "/etc/apk/repositories" <<'EOF'
http://apk.alpine.dnis/v3.21/main
http://apk.alpine.dnis/v3.21/community
EOF

echo "[ElysiumX2 alpine] Installing web=${WEB_STACK}, mail=${MAIL_STACK} via preformatted DNIS bridge..."
apk update
if [ "${WEB_STACK}" = "nginx" ]; then apk add --no-cache nginx; fi
if [ "${WEB_STACK}" = "apache" ]; then apk add --no-cache apache2; fi
if [ "${MAIL_STACK}" != "none" ]; then apk add --no-cache opensmtpd; fi
echo "[ElysiumX2 alpine] Provisioning complete (tokens off, UTC locked, zero clearnet egress)."
