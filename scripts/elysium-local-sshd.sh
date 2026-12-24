#!/bin/sh
# ElysiumX2 DNIS - localhost-only SSH listener for the local DNIS container.
# Starts an unprivileged, key-only sshd bound strictly to 127.0.0.1:<port> so that
#   ssh -F ~/.ssh/config.d/elysium-<label>.conf elysium-<label>
# connects instead of failing with "Connection refused".
# Works as an unprivileged user on Termux, iSH (Alpine), macOS, Linux and WSL2.
#
# Usage:
#   elysium-local-sshd.sh [--port <port>] [--label <label>] [--authorized-keys <path>] [--state-dir <path>]
#   elysium-local-sshd.sh status|stop [--port <port>] [--label <label>] [--state-dir <path>]
set -eu

ACTION="start"
PORT="2222"
LABEL="default"
AUTHORIZED_KEYS=""
STATE_DIR=""

usage() {
  sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
  case "$1" in
    start|status|stop) ACTION="$1"; shift ;;
    --port) PORT="${2:-}"; shift 2 ;;
    --port=*) PORT="${1#--port=}"; shift ;;
    --label) LABEL="${2:-}"; shift 2 ;;
    --label=*) LABEL="${1#--label=}"; shift ;;
    --authorized-keys) AUTHORIZED_KEYS="${2:-}"; shift 2 ;;
    --authorized-keys=*) AUTHORIZED_KEYS="${1#--authorized-keys=}"; shift ;;
    --state-dir) STATE_DIR="${2:-}"; shift 2 ;;
    --state-dir=*) STATE_DIR="${1#--state-dir=}"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[elysium-local-sshd] Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

case "${PORT}" in
  ''|*[!0-9]*) echo "[elysium-local-sshd] Invalid port: ${PORT}" >&2; exit 2 ;;
esac
if [ "${PORT}" -lt 1 ] || [ "${PORT}" -gt 65535 ]; then
  echo "[elysium-local-sshd] Invalid port: ${PORT}" >&2; exit 2
fi
LABEL="$(printf '%s' "${LABEL}" | tr 'A-Z' 'a-z' | tr -c 'a-z0-9-' '-' | sed 's/^-*//; s/-*$//')"
[ -n "${LABEL}" ] || LABEL="default"

BASE_DIR="${HOME}/.elysiumx2-dnis/${LABEL}"
[ -n "${STATE_DIR}" ] || STATE_DIR="${BASE_DIR}/sshd"
[ -n "${AUTHORIZED_KEYS}" ] || AUTHORIZED_KEYS="${BASE_DIR}/authorized_keys"

log() { printf '[elysium-local-sshd] %s\n' "$*"; }

# Absolute paths (sshd resolves relative paths against its own working directory).
abspath_dir() { ( cd "$1" 2>/dev/null && pwd -P ); }

port_open() {
  if command -v node >/dev/null 2>&1; then
    node -e 'const s=require("net").connect({host:"127.0.0.1",port:Number(process.argv[1])});s.setTimeout(1500);s.on("connect",()=>{s.destroy();process.exit(0)});s.on("timeout",()=>{s.destroy();process.exit(1)});s.on("error",()=>process.exit(1));' "${PORT}" >/dev/null 2>&1
    return $?
  fi
  if command -v nc >/dev/null 2>&1; then
    nc -z 127.0.0.1 "${PORT}" >/dev/null 2>&1 && return 0
  fi
  if [ -n "${BASH_VERSION:-}" ]; then
    (exec 3<>"/dev/tcp/127.0.0.1/${PORT}") >/dev/null 2>&1 && return 0
  fi
  return 1
}

find_sshd() {
  for candidate in "${PREFIX:-}/bin/sshd" /usr/sbin/sshd /usr/local/sbin/sshd /usr/bin/sshd /usr/local/bin/sshd /opt/homebrew/sbin/sshd; do
    if [ -x "${candidate}" ]; then printf '%s\n' "${candidate}"; return 0; fi
  done
  if command -v sshd >/dev/null 2>&1; then command -v sshd; return 0; fi
  return 1
}

running_pid() {
  if [ -f "${STATE_DIR}/sshd.pid" ]; then
    pid="$(cat "${STATE_DIR}/sshd.pid" 2>/dev/null || true)"
    if [ -n "${pid}" ] && kill -0 "${pid}" 2>/dev/null; then printf '%s\n' "${pid}"; return 0; fi
  fi
  return 1
}

if [ "${ACTION}" = "status" ]; then
  if port_open; then
    log "LISTENING on 127.0.0.1:${PORT} (label ${LABEL})"
    exit 0
  fi
  log "NOT listening on 127.0.0.1:${PORT} (label ${LABEL})"
  exit 1
fi

if [ "${ACTION}" = "stop" ]; then
  if pid="$(running_pid)"; then
    kill "${pid}" 2>/dev/null || true
    rm -f "${STATE_DIR}/sshd.pid"
    log "Stopped localhost SSH listener (pid ${pid}) for label ${LABEL}"
  else
    log "No localhost SSH listener recorded for label ${LABEL}"
  fi
  exit 0
fi

mkdir -p "${STATE_DIR}"
chmod 700 "${STATE_DIR}" 2>/dev/null || true
STATE_DIR="$(abspath_dir "${STATE_DIR}")"
AK_DIR="$(dirname "${AUTHORIZED_KEYS}")"
mkdir -p "${AK_DIR}"
chmod 700 "${AK_DIR}" 2>/dev/null || true
AUTHORIZED_KEYS="$(abspath_dir "${AK_DIR}")/$(basename "${AUTHORIZED_KEYS}")"
if [ ! -f "${AUTHORIZED_KEYS}" ]; then
  : > "${AUTHORIZED_KEYS}"
fi
chmod 600 "${AUTHORIZED_KEYS}" 2>/dev/null || true

HOST_KEY="${STATE_DIR}/ssh_host_ed25519_key"
if [ ! -f "${HOST_KEY}" ]; then
  if ! command -v ssh-keygen >/dev/null 2>&1; then
    log "ssh-keygen not found. Install OpenSSH first (Termux: pkg install openssh; iSH: apk add openssh)."
    exit 1
  fi
  ssh-keygen -q -t ed25519 -N "" -C "elysium-dnis-${LABEL}-host" -f "${HOST_KEY}"
  log "Generated dedicated Ed25519 host key: ${HOST_KEY}"
fi
chmod 600 "${HOST_KEY}" 2>/dev/null || true

SSHD_CONFIG="${STATE_DIR}/sshd_config"
LOGIN_USER="$(id -un 2>/dev/null || whoami)"
cat > "${SSHD_CONFIG}" <<EOF
# ElysiumX2 DNIS localhost-only SSH listener (label ${LABEL}). Generated; edit via the wizard.
ListenAddress 127.0.0.1
Port ${PORT}
AddressFamily inet
HostKey ${HOST_KEY}
PidFile ${STATE_DIR}/sshd.pid
AuthorizedKeysFile ${AUTHORIZED_KEYS}
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
UsePAM no
StrictModes no
AllowUsers ${LOGIN_USER}
EOF
chmod 600 "${SSHD_CONFIG}" 2>/dev/null || true

if port_open; then
  if pid="$(running_pid)"; then
    log "Already listening on 127.0.0.1:${PORT} (pid ${pid})."
  else
    log "127.0.0.1:${PORT} is already accepting connections (started outside this script)."
  fi
else
  SSHD_BIN="$(find_sshd || true)"
  if [ -z "${SSHD_BIN}" ]; then
    log "sshd not found. Install OpenSSH first (Termux: pkg install openssh; iSH: apk add openssh; Debian/WSL: sudo apt-get install openssh-server)."
    exit 1
  fi
  rm -f "${STATE_DIR}/sshd.pid"
  if ! "${SSHD_BIN}" -t -f "${SSHD_CONFIG}" 2>"${STATE_DIR}/sshd.err"; then
    # Older OpenSSH builds (and some BusyBox-based builds) do not know every keyword; retry without optional ones.
    if grep -qiE 'unsupported|bad configuration option|Deprecated' "${STATE_DIR}/sshd.err" 2>/dev/null; then
      sed -i.bak -e '/^KbdInteractiveAuthentication /d' "${SSHD_CONFIG}" && rm -f "${SSHD_CONFIG}.bak"
    fi
  fi
  if ! "${SSHD_BIN}" -f "${SSHD_CONFIG}" -E "${STATE_DIR}/sshd.log" 2>>"${STATE_DIR}/sshd.err"; then
    # -E is supported by OpenSSH >= 6.5; fall back to plain start.
    "${SSHD_BIN}" -f "${SSHD_CONFIG}" 2>>"${STATE_DIR}/sshd.err" || {
      log "sshd failed to start. Details:"
      cat "${STATE_DIR}/sshd.err" >&2 2>/dev/null || true
      exit 1
    }
  fi
  i=0
  while [ "${i}" -lt 40 ]; do
    if port_open; then break; fi
    i=$((i + 1))
    sleep 0.25 2>/dev/null || sleep 1
  done
fi

if port_open; then
  FP="$(ssh-keygen -lf "${HOST_KEY}.pub" 2>/dev/null | awk '{print $2}' || true)"
  log "READY: localhost SSH listener is accepting connections on 127.0.0.1:${PORT}"
  log "Login user: ${LOGIN_USER} (key-only; password authentication disabled)"
  log "Authorized keys: ${AUTHORIZED_KEYS}"
  [ -n "${FP}" ] && log "Host key fingerprint: ${FP}"
  log "Connect with: ssh -p ${PORT} -i ~/.ssh/elysium_${LABEL}_ed25519 ${LOGIN_USER}@127.0.0.1"
  exit 0
fi

log "FAILED: nothing is accepting connections on 127.0.0.1:${PORT}."
[ -s "${STATE_DIR}/sshd.err" ] && cat "${STATE_DIR}/sshd.err" >&2
exit 1
