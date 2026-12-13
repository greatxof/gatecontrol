#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BINARY_SRC="${SCRIPT_DIR}/../bin/gatecontrold-linux-amd64"
SERVICE_SRC="${SCRIPT_DIR}/gatecontrold.service"
INSTALL_BIN="/usr/local/bin/gatecontrold"
SERVICE_DST="/etc/systemd/system/gatecontrold.service"
DATA_DIR="/etc/gatecontrol"
STATE_DIR="/var/lib/gatecontrol"
BACKUP_DIR="${STATE_DIR}/backups"
SKIP_CLAMAV=0

usage() {
  cat <<EOF
GateControl v2.0 Linux Installer & Upgrader
Usage: sudo $0 [--binary <path>] [--skip-clamav-check]

Options:
  --binary <path>       Path to gatecontrold-linux-amd64 binary (default: ../bin/gatecontrold-linux-amd64)
  --skip-clamav-check   Skip optional clamd availability check
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --binary)
      BINARY_SRC="${2:?Missing path for --binary}"
      shift 2
      ;;
    --skip-clamav-check)
      SKIP_CLAMAV=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage
      exit 1
      ;;
  esac
done

echo "==> [1/7] Running preflight checks..."
if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: install.sh must be run as root (use sudo)." >&2
  exit 1
fi

for cmd in nft ip systemctl sysctl tar; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command '$cmd' not found in PATH." >&2
    exit 1
  fi
done

if [[ ! -f "$BINARY_SRC" ]]; then
  echo "ERROR: binary not found at $BINARY_SRC" >&2
  exit 1
fi
if [[ ! -f "$SERVICE_SRC" ]]; then
  echo "ERROR: systemd unit not found at $SERVICE_SRC" >&2
  exit 1
fi

echo "==> [2/7] Checking optional v2.0 subsystem dependencies..."
for opt_cmd in mihomo wg dnsmasq tc conntrack; do
  if command -v "$opt_cmd" >/dev/null 2>&1; then
    echo "    [OK] $opt_cmd detected ($(command -v "$opt_cmd"))"
  else
    echo "    [WARN] optional dependency '$opt_cmd' not found (required only if its subsystem is enabled)"
  fi
done

if [[ "$SKIP_CLAMAV" -eq 0 ]]; then
  if command -v clamd >/dev/null 2>&1 || systemctl is-active --quiet clamav-daemon 2>/dev/null; then
    echo "    [OK] ClamAV daemon detected."
  else
    echo "    [WARN] clamd not detected (optional). Antivirus proxy scanning will remain inactive until ClamAV is installed."
  fi
fi

echo "==> [3/7] Configuring kernel sysctl (ip_forward & route_localnet)..."
sysctl -w net.ipv4.ip_forward=1 >/dev/null
sysctl -w net.ipv4.conf.all.route_localnet=1 >/dev/null
mkdir -p /etc/sysctl.d
cat > /etc/sysctl.d/99-gatecontrol.conf <<EOF
net.ipv4.ip_forward = 1
net.ipv4.conf.all.route_localnet = 1
EOF

echo "==> [4/7] Ensuring gatecontrol system user and v2.0 directories..."
if ! id -u gatecontrol >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin gatecontrol
fi
mkdir -p "$DATA_DIR" "$STATE_DIR" "$BACKUP_DIR" \
  "${DATA_DIR}/accounting" "${DATA_DIR}/ips" "${DATA_DIR}/mihomo" "${DATA_DIR}/dnsmasq" \
  "${DATA_DIR}/certs/custom"

echo "==> [5/7] Checking for existing installation (pre-upgrade backup)..."
if [[ -f "${DATA_DIR}/config.yaml" ]]; then
  TS="$(date -u +%Y%m%d-%H%M%S)"
  ARCHIVE="${BACKUP_DIR}/pre-upgrade-${TS}.tar.gz"
  tar -czf "$ARCHIVE" -C "$DATA_DIR" .
  chmod 0600 "$ARCHIVE"
  echo "    Saved pre-upgrade backup to ${ARCHIVE}"
fi

echo "==> [6/7] Installing binary, systemd unit, and TProxy policy routing..."
install -m 0755 -o root -g root "$BINARY_SRC" "${INSTALL_BIN}.tmp"
mv -f "${INSTALL_BIN}.tmp" "$INSTALL_BIN"

install -m 0644 -o root -g root "$SERVICE_SRC" "$SERVICE_DST"

chown -R gatecontrol:gatecontrol "$DATA_DIR" "$STATE_DIR"
chmod 0750 "$DATA_DIR" "$STATE_DIR"

# Configure TProxy policy routing if smart_routing is enabled in config.yaml
if [[ -r "${DATA_DIR}/config.yaml" ]] && grep -qE '^[[:space:]]*smart_routing:' "${DATA_DIR}/config.yaml"; then
  if awk '/smart_routing:/{f=1} f && /enabled:[[:space:]]*true/{found=1; exit} f && /^[^[:space:]]/ && !/smart_routing:/{exit} END{exit !found}' "${DATA_DIR}/config.yaml"; then
    echo "    SmartRouting enabled: configuring TProxy policy routing (fwmark 0x1 -> table 100)..."
    ip rule show | grep -q "fwmark 0x1 lookup 100" || ip rule add fwmark 0x1 table 100
    ip route replace local 0.0.0.0/0 dev lo table 100
  fi
fi

echo "==> [7/7] Reloading systemd and restarting gatecontrold..."
systemctl daemon-reload
systemctl enable gatecontrold.service
systemctl restart gatecontrold.service

if systemctl is-active --quiet gatecontrold.service; then
  echo "SUCCESS: gatecontrold.service (v2.0) is active and running."
else
  echo "ERROR: gatecontrold.service failed to start. Check: journalctl -u gatecontrold -n 50" >&2
  exit 1
fi
