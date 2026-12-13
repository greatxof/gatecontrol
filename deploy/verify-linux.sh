#!/usr/bin/env bash
set -euo pipefail

CONFIG_PATH="/etc/gatecontrol/config.yaml"
CHECK_AV=0

usage() {
  cat <<EOF
GateControl v2.0 Linux Post-Install Verification
Usage: sudo $0 [--config <path>] [--check-av]

Options:
  --config <path>   Path to config.yaml (default: /etc/gatecontrol/config.yaml)
  --check-av        Require transparent AV proxy ports (HTTP/HTTPS) to be listening
  -h, --help        Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --config)
      CONFIG_PATH="${2:?Missing path for --config}"
      shift 2
      ;;
    --check-av)
      CHECK_AV=1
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

PASS=0
FAIL=0
WARN=0

pass() {
  echo "[PASS] $1"
  PASS=$((PASS + 1))
}

fail() {
  echo "[FAIL] $1" >&2
  FAIL=$((FAIL + 1))
}

warn() {
  echo "[WARN] $1"
  WARN=$((WARN + 1))
}

read_yaml_value() {
  local key="$1"
  local default_val="$2"
  if [[ -r "$CONFIG_PATH" ]]; then
    local val
    val="$(awk -F: -v k="$key" '$1 ~ "^[[:space:]]*"k"$" {gsub(/["'\''[:space:]]/, "", $2); print $2; exit}' "$CONFIG_PATH" || true)"
    if [[ -n "$val" ]]; then
      echo "$val"
      return
    fi
  fi
  echo "$default_val"
}

section_enabled() {
  local section="$1"
  if [[ -r "$CONFIG_PATH" ]]; then
    awk -v sec="^${section}:" '
      $0 ~ sec { f=1; next }
      f && /^[^[:space:]]/ { exit }
      f && /^[[:space:]]*enabled:[[:space:]]*true/ { found=1; exit }
      END { exit !found }
    ' "$CONFIG_PATH" && echo "true" || echo "false"
  else
    echo "false"
  fi
}

ADMIN_PORT="$(read_yaml_value "admin_port" "27520")"
PORTAL_PORT="$(read_yaml_value "portal_port" "17510")"
CLAMAV_ENABLED="$(read_yaml_value "clamav_enabled" "false")"
PROXY_HTTP_PORT="$(read_yaml_value "proxy_http_port" "18080")"
PROXY_HTTPS_PORT="$(read_yaml_value "proxy_https_port" "18081")"
QOS_ENABLED="$(section_enabled "qos")"
SMART_ROUTING_ENABLED="$(read_yaml_value "tproxy_port" "" >/dev/null && awk '/smart_routing:/{f=1;next} f && /^[[:space:]]*enabled:[[:space:]]*true/{found=1;exit} f && /^[[:space:]]*[a-z_]+:/ && !/^(mode|tproxy_port|mixed_port|routing_mark|default_outbound|dns_mode|fake_ip_range|dns_listen_port|dns_upstreams|sniffer_enabled|controller_addr|controller_secret|binary_path|rules):/{exit} END{print (found?"true":"false")}' "$CONFIG_PATH" 2>/dev/null || echo "false")"

echo "==> GateControl v2.0 Linux Verification (config: ${CONFIG_PATH})"

# 1. Check systemd service status
MAIN_PID=""
if systemctl is-active --quiet gatecontrold.service; then
  MAIN_PID="$(systemctl show -p MainPID --value gatecontrold.service 2>/dev/null || true)"
  pass "gatecontrold.service is active (MainPID=${MAIN_PID:-unknown})"
else
  fail "gatecontrold.service is not active"
fi

# 2. Check process capabilities (CAP_NET_ADMIN = bit 12 / 0x1000, CAP_NET_RAW = bit 13 / 0x2000)
if [[ -n "$MAIN_PID" && "$MAIN_PID" -gt 0 && -r "/proc/${MAIN_PID}/status" ]]; then
  CAP_EFF="$(awk '/^CapEff:/ {print $2}' "/proc/${MAIN_PID}/status" || true)"
  if [[ -n "$CAP_EFF" ]]; then
    CAP_NET_ADMIN_SET=$(( (16#${CAP_EFF} & 0x1000) != 0 ))
    CAP_NET_RAW_SET=$(( (16#${CAP_EFF} & 0x2000) != 0 ))
    if [[ "$CAP_NET_ADMIN_SET" -eq 1 && "$CAP_NET_RAW_SET" -eq 1 ]]; then
      pass "Process PID ${MAIN_PID} has CAP_NET_ADMIN and CAP_NET_RAW (CapEff=0x${CAP_EFF})"
    else
      fail "Process PID ${MAIN_PID} missing required capabilities (CapEff=0x${CAP_EFF}, CAP_NET_ADMIN=${CAP_NET_ADMIN_SET}, CAP_NET_RAW=${CAP_NET_RAW_SET})"
    fi
  else
    fail "Could not read CapEff from /proc/${MAIN_PID}/status"
  fi
else
  fail "Cannot inspect process capabilities (invalid MainPID or unreadable /proc/${MAIN_PID}/status)"
fi

# 3. Check active nftables tables and v2.0 sets
if command -v nft >/dev/null 2>&1; then
  NFT_TABLES="$(nft list tables 2>/dev/null || true)"
  if grep -qE '^table inet gatecontrol$' <<< "$NFT_TABLES"; then
    pass "nftables table 'inet gatecontrol' is loaded"
  else
    fail "nftables table 'inet gatecontrol' is missing"
  fi
  if grep -qE '^table ip gatecontrol_nat$' <<< "$NFT_TABLES"; then
    pass "nftables table 'ip gatecontrol_nat' is loaded"
  else
    fail "nftables table 'ip gatecontrol_nat' is missing"
  fi

  NFT_SETS="$(nft list sets table inet gatecontrol 2>/dev/null || true)"
  for req_set in ips_threat_v4 geoip_blocked_v4 quota_exceeded_v4 quota_throttled_v4; do
    if grep -qE "set ${req_set}\b" <<< "$NFT_SETS"; then
      pass "nftables set '${req_set}' present"
    else
      fail "nftables set '${req_set}' missing in inet gatecontrol"
    fi
  done
else
  fail "nft command not found"
fi

# 4. Check optional v2.0 tools
for opt_cmd in mihomo wg dnsmasq tc clamd conntrack; do
  if command -v "$opt_cmd" >/dev/null 2>&1; then
    pass "Optional binary '${opt_cmd}' available"
  else
    warn "Optional binary '${opt_cmd}' not found in PATH"
  fi
done

# 5. Check TProxy policy routing if SmartRouting is enabled
if [[ "$SMART_ROUTING_ENABLED" == "true" ]]; then
  if ip rule show | grep -q "fwmark 0x1 lookup 100"; then
    pass "TProxy policy routing rule (fwmark 0x1 -> table 100) active"
  else
    fail "TProxy policy routing rule (fwmark 0x1 -> table 100) missing while smart_routing is enabled"
  fi
fi

# 6. Check tc qdisc HTB / fq_codel if QoS is enabled
if [[ "$QOS_ENABLED" == "true" ]]; then
  if command -v tc >/dev/null 2>&1 && tc qdisc show | grep -qE "qdisc htb 1:.*root"; then
    pass "QoS tc HTB root qdisc active"
  else
    fail "QoS tc HTB root qdisc not found while qos.enabled=true"
  fi
else
  warn "QoS shaping not required (qos.enabled=${QOS_ENABLED})"
fi

# 7. Check listening ports via ss -tulpn
if command -v ss >/dev/null 2>&1; then
  SS_OUT="$(ss -tulpn 2>/dev/null || true)"

  if grep -qE ":${ADMIN_PORT}\b" <<< "$SS_OUT"; then
    pass "Admin UI/API port :${ADMIN_PORT} is listening"
  else
    fail "Admin UI/API port :${ADMIN_PORT} is not listening"
  fi

  if grep -qE ":${PORTAL_PORT}\b" <<< "$SS_OUT"; then
    pass "Captive Portal port :${PORTAL_PORT} is listening"
  else
    fail "Captive Portal port :${PORTAL_PORT} is not listening"
  fi

  if [[ "$CLAMAV_ENABLED" == "true" || "$CHECK_AV" -eq 1 ]]; then
    if grep -qE ":${PROXY_HTTP_PORT}\b" <<< "$SS_OUT"; then
      pass "Transparent HTTP AV proxy port :${PROXY_HTTP_PORT} is listening"
    else
      fail "Transparent HTTP AV proxy port :${PROXY_HTTP_PORT} is not listening (AV enabled)"
    fi
    if grep -qE ":${PROXY_HTTPS_PORT}\b" <<< "$SS_OUT"; then
      pass "Transparent HTTPS AV proxy port :${PROXY_HTTPS_PORT} is listening"
    else
      fail "Transparent HTTPS AV proxy port :${PROXY_HTTPS_PORT} is not listening (AV enabled)"
    fi
  else
    if grep -qE ":${PROXY_HTTP_PORT}\b" <<< "$SS_OUT" && grep -qE ":${PROXY_HTTPS_PORT}\b" <<< "$SS_OUT"; then
      pass "Transparent AV proxy ports :${PROXY_HTTP_PORT}/:${PROXY_HTTPS_PORT} are listening (AV disabled in config)"
    else
      warn "Transparent AV proxy ports :${PROXY_HTTP_PORT}/:${PROXY_HTTPS_PORT} not required (clamav_enabled=${CLAMAV_ENABLED})"
    fi
  fi
else
  fail "ss command not found"
fi

# 8. Check sysctl net.ipv4.ip_forward
IP_FWD="$(sysctl -n net.ipv4.ip_forward 2>/dev/null || true)"
if [[ "$IP_FWD" == "1" ]]; then
  pass "sysctl net.ipv4.ip_forward = 1"
else
  fail "sysctl net.ipv4.ip_forward is '${IP_FWD:-unknown}' (expected 1)"
fi

echo ""
echo "Verification summary: ${PASS} passed, ${WARN} warnings, ${FAIL} failed."
if [[ "$FAIL" -ne 0 ]]; then
  exit 1
fi
exit 0
