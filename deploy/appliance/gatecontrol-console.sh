#!/usr/bin/env bash
set -u

GATECONTROLD_BIN="/usr/local/bin/gatecontrold"
DATA_DIR="/etc/gatecontrol"
CONFIG_PATH="${DATA_DIR}/config.yaml"
LAN_NET_FILE="/etc/systemd/network/20-lan.network"
VERIFY_BIN="/usr/local/bin/gatecontrol-verify"

read_admin_port() {
  if [[ -r "$CONFIG_PATH" ]]; then
    local p
    p="$(awk -F: '/^[[:space:]]*admin_port:/ {gsub(/[^0-9]/, "", $2); print $2; exit}' "$CONFIG_PATH" 2>/dev/null || true)"
    if [[ -n "$p" ]]; then
      echo "$p"
      return
    fi
  fi
  echo "27520"
}

get_iface_ip() {
  local iface="$1"
  local ip_cidr
  ip_cidr="$(ip -4 -o addr show dev "$iface" scope global 2>/dev/null | awk '{print $4; exit}' || true)"
  if [[ -n "$ip_cidr" ]]; then
    echo "$ip_cidr"
  else
    echo "не назначен"
  fi
}

validate_ipv4_cidr() {
  local cidr="$1"
  if [[ ! "$cidr" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/([0-9]{1,2})$ ]]; then
    return 1
  fi
  local ip="${cidr%/*}"
  local prefix="${cidr#*/}"
  if [[ "$prefix" -lt 1 || "$prefix" -gt 32 ]]; then
    return 1
  fi
  local IFS='.'
  read -r o1 o2 o3 o4 <<< "$ip"
  for oct in "$o1" "$o2" "$o3" "$o4"; do
    if [[ "$oct" -lt 0 || "$oct" -gt 255 ]]; then
      return 1
    fi
  done
  return 0
}

pause_enter() {
  echo ""
  read -r -p "Нажмите Enter для возврата в меню..." _
}

show_banner() {
  clear 2>/dev/null || true
  local ver status wan_ip lan_ip lan_bare admin_port
  if [[ -x "$GATECONTROLD_BIN" ]]; then
    ver="$("$GATECONTROLD_BIN" --version 2>/dev/null | head -n 1 || echo "unknown")"
  else
    ver="not installed"
  fi
  status="$(systemctl is-active gatecontrold.service 2>/dev/null || echo "inactive")"
  wan_ip="$(get_iface_ip "eth0")"
  lan_ip="$(get_iface_ip "eth1")"
  lan_bare="${lan_ip%%/*}"
  if [[ "$lan_ip" == "не назначен" || -z "$lan_bare" ]]; then
    lan_bare="192.168.100.1"
  fi
  admin_port="$(read_admin_port)"

  echo "======================================================================"
  echo "  GateControl Virtual Appliance — Консоль администратора (tty1)"
  echo "======================================================================"
  echo "  Версия     : ${ver}"
  echo "  Сервис     : gatecontrold.service [${status}]"
  echo "  WAN (eth0) : ${wan_ip}"
  echo "  LAN (eth1) : ${lan_ip}"
  echo "  Web UI     : https://${lan_bare}:${admin_port}/admin"
  echo "               (http://${lan_bare}:${admin_port}/admin при --http-dev)"
  echo "======================================================================"
  echo ""
  echo "  1) Настроить IP LAN-интерфейса (eth1)"
  echo "  2) Сбросить пароль администратора / 2FA"
  echo "  3) Проверить состояние (verify-linux.sh)"
  echo "  4) Перезагрузить / Выключить"
  echo "  5) Выйти в системную консоль (shell)"
  echo ""
}

action_set_lan_ip() {
  echo ""
  echo "Текущий адрес eth1: $(get_iface_ip "eth1")"
  read -r -p "Введите новый IPv4 CIDR для LAN (например 192.168.100.1/24): " new_cidr
  if [[ -z "$new_cidr" ]]; then
    echo "Отменено."
    pause_enter
    return
  fi
  if ! validate_ipv4_cidr "$new_cidr"; then
    echo "ОШИБКА: Некорректный формат IPv4 CIDR '${new_cidr}'."
    pause_enter
    return
  fi

  if [[ -x "$GATECONTROLD_BIN" ]]; then
    if ! "$GATECONTROLD_BIN" --data="$DATA_DIR" --set-lan-ip "$new_cidr"; then
      echo "ОШИБКА: Не удалось обновить конфигурацию GateControl."
      pause_enter
      return
    fi
  fi

  if [[ -d /etc/systemd/network ]]; then
    cat > "$LAN_NET_FILE" <<EOF
[Match]
Name=eth1

[Network]
Address=${new_cidr}
ConfigureWithoutCarrier=yes
EOF
    if command -v networkctl >/dev/null 2>&1; then
      networkctl reload 2>/dev/null || true
      networkctl reconfigure eth1 2>/dev/null || true
    fi
  fi

  ip addr flush dev eth1 2>/dev/null || true
  ip addr add "$new_cidr" dev eth1 2>/dev/null || true
  ip link set dev eth1 up 2>/dev/null || true
  systemctl restart gatecontrold.service 2>/dev/null || true
  echo "Готово: LAN-интерфейс eth1 настроен на ${new_cidr}."
  pause_enter
}

action_reset_admin() {
  echo ""
  read -r -p "Сбросить пароль администратора по умолчанию и отключить 2FA? [y/N]: " confirm
  if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
    echo "Отменено."
    pause_enter
    return
  fi
  if [[ -x "$GATECONTROLD_BIN" ]]; then
    if "$GATECONTROLD_BIN" --data="$DATA_DIR" --reset-admin; then
      systemctl restart gatecontrold.service 2>/dev/null || true
      echo "Успешно: пароль сброшен на 'GateControl!2026', 2FA отключена."
    else
      echo "ОШИБКА: не удалось выполнить сброс."
    fi
  else
    echo "ОШИБКА: бинарный файл $GATECONTROLD_BIN не найден."
  fi
  pause_enter
}

action_verify() {
  echo ""
  if [[ -x "$VERIFY_BIN" ]]; then
    "$VERIFY_BIN" --config "$CONFIG_PATH" || true
  elif [[ -x "/opt/gatecontrol/verify-linux.sh" ]]; then
    "/opt/gatecontrol/verify-linux.sh" --config "$CONFIG_PATH" || true
  else
    echo "Скрипт проверки состояния (verify-linux.sh) не найден."
  fi
  pause_enter
}

action_power() {
  echo ""
  read -r -p "Выберите действие: [r] Перезагрузить, [p] Выключить, [c] Отмена: " pchoice
  case "$pchoice" in
    r|R)
      echo "Перезагрузка системы..."
      systemctl reboot
      ;;
    p|P)
      echo "Выключение системы..."
      systemctl poweroff
      ;;
    *)
      echo "Отменено."
      pause_enter
      ;;
  esac
}

while true; do
  show_banner
  read -r -p "Выберите пункт [1-5]: " choice
  case "$choice" in
    1) action_set_lan_ip ;;
    2) action_reset_admin ;;
    3) action_verify ;;
    4) action_power ;;
    5)
      echo ""
      echo "Выход в системную консоль. Для возврата в меню введите 'exit'."
      /bin/bash --login || true
      ;;
    *)
      echo "Неверный выбор: '${choice}'."
      sleep 1
      ;;
  esac
done
