# 09. Диагностика и устранение неполадок

В этой главе собраны практические сценарии диагностики и команды системного администратора Linux для быстрой локализации любых сетевых или сервисных проблем на шлюзе GateControl.

---

## 1. Потеря доступа к веб-админке после смены настроек

### Сценарий А. Ошибка в правилах фаервола, IP-адресе или порте при работе в Web UI
- **Что делать**: просто **подождите 60 секунд**, не перезагружая сервер по питанию!
- **Как это работает**: если вы не нажали «Подтвердить работу сети» (`POST /api/v1/config/confirm`), таймер **Safe-Apply 60s** автоматически вызовет `Rollback()`, восстановит предыдущую ревизию из памяти и заново загрузит рабочие правила `nftables` и интерфейсы.
- Во вкладке **«Журнал событий»** после повторного входа вы увидите запись категории `config` со статусом `rollback`: `"Safe-Apply timeout expired; configuration automatically rolled back"`.

### Сценарий Б. Забыт пароль администратора, утерян телефон с 2FA или неверно задан LAN IP
Подключитесь к локальной консоли шлюза (`tty1` на мониторе или в окне гипервизора ESXi / Proxmox / Hyper-V):
- Выберите пункт **`1) Настроить IP LAN-интерфейса (eth1)`**, чтобы назначить новый IPv4 CIDR.
- Выберите пункт **`2) Сбросить пароль администратора / 2FA`**, чтобы вернуть стартовый пароль `GateControl!2026` и отключить двухфакторную проверку.

То же самое можно выполнить из командной строки `root` по SSH или в rescue-шелле:

```bash
# Смена IP-адреса локального интерфейса в config.yaml + DHCP-пуле:
sudo /usr/local/bin/gatecontrold --data=/etc/gatecontrol --set-lan-ip 192.168.100.1/24
sudo systemctl restart gatecontrold.service

# Сброс пароля admin на 'GateControl!2026' и отключение 2FA TOTP:
sudo /usr/local/bin/gatecontrold --data=/etc/gatecontrol --reset-admin
sudo systemctl restart gatecontrold.service
```

Если требуется вручную откатиться к одной из 20 сохранённых ревизий конфигурации на диске:

```bash
ls -lt /etc/gatecontrol/revisions/
sudo cp /etc/gatecontrol/revisions/rev-<YYYYMMDD-HHMMSS.mmm>.yaml /etc/gatecontrol/config.yaml
sudo chown gatecontrol:gatecontrol /etc/gatecontrol/config.yaml
sudo systemctl restart gatecontrold.service
```

---

## 2. Проверка службы `gatecontrold`, логов и сокетов

1. **Комплексная автопроверка узла**:
   ```bash
   sudo /opt/gatecontrol/verify-linux.sh --config /etc/gatecontrol/config.yaml
   # (или sudo ./deploy/verify-linux.sh)
   ```
2. **Статус `systemd`-юнита и системный журнал**:
   ```bash
   sudo systemctl status gatecontrold.service
   sudo journalctl -u gatecontrold.service -n 100 --no-pager
   sudo journalctl -u gatecontrold.service -f
   ```
3. **Проверка открытых портов**:
   ```bash
   sudo ss -tulpn | grep -E 'gatecontrold|dnsmasq|mihomo|clamd'
   ```
   Обязательно должны прослушиваться `:<admin_port>` (по умолчанию `:27520`) и `:<portal_port>` (`:17510`). Порты `:18080`, `:18081`, `:3128`, `:80/:443`, `:17893` слушаются только тогда, когда соответствующие подсистемы включены в `config.yaml`.

---

## 3. Диагностика `nftables` и блокировок пакетов

Если клиент не может подключиться к нужному ресурсу или внешний адрес оказался заблокирован:

```bash
# Посмотреть весь активный набор правил ядра со счётчиками срабатываний:
sudo nft list ruleset

# Проверить только основную таблицу фильтрации или таблицу NAT:
sudo nft list table inet gatecontrol
sudo nft list table ip gatecontrol_nat

# Проверить, не попал ли IP в авто-бан сканеров/брутфорса:
sudo nft list set inet gatecontrol wan_autobanned_v4

# Проверить наборы IPS, GeoIP, авторизации Captive Portal и квот трафика:
sudo nft list set inet gatecontrol ips_threat_v4
sudo nft list set inet gatecontrol geoip_blocked_v4
sudo nft list set inet gatecontrol authorized_hosts_v4
sudo nft list set inet gatecontrol quota_exceeded_v4
sudo nft list set inet gatecontrol quota_throttled_v4
```

Также проверьте в Web UI:
- **«Правила трафика и NAT → Тестер правил»** — не блокируется ли трафик верхним правилом фаервола или расписанием.
- **«Журнал событий»** — отфильтруйте события по IP клиента (`ip`), чтобы сразу увидеть, какой модуль заблокировал запрос (`appcontrol`, `ips`, `content_filter`, `antivirus` или `accounting`).

---

## 4. Диагностика маршрутизации, Multi-WAN и `mihomo` (TPROXY)

Если не работает выход в интернет или избирательная маршрутизация через VLESS-Reality:

1. **Проверьте форвардинг ядра и основную таблицу маршрутов**:
   ```bash
   sysctl net.ipv4.ip_forward net.ipv4.conf.all.route_localnet
   ip -4 addr show
   ip -4 route show
   ```
   Оба параметра `sysctl` должны быть равны `1`, а в `ip -4 route show` должен присутствовать маршрут `default via <WAN_GW> dev <WAN_IF>`.

2. **Проверьте Policy Routing для `mihomo` TPROXY (если включён Smart Routing)**:
   ```bash
   ip rule show
   ip route show table 100
   ```
   В `ip rule show` должна присутствовать запись `fwmark 0x1 lookup 100`, а в таблице `100` — маршрут `local default dev lo scope host`. Если правило отсутствует после ручного сброса сети, добавьте его:
   ```bash
   sudo ip rule add fwmark 0x1 table 100
   sudo ip route replace local 0.0.0.0/0 dev lo table 100
   ```

3. **Проверьте состояние и конфиг `mihomo`**:
   - Убедитесь, что бинарный файл `mihomo` установлен (`which mihomo`) и исполняем.
   - Проверьте сгенерированный конфиг `/etc/gatecontrol/mihomo/mihomo.yaml` — в нём обязаны присутствовать `tproxy-port: 17893` и `routing-mark: 666` (`0x29a`).
   - В Web UI во вкладке **«VPN и Smart Routing → Smart Routing / Mihomo»** проверьте поле `lastError` и при необходимости нажмите кнопку перезапуска супервизора (`POST /api/v1/vpn/mihomo/restart`).

---

## 5. Диагностика QoS (`tc`) и учёта трафика (`conntrack`)

```bash
# Проверить корневые дисциплины HTB и fq_codel на WAN-интерфейсе (например, eth0):
sudo tc qdisc show dev eth0

# Посмотреть детальную статистику скоростей, очередей и дропов по классам QoS:
sudo tc -s class show dev eth0

# Проверить фильтры по меткам пакетов fwmark (0x10000..0x10FFF):
sudo tc filter show dev eth0

# Проверить работу счётчиков conntrack для учёта трафика и квот:
sudo conntrack -L | head -n 20
```

Если в `conntrack -L` байтовые счётчики всегда равны `0`, включите учёт байтов в ядре Linux:
```bash
sudo sysctl -w net.netfilter.nf_conntrack_acct=1
echo "net.netfilter.nf_conntrack_acct = 1" | sudo tee -a /etc/sysctl.d/99-gatecontrol.conf
```

---

## 6. Диагностика DHCP/DNS (`dnsmasq`) и антивируса (`clamd`)

- **Клиенты LAN не получают IP по DHCP или не работает DNS**:
  1. Убедитесь, что системный сервис дистрибутива `dnsmasq.service` не перехватил порты `53`/`67` раньше управляемого супервизора GateControl:
     ```bash
     sudo systemctl disable --now dnsmasq.service 2>/dev/null || true
     sudo systemctl restart gatecontrold.service
     ```
  2. Проверьте скомпилированный конфиг `/etc/gatecontrol/dnsmasq/dnsmasq.conf` и файл аренд `/etc/gatecontrol/dnsmasq/dnsmasq.leases`.
- **Антивирус показывает `Reachable: false`**:
  1. Проверьте статус демона ClamAV и обновление баз `freshclam`:
     ```bash
     sudo systemctl status clamav-daemon clamav-freshclam
     sudo ss -tulpn | grep 3310
     ```
  2. Если `clamd` слушает только Unix-сокет `/run/clamav/clamd.ctl`, укажите этот путь в поле **`ClamAVAddress`** во вкладке **«Антивирус и SSL»** (или включите `TCPSocket 3310` и `TCPAddr 127.0.0.1` в `/etc/clamav/clamd.conf`) и убедитесь, что пользователь `gatecontrol` имеет доступ на чтение/запись к сокету.
  3. Пока используется политика по умолчанию `ClamAVFailPolicy: fail_open`, недоступность `clamd` не останавливает доступ сотрудников к веб-сайтам.

---

## Проверка результата

После устранения неполадок выполните контрольный запуск верификатора:

```bash
sudo /opt/gatecontrol/verify-linux.sh --config /etc/gatecontrol/config.yaml
```

Администратор должен увидеть:
- `gatecontrold.service` находится в статусе **`active (running)`**, в `journalctl -u gatecontrold` отсутствуют критические ошибки.
- Скрипт `verify-linux.sh` завершается со сводкой **`0 failed`**.
- В веб-интерфейсе все задействованные супервизоры (`dnsmasq`, `Multi-WAN`, и опционально `mihomo` / `ClamAV` / `IPS` / `QoS`) отображают зелёные индикаторы **`Healthy / Active`**.
