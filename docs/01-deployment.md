# 01. Развёртывание и установка с нуля

В этой главе описаны все поддерживаемые способы развёртывания шлюза GateControl: импорт готовых виртуальных и аппаратных образов, установка на чистый сервер Debian/Ubuntu, работа с локальной консолью `tty1` и проверка готовности системы.

---

## 1. Аппаратные требования и подготовка сети

Минимальные ресурсы для офиса до 50–100 устройств:
- **CPU**: 2 ядра `x86_64` (`amd64`) или `arm64`.
- **RAM**: 2048 МБ (рекомендуется 4096 МБ при включении антивируса `ClamAV` с базами в ОЗУ).
- **Диск**: от 8 ГБ SSD/NVMe.
- **Сетевые адаптеры**: минимум **2 сетевых интерфейса**:
  - Первый адаптер (`eth0`) — **WAN** (кабель провайдера или внешний мост гипервизора).
  - Второй адаптер (`eth1`) — **LAN** (внутренний коммутатор локальной сети).
  - Третий адаптер (`eth2`, опционально) — **WAN2** (резервный провайдер для Active Multi-WAN) или **DMZ**.

Перед импортом любого образа обязательно проверьте контрольные суммы SHA-256:

```bash
sha256sum -c SHA256SUMS
```

---

## 2. Импорт готовых образов Virtual Appliance

Готовые образы собираются на базе Debian 12 (`bookworm`) скриптом `deploy/appliance/build-images.sh` и уже содержат `gatecontrold`, `nftables`, `iproute2`, `dnsmasq`, `wireguard-tools`, `conntrack`, гостевые агенты гипервизоров и инициализированную конфигурацию (`--init-appliance`):
- **WAN (`eth0`)**: DHCP-клиент.
- **LAN (`eth1`)**: статический адрес `192.168.100.1/24` (DHCP-пул `192.168.100.100–192.168.100.220`).
- **Web UI**: `https://192.168.100.1:27520/admin` (логин `admin`, стартовый пароль `GateControl!2026`).

### 2.1. VMware ESXi (7.0 / 8.0) и Workstation (`*.ova`)
Файл: `gatecontrol-<ver>-esxi.ova` (формат OVF 1.0, `vmx-15`, контроллер SCSI `lsilogic`, 2 адаптера `VmxNet3`, 2 vCPU, 2048 МБ ОЗУ).

1. В веб-клиенте ESXi / vSphere выберите **Create / Register VM** → **Deploy a virtual machine from an OVF or OVA file**.
2. Укажите имя виртуальной машины и загрузите файл `gatecontrol-<ver>-esxi.ova`.
3. На шаге сопоставления сетей (**Network mappings**) привяжите:
   - **WAN** → внешняя порт-группа провайдера.
   - **LAN** → внутренняя порт-группа локальной сети офиса.
4. Завершите мастер, включите ВМ и откройте консоль (`tty1`).

### 2.2. Proxmox VE / KVM (`*.qcow2`)
Файл: `gatecontrol-<ver>-kvm.qcow2` (встроен `qemu-guest-agent`).

Выполните на узле Proxmox VE (замените `120` на свободный `VMID`, `vmbr0` — мост WAN, `vmbr1` — мост LAN):

```bash
VMID=120
qm create $VMID --name gatecontrol --memory 2048 --cores 2 --cpu host \
  --scsihw virtio-scsi-pci --ostype l26 \
  --net0 virtio,bridge=vmbr0 \
  --net1 virtio,bridge=vmbr1 \
  --agent enabled=1

qm importdisk $VMID gatecontrol-<ver>-kvm.qcow2 local-lvm
qm set $VMID --scsi0 local-lvm:vm-$VMID-disk-0 --boot order=scsi0 --onboot 1
qm start $VMID
```

### 2.3. Microsoft Hyper-V (`*.vhdx`)
Файл: `gatecontrol-<ver>-hyperv.vhdx` (динамический диск VHDX, встроен пакет `hyperv-daemons`).

1. В **Диспетчере Hyper-V** выберите **Создать → Виртуальная машина**:
   - **Поколение**: Поколение 1 (либо Поколение 2 с отключённым **Secure Boot**).
   - **Память**: `2048 МБ` или выше.
   - **Настройка сети**: подключите первый адаптер к внешнему виртуальному коммутатору **WAN**.
   - **Подключение виртуального жёсткого диска**: выберите **Использовать существующий виртуальный жёсткий диск** и укажите `gatecontrol-<ver>-hyperv.vhdx`.
2. Откройте **Параметры** созданной ВМ → **Добавить оборудование → Сетевой адаптер** и подключите второй адаптер к виртуальному коммутатору **LAN**.
3. Запустите ВМ и откройте окно подключения к консоли.

### 2.4. Аппаратный сервер / Мини-ПК Bare-Metal (`*.raw.zst`)
Файл: `gatecontrol-<ver>-generic.raw.zst`.

Запишите распакованный образ напрямую на целевой накопитель (внимание: все данные на `/dev/sdX` будут перезаписаны):

```bash
zstdcat gatecontrol-<ver>-generic.raw.zst | sudo dd of=/dev/sdX bs=4M status=progress conv=fsync
```

После записи загрузите сервер с этого диска. При первом старте система автоматически перегенерирует уникальные SSH-ключи хоста и `/etc/machine-id`.

---

## 3. Установка на чистый Linux через `deploy/install.sh`

Если вы устанавливаете GateControl поверх уже развёрнутого минимального Debian 12 или Ubuntu 22.04/24.04 LTS:

### 3.1. Установка системных пакетов
```bash
sudo apt update
sudo apt install -y nftables iproute2 dnsmasq-base wireguard-tools conntrack ca-certificates curl
# Опционально для потокового антивируса:
sudo apt install -y clamav-daemon
```

> Важно: если в системе установлен стандартный сервис `dnsmasq.service`, отключите его автозапуск (`sudo systemctl disable --now dnsmasq`), так как `gatecontrold` самостоятельно запускает управляемый процесс `dnsmasq` со своим конфигурационным файлом `/etc/gatecontrol/dnsmasq/dnsmasq.conf`.

### 3.2. Запуск установщика `deploy/install.sh`
Соберите Linux-бинарник (`bin/gatecontrold-linux-amd64`) или скачайте его из релиза, затем запустите скрипт установки от `root`:

```bash
sudo ./deploy/install.sh --binary ./bin/gatecontrold-linux-amd64
```

Поддерживаемые флаги `deploy/install.sh`:
- `--binary <путь>` — путь к исполняемому файлу `gatecontrold-linux-amd64` (по умолчанию `../bin/gatecontrold-linux-amd64`).
- `--skip-clamav-check` — пропустить проверку наличия демона `clamd`.

Что делает `install.sh` по шагам (`[1/7]` .. `[7/7]`):
1. Проверяет права `root` и наличие обязательных утилит (`nft`, `ip`, `systemctl`, `sysctl`, `tar`).
2. Проверяет опциональные зависимости v2.0 (`mihomo`, `wg`, `dnsmasq`, `tc`, `conntrack`, `clamd`).
3. Включает маршрутизацию IPv4 в ядре и сохраняет `/etc/sysctl.d/99-gatecontrol.conf`:
   - `net.ipv4.ip_forward = 1`
   - `net.ipv4.conf.all.route_localnet = 1`
4. Создаёт непривилегированного системного пользователя `gatecontrol` и каталоги `/etc/gatecontrol` (с подкаталогами `accounting`, `ips`, `mihomo`, `dnsmasq`, `certs/custom`) и `/var/lib/gatecontrol/backups`.
5. При обновлении существующей инсталляции автоматически сохраняет архив `/var/lib/gatecontrol/backups/pre-upgrade-<UTC>.tar.gz` (`chmod 0600`).
6. Атомарно устанавливает `/usr/local/bin/gatecontrold` и защищённый юнит `/etc/systemd/system/gatecontrold.service` (`AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW`, `NoNewPrivileges=true`, `ProtectSystem=strict`), а при включённом `smart_routing` добавляет правило policy routing `ip rule add fwmark 0x1 table 100`.
7. Перезагружает `systemd`, включает автозапуск и стартует `gatecontrold.service`.

Если требуется инициализировать чистый двухпортовый конфиг (`eth0` WAN DHCP + `eth1` LAN `192.168.100.1/24`) перед первым стартом:

```bash
sudo /usr/local/bin/gatecontrold --data=/etc/gatecontrol --init-appliance
sudo systemctl restart gatecontrold.service
```

---

## 4. Работа с локальной консолью `tty1` (`gatecontrol-console.sh`)

На виртуальных и аппаратных образах на первом терминале (`tty1`) автоматически запускается интерактивное меню администратора `/usr/local/bin/gatecontrol-console` (исходник: `deploy/appliance/gatecontrol-console.sh`).

В шапке меню отображаются:
- Версия `gatecontrold --version` и статус `gatecontrold.service` (`active` / `inactive`).
- Текущие IPv4-адреса `WAN (eth0)` и `LAN (eth1)`.
- Точный адрес веб-панели управления `https://<LAN_IP>:<admin_port>/admin`.

Доступные действия меню `[1–5]`:
1. **`1) Настроить IP LAN-интерфейса (eth1)`** — запрашивает новый IPv4 CIDR (например, `192.168.50.1/24`), проверяет синтаксис, вызывает `gatecontrold --data=/etc/gatecontrol --set-lan-ip <CIDR>` (одновременно обновляя шлюз и DNS в пуле DHCP), перезаписывает `/etc/systemd/network/20-lan.network`, применяет IP на `eth1` и перезапускает `gatecontrold.service`.
2. **`2) Сбросить пароль администратора / 2FA`** — вызывает `gatecontrold --data=/etc/gatecontrol --reset-admin`, возвращая стартовый пароль `GateControl!2026` и отключая 2FA TOTP (на случай утери телефона с аутентификатором).
3. **`3) Проверить состояние (verify-linux.sh)`** — запускает полную самодиагностику Linux-узла прямо на экране консоли.
4. **`4) Перезагрузить / Выключить`** — безопасная перезагрузка (`systemctl reboot`) или выключение (`systemctl poweroff`).
5. **`5) Выйти в системную консоль (shell)`** — открывает `bash` (возврат в меню по команде `exit`).

---

## 5. Пост-инсталляционная проверка через `deploy/verify-linux.sh`

После установки на Linux обязательно выполните проверочный скрипт:

```bash
sudo ./deploy/verify-linux.sh --config /etc/gatecontrol/config.yaml
```

Дополнительный флаг `--check-av` требует, чтобы порты прозрачного антивирусного прокси (`:18080` и `:18081`) были открыты на прослушивание.

Скрипт проверяет 8 контрольных точек:
1. Активность `gatecontrold.service` и его `MainPID`.
2. Наличие эффективных привилегий ядра `CAP_NET_ADMIN` и `CAP_NET_RAW` в `/proc/<PID>/status`.
3. Загрузку таблиц `table inet gatecontrol` и `table ip gatecontrol_nat`, а также наборов v2.0 (`ips_threat_v4`, `geoip_blocked_v4`, `quota_exceeded_v4`, `quota_throttled_v4`).
4. Наличие утилит `mihomo`, `wg`, `dnsmasq`, `tc`, `clamd`, `conntrack`.
5. Правило `fwmark 0x1 lookup 100` в `ip rule show` (если включён `smart_routing`).
6. Корневую дисциплину `qdisc htb 1:` в `tc qdisc show` (если включён `qos`).
7. Прослушивание портов управления `:<admin_port>` (`27520`) и Captive Portal `:<portal_port>` (`17510`) в `ss -tulpn`.
8. Включённый форвардинг пакетов `sysctl net.ipv4.ip_forward = 1`.

---

## Проверка результата

Успешно развёрнутый шлюз должен выдать следующий результат при запуске `verify-linux.sh`:
- В выводе присутствуют строки `[PASS] gatecontrold.service is active`, `[PASS] Process PID ... has CAP_NET_ADMIN and CAP_NET_RAW`, `[PASS] nftables table 'inet gatecontrol' is loaded`, `[PASS] Admin UI/API port :27520 is listening` и `[PASS] sysctl net.ipv4.ip_forward = 1`.
- Итоговая строка завершается с **`0 failed`** и кодом возврата `0`.
- С компьютера в локальной сети открывается страница входа `https://<LAN_IP>:27520/admin` (браузер предупредит о самоподписанном TLS-сертификате шлюза при первом подключении — подтвердите переход).

Далее перейдите к [Главе 02. Мастер первоначальной настройки с нуля](./02-setup-wizard.md).
