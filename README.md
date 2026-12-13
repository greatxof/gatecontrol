# GateControl (`gatecontrold`) — SMB UTM / NGFW Gateway Appliance

**GateControl** — межсетевой экран нового поколения (NGFW) и UTM-шлюз для малого и среднего бизнеса (SMB), вдохновлённый Kerio Control и построенный на современном ядре Linux (`nftables`, `iproute2`, `tc` HTB + `fq_codel`, `NFQUEUE 100`, `dnsmasq`, `mihomo`, `WireGuard`, `ClamAV`) в виде единого бинарного файла на Go со встроенным React Web UI.

## Полная документация администратора

Подробное пошаговое руководство по развёртыванию с нуля, прохождению Мастера первоначальной настройки, эксплуатации всех разделов Web UI и диагностике находится в каталоге [`docs/`](./docs/README.md):

- **[Полное руководство администратора (`docs/README.md`)](./docs/README.md)**
  - [01. Развёртывание и установка с нуля](./docs/01-deployment.md)
  - [02. Мастер первоначальной настройки с нуля](./docs/02-setup-wizard.md)
  - [03. Дашборд, Интерфейсы и Сетевые службы (DHCP / DNS / Multi-WAN)](./docs/03-dashboard-interfaces-netservices.md)
  - [04. Определения, Маршрутизация и Фаервол 2.0](./docs/04-definitions-routing-firewall.md)
  - [05. VPN, VLESS-Reality, Mihomo Smart Routing и WireGuard](./docs/05-vpn-vless-mihomo-wireguard.md)
  - [06. Пользователи, Captive Portal и L7 AppControl](./docs/06-users-portal-appcontrol.md)
  - [07. Веб-фильтр, Прокси-серверы и Антивирус ClamAV](./docs/07-proxy-content-filter-antivirus.md)
  - [08. IPS, QoS, Учёт трафика, Защита периметра и Бэкапы](./docs/08-ips-qos-accounting-security-ops.md)
  - [09. Диагностика и устранение неполадок](./docs/09-troubleshooting.md)
- **[Руководство по виртуальным образам (`deploy/appliance/README.md`)](./deploy/appliance/README.md)** (ESXi `.ova`, Proxmox/KVM `.qcow2`, Hyper-V `.vhdx`, Bare-Metal `.raw.zst`).

---

## Ключевые возможности

- **Декларативная конфигурация и Safe-Apply 60s**: атомарное хранение `config.yaml` (до 20 ревизий в `revisions/`) и автоматический откат сетевых изменений через 60 секунд при потере связи с администратором.
- **Мастер первоначальной настройки с нуля (6 шагов)**: автозапуск при первом входе (`setupCompleted === false`), проверка портов **Zero-Fingerprint** (`:27520`), смена пароля, QR-настройка **2FA TOTP**, настройка WAN/LAN/Multi-WAN, DHCP/DNS, безопасного пресета фаервола (`100 / A+`) и модулей UTM.
- **Фаервол 2.0, Определения и Симулятор пакетов**: зоны `LAN`/`WAN`/`DMZ`/`FIREWALL`, иерархические `URLGroups`, `IPGroups`, расписания, счётчики правил и тестер `SimulatePacket`.
- **VPN & Smart Routing**: сервер/пиры **WireGuard** (`.conf` + QR), клиент и сервер **VLESS-Reality** (`X25519`, `vless://` + QR), прозрачный **Mihomo `TPROXY` (`:17893`)** с Real-IP Sniffer и защитой от петель `routing-mark: 0x29a`, а также Мастер правил маршрутизации с линтером петель и перекрытий.
- **Сетевые службы**: управляемый `dnsmasq` (пулы и резервации DHCPv4, кэш DNS, локальные Hosts, условный форвардинг, `nftset=`) и демон **Active Multi-WAN** (`failover` / `load_balance`).
- **Контроль приложений L7, Веб-фильтр и Антивирус**: блокировка `BitTorrent`, `AnyDesk`, `TeamViewer`, `RustDesk`, `RuDesktop`, `Ammyy`, `Radmin` через DNS/SNI + `NFQUEUE 100`; упорядоченный **Content Filter**, **SNI Reverse Proxy** (`:80/:443`), **Explicit Proxy** (`:3128`), потоковый **ClamAV** (`zINSTREAM`) и опциональная **SSL-инспекция** (ECDSA P-256 Root CA).
- **IPS, QoS, Учёт трафика и Зашифрованные бэкапы**: 5 автообновляемых фидов угроз IPS, профили TCP-аномалий, MAC-фильтр, ConnLimits, GeoIP, шейпинг `tc` HTB + `fq_codel`, квоты `QuotaGB` и зашифрованные бэкапы `.gcbak` (`AES-256-GCM` + `Argon2id`).

---

## Сборка, тесты и локальный запуск (Windows / Linux)

```powershell
# Запуск всех unit-тестов Go
powershell -ExecutionPolicy Bypass -File .\build.ps1 test

# Проверка качества: go vet, покрытие coverage.out, TypeScript typecheck и SonarQube Quality Gate
powershell -ExecutionPolicy Bypass -File .\build.ps1 quality

# Сборка встроенного React Web UI и бинарника Windows (bin\gatecontrold.exe)
powershell -ExecutionPolicy Bypass -File .\build.ps1 build

# Кросс-компиляция продакшен-бинарника для Linux amd64 (CGO_ENABLED=0)
powershell -ExecutionPolicy Bypass -File .\build.ps1 build-linux

# Локальный запуск в Mock/Dry-Run режиме (http://127.0.0.1:27520/admin)
powershell -ExecutionPolicy Bypass -File .\build.ps1 dev
```
