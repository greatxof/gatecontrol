# GateControl — Implementation Progress

## Stage 1: Core Architecture, Config, Driver & Firewall Compiler (Done)
- **Declarative Config & Safe-Apply 60s** (`internal/config/schema.go`, `internal/config/manager.go`):
  - YAML persistence (`config.yaml`) + revision history (up to 20 snapshots).
  - Transactional `ApplyPending` / `ConfirmCommit` / `Rollback` with 60s auto-rollback timer.
  - Validation of interfaces, firewall rules, and management ports.
  - Unit tests: `internal/config/manager_test.go`.
- **Cross-Platform Driver Layer** (`internal/driver/driver.go`, `mock_driver.go`, `linux_driver.go`):
  - `MockDriver` for Windows/macOS local development (`--sandbox`).
  - `LinuxDriver` for `nftables`, `iproute2`, and `/proc/net/dev` telemetry.
- **nftables Policy Compiler** (`internal/firewall/compiler.go`):
  - Generates `table inet gatecontrol` (`raw_prerouting`, `input`, `forward`) and `table ip gatecontrol_nat` (`prerouting`, `postrouting`).
  - Unit tests: `internal/firewall/compiler_test.go`.

## Stage 2: Security Hardening, Auth & Embedded Web UI (Done)
- **Perimeter Security & Auth** (`internal/security/perimeter.go`, `internal/security/auditor.go`):
  - Zero-Fingerprint management port policy (`ValidateManagementPort`, `SuggestSafePort`).
  - `BruteforceWarden` with auto-ban into `wan_autobanned_v4`.
  - RFC 6238 TOTP 2FA (`GenerateTOTPSecret`, `VerifyTOTP`).
  - Posture self-auditor (`RunAudit` scoring & recommendations).
  - Unit tests: `internal/security/perimeter_test.go`.
- **REST API & Embedded React Web UI** (`internal/api/server.go`, `web/`):
  - Session auth, security headers, live SSE telemetry (`/api/v1/telemetry/live`), YAML import/export, nftables preview.
  - Tabs: `DashboardTab`, `InterfacesTab`, `FirewallTab`, `SecurityTab`, `SettingsTab`, `LoginView`, RU/EN i18n.

## Stage 3: Users/Captive Portal, L7 AppControl, ClamAV & SSL CA (Done)
- **Users, Groups & Captive Portal** (`internal/config/`, `internal/driver/`, `internal/portal/portal.go`):
  - `User` password hashing (`bcrypt`) with secret preservation across `ApplyPending` and `UpdateImmediate` CRUD.
  - Dynamic `authorized_hosts_v4` and `group_<id>_v4` nftables sets with timeouts (`AuthorizeSession`, `RevokeSession`, `ListActiveSessions`, `SyncSetElements`) in both `MockDriver` and `LinuxDriver`.
  - Built-in Captive Portal HTTP server on `:17510` supporting Apple, Android/ChromeOS, Windows NCSI, and Firefox captive probes, login/status/logout pages, and `BruteforceWarden` integration.
  - REST APIs: `/api/v1/users`, `/api/v1/groups`, `/api/v1/sessions`.
- **L7 AppControl Engine** (`internal/appcontrol/catalog.go`, `internal/appcontrol/engine.go`):
  - Built-in signatures for `BitTorrent`, `AnyDesk`, `TeamViewer`, `RustDesk`, `RuDesktop`, `Ammyy`, `Radmin`.
  - Modular per-group profiles + `ExemptGroups`.
  - Combined engine: DNS/SNI filtering, TLS ClientHello SNI extraction, `nftables` relay IP/port sets (`l7_torrents_v4`, `l7_remote_desktop_v4`), first-packet binary inspection (`ct original packets <= N queue num 100 bypass`), and fast-path bypass beyond `MaxInspectPackets`.
  - REST APIs: `/api/v1/appcontrol/catalog`, `/api/v1/appcontrol/test`.
- **Hybrid Antivirus (`ClamAV`) & Optional SSL Inspection** (`internal/antivirus/clamav.go`, `internal/antivirus/sslca.go`):
  - `ClamAVClient` (`zPING` / `zINSTREAM` over TCP or Unix socket) with file size limit, timeout, and `fail_open`/`fail_closed` policy.
  - Optional SSL Inspection (disabled by default): local ECDSA P-256 Root CA generation/export (`.crt`), leaf cert minting, and configurable bypass domain list.
  - REST APIs: `/api/v1/antivirus/status`, `/api/v1/antivirus/scan-test`, `/api/v1/antivirus/ca/generate`, `/api/v1/antivirus/ca/download`.
- **Web UI Updates** (`web/src/components/`):
  - Added `UsersTab.tsx`, `AppControlTab.tsx`, `AntivirusTab.tsx` and wired them into `App.tsx`.
- **Project Documentation**:
  - Created `GEMINI.md` and `PROGRESS.md`.
- **Unit Tests Added**:
  - `internal/driver/driver_test.go`, `internal/appcontrol/engine_test.go`, `internal/antivirus/antivirus_test.go`, `internal/portal/portal_test.go`, `internal/api/server_test.go`, plus expanded `internal/config/manager_test.go` and `internal/firewall/compiler_test.go`.

## Stage 4: Linux Data Plane (NFQUEUE 100), Transparent AV/SSL Proxy & SonarQube Quality Gate (Done)
- **NFQUEUE 100 L7 Data Plane** (`internal/appcontrol/packet.go`, `nfqueue.go`, `nfqueue_linux.go`, `nfqueue_stub.go`):
  - Pure-Go Netlink/NFQUEUE worker (`//go:build linux`) binding queue `100` with `NFQA_CFG_F_FAIL_OPEN`, `SO_RCVTIMEO` graceful shutdown, IPv4/TCP/UDP payload extraction, per-flow packet counting, and `NF_ACCEPT`/`NF_DROP` verdicts via `appcontrol.Engine`.
  - Cross-platform `!linux` stub (`nfqueue_stub.go`) so Windows builds and tests run cleanly.
  - Unit tests: `internal/appcontrol/packet_test.go`.
- **Transparent HTTP/HTTPS Proxy for ClamAV + SSL CA** (`internal/proxy/proxy.go`, `original_dst_linux.go`, `original_dst_stub.go`):
  - `SO_ORIGINAL_DST` (`//go:build linux`) + `!linux` stub for transparent redirect target resolution.
  - HTTP (port `18080`) and optional HTTPS MITM (port `18081`, only when `ClamAVEnabled && SSLInspectionEnabled`) proxy wired to `antivirus.CAManager` (cached leaf certs) and `antivirus.ClamAVClient` (`zINSTREAM`, size limit, timeout, `fail_open`/`fail_closed`).
  - Honors `Antivirus.ExemptGroups`, `SSLBypassDomains`, and `@ssl_inspection_bypass_v4` in `internal/firewall/compiler.go`; returns HTML block page with threat signature on detection.
  - Integration/unit tests on loopback with mock `clamd` and test Root CA: `internal/proxy/proxy_test.go` and `internal/firewall/compiler_test.go` (`TestCompileStage4AntivirusProxy`).
- **SonarQube Quality Gate & CI** (`sonar-project.properties`, `.github/workflows/sonar.yml`, `build.ps1 quality`, `Makefile`):
  - Configured Go (`coverage.out`) and TypeScript/React (`lcov.info`) coverage paths and exclusions.
  - Added mandatory Quality Gate check process rule in `GEMINI.md`.

## Stage 5: Observability (Events), Encrypted Backup & Linux Deployment (Done)
- **Thread-Safe Security Event Store** (`internal/events/store.go`, `internal/events/store_test.go`):
  - Fixed-capacity in-memory ring buffer + optional rotating JSONL persistence (`events.jsonl` with `.1`..`.3` backups).
  - Lock-free event sinks wired into `appcontrol.Engine` (L7 drops/log_only), `proxy.Proxy` (ClamAV blocks), `portal.Server` (login_ok, login_fail, login_blocked, logout), and `config.Manager` (apply_pending, apply_failed, commit, rollback).
  - REST API `GET /api/v1/events` with filtering by `type`, `severity`, `ip`, `q`, `from`/`to` (RFC3339 or relative durations `15m`, `1h`, `24h`, `7d`), and `limit`.
- **Encrypted Backup & Restore** (`internal/backup/backup.go`, `internal/backup/backup_test.go`, `internal/antivirus/sslca.go`):
  - `AES-256-GCM` + `Argon2id` + gzip + SHA-256 integrity verification (`.gcbak` envelope `GCBAK1`) bundling `config.yaml` (users, groups, settings) and optional SSL Inspection Root CA (`ExportBundlePEM` / `ImportBundlePEM` / `ValidateCABundlePEM`).
  - REST APIs `POST /api/v1/backup/export` and `POST /api/v1/backup/restore` (restoring via Safe-Apply 60s).
- **Web UI Updates** (`web/src/components/LogsTab.tsx`, `SettingsTab.tsx`, `App.tsx`, `api.ts`, `types.ts`, `i18n.ts`):
  - Added `LogsTab` (`Журнал событий` / `Logs & Events`) with category counts, IP/search/time filters, and 3s auto-refresh.
  - Added encrypted `.gcbak` export/restore controls to `SettingsTab`.
- **Linux Deployment** (`deploy/gatecontrold.service`, `deploy/install.sh`):
  - Hardened systemd unit (`AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW`, `NoNewPrivileges=true`, `ProtectSystem=strict`, `ReadWritePaths=/var/lib/gatecontrol /etc/gatecontrol`).
  - `install.sh` supporting install & upgrade with preflight checks (`nft`, `ip`, `systemctl`, `sysctl net.ipv4.ip_forward=1`, optional `clamd`), automatic pre-upgrade `/etc/gatecontrol` tarball backup, atomic binary install, and service restart.

## Stage 6: Release CI/CD & Linux Verification (Done)
- **Version Injection** (`cmd/gatecontrold/main.go`):
  - Added `version`, `commit`, and `buildDate` build variables injectable via `-ldflags` and `--version` CLI flag.
- **Release CI/CD Workflow** (`.github/workflows/release.yml`):
  - Tag-triggered (`v*`) pipeline running `go vet ./...`, `go test ./...`, LF line-ending check on `deploy/*`, basic secret/key scan, embedded Web UI build (`npm ci`, `npm run typecheck`, `npm run build`), cross-compilation (`linux/amd64`, `linux/arm64`, `windows/amd64` with `CGO_ENABLED=0` and `-ldflags`), `SHA256SUMS` generation, and GitHub Release publishing.
- **Linux Post-Install Verification** (`deploy/verify-linux.sh`):
  - Verifies `gatecontrold.service` status, `CAP_NET_ADMIN`/`CAP_NET_RAW` effective capabilities in `/proc/<PID>/status`, active `inet gatecontrol` and `ip gatecontrol_nat` nftables tables, listening ports via `ss -tulpn` (`:27520`, `:17510`, and transparent AV proxy ports `:18080`/`:18081` when enabled or `--check-av`), and `sysctl net.ipv4.ip_forward=1`.
- **Release Notes** (`CHANGELOG.md`):
  - Added concise `v1.0.0` changelog.

## Stage 7: Definitions, Routing Table & Firewall 2.0 (Done)
- **Declarative Definitions & Routing Schema** (`internal/config/schema.go`):
  - Added `URLGroups` (hierarchical with wildcard patterns and `ChildGroupIDs`), `TimeIntervals` (`Days`, `StartTime`, `EndTime`), `SSLCertificates`, `Routing.StaticRoutes`, and multi-target `FirewallRule` (`Sources`, `Destinations`, `Services`, `TimeIntervalID`, `FIREWALL` target) with validation and `Clone()`.
- **Custom SSL Certificate Store** (`internal/security/certs_store.go`, `certs_store_test.go`):
  - Disk-backed PEM upload & ECDSA P-256 self-signed certificate generation, x509 metadata extraction, and `LoadKeyPair`.
- **Driver Routing & Rule Counters** (`internal/driver/driver.go`, `mock_driver.go`, `linux_driver.go`, `driver_test.go`):
  - Implemented `ApplyRoutes`, `ListActiveRoutes` (`ip -j route show` on Linux / sandbox `routes.json` in Mock), and `GetRuleCounters` (`nft -j list table inet gatecontrol`).
- **Firewall Compiler 2.0 & Packet Simulator** (`internal/firewall/compiler.go`, `simulator.go`, `compiler_test.go`):
  - Emits `@ipgroup_<id>_v4` interval sets, routes `FIREWALL` destination rules into `chain input`, compiles `TimeIntervalID` into `meta day`/`meta hour`, and provides `SimulatePacket` for top-down rule testing.
- **REST API & Web UI** (`internal/api/stage7_handlers.go`, `web/src/components/DefinitionsTab.tsx`, `RoutingTab.tsx`, `FirewallTab.tsx`, `App.tsx`):
  - Added `/api/v1/routing/active`, `/api/v1/firewall/test`, `/api/v1/firewall/counters`, `/api/v1/certs*`, `DefinitionsTab` (5 sub-tabs), `RoutingTab`, and Firewall Rule Tester modal + hit counters.

## Stage 8: VLESS-Reality, Mihomo Smart Routing & WireGuard (Done)
- **Schema & Secret Preservation** (`internal/config/schema.go`, `internal/config/manager.go`):
  - Extended `VPNConfig` with `WireGuard` (`WireGuardInterface`, `WireGuardPeer`), `VLESSOutbounds` (`VLESSProfile`), and `SmartRouting` (`SmartRoutingConfig`, `SmartRoutingRule`), plus `Validate()` and `Clone()` support.
  - Preserved `WireGuardInterface.PrivateKey`, `WireGuardPeer.PrivateKey`, `WireGuardPeer.PresharedKey`, and `SmartRouting.ControllerSecret` (`json:"-"`) across `ApplyPending` Safe-Apply 60s transactions.
- **Pure-Go Crypto, VLESS Parser, Mihomo Compiler & Supervisor** (`internal/vpn/`):
  - `keys.go`: Pure-Go Curve25519/X25519 keygen (`crypto/ecdh`), PresharedKey, Reality X25519 (`RawURLEncoding`), `ShortID`, UUIDv4, and WireGuard client `.conf` builder (`BuildWireGuardClientConfig`).
  - `vless.go`: `ParseVLESSURI` and `BuildVLESSURI` for `vless://` Reality share links.
  - `mihomo_compiler.go`: Generates `mihomo.yaml` (`tproxy`/`tun`, `routing-mark: 666`, Real-IP `sniffer`, `fake-ip`/`redir-host` DNS, VLESS Reality outbounds, recursive `URLGroups` + `IPGroups` rule expansion).
  - `supervisor.go`, `supervisor_linux.go`, `supervisor_stub.go`: Cross-platform `MihomoSupervisor` (Linux subprocess lifecycle with `SIGTERM`/`SIGKILL` graceful shutdown + TCP health probe, and Windows mock supervisor).
- **nftables Loop Prevention & SystemDriver WireGuard** (`internal/firewall/compiler.go`, `internal/driver/`):
  - Added `mangle_prerouting` (`tproxy ip to 127.0.0.1:<port>` with `meta mark 0x29a return`, perimeter ports `:27520`/`:17510` and local subnet exclusions) and `mangle_output` (`meta mark 0x29a return`), plus WireGuard UDP/interface rules.
  - Implemented `ApplyWireGuard` and `ListWireGuardStatus` in both `MockDriver` (`wireguard.json` without secret leakage) and `LinuxDriver` (`ip link`/`ip addr`/`wg setconf`/`wg show all dump`).
- **REST API & Web UI** (`internal/api/stage8_handlers.go`, `web/src/components/VPNTab.tsx`, `web/src/App.tsx`):
  - Added `/api/v1/vpn/wireguard/*`, `/api/v1/vpn/vless/*`, `/api/v1/vpn/mihomo/*`, and `/api/v1/vpn/smart-routing` endpoints.
  - Added `VPN & Smart Routing` tab with WireGuard (`.conf` copy/download), VLESS-Reality (`vless://` import & X25519 keygen), and Smart Routing / Mihomo (status indicator, `mihomo.yaml` preview, ordered rules) sub-tabs.
- **Tests**: Added `internal/vpn/vpn_test.go` (80.8% coverage), plus Stage 8 tests in `manager_test.go`, `compiler_test.go`, `driver_test.go`, and `server_test.go`.
- **Routing Rules Wizard & Validator** (`internal/vpn/routing_wizard.go`, `internal/api/stage8_handlers.go`, `web/src/components/RoutingWizardModal.tsx`):
  - Added `ValidateSmartRoutingRule`, `LintRoutingRules` (syntax, URLGroup/IPGroup/VLESS/WireGuard references, VPN loop protection, CIDR/domain shadowing & duplicate detection), and `SimulateRoute` (dry-run evaluation chain across Smart Routing & Static Routes).
  - Added `POST /api/v1/routing/wizard/validate` and `POST /api/v1/routing/wizard/simulate` endpoints.
  - Added 3-step `RoutingWizardModal` with presets, auto-validation, embedded route simulator, and error-blocking Apply in `VPNTab` and `RoutingTab`.
  - Unit tests: `internal/vpn/routing_wizard_test.go` (`internal/vpn` coverage: 81.6%) and `TestStage8VPNEndpoints` in `internal/api/server_test.go`.
- **Safe Default Firewall Preset & Reset** (`internal/config/schema.go`, `internal/firewall/compiler.go`, `internal/api/stage7_handlers.go`, `web/src/components/FirewallTab.tsx`):
  - Added `DefaultFirewallRules(adminPort, portalPort)` (open `LAN -> WAN`, strictly closed `WAN -> FIREWALL`/`WAN -> LAN`, explicit `LAN -> FIREWALL` for Web UI, Portal, DNS, DHCP, ICMP) and `VPN.WireGuardEnabled = false` by default.
  - Hardened `compiler.go` base chains (`lo`, `ct state invalid drop`, `ct state established,related accept`, LAN ICMP rate-limit, `tcp flags syn tcp option maxseg size set rt mtu`).
  - Added `POST /api/v1/firewall/reset-defaults` (Safe-Apply 60s) and confirmation button in `FirewallTab`, plus `TestSafeDefaultFirewallRulesAndSimulation` and `internal/security/auditor_test.go`.
- **VLESS-Reality Inbound (Server) & Pure-Go QR Code Generation** (`internal/config/`, `internal/vpn/qr.go`, `internal/vpn/vless.go`, `internal/vpn/mihomo_compiler.go`, `internal/firewall/compiler.go`, `internal/api/stage8_handlers.go`, `web/src/components/VPNTab.tsx`):
  - Added `VPN.VLESSInbound` (`VLESSInboundConfig`, `VLESSInboundClient`) with `PrivateKey` (`json:"-"`) preserved across Safe-Apply 60s transactions, port/Dest/SNI/ShortID/UUID validation, and `Clone()` deep copy.
  - Added pure-Go QR generator (`github.com/skip2/go-qrcode`, SVG, SVG data URI, PNG) in `internal/vpn/qr.go` and `BuildInboundClientURI` in `internal/vpn/vless.go`.
  - Extended `CompileMihomoConfig` (`listeners` block for `vless-reality-in`), `MihomoSupervisor` activation, and `firewall.Compile` (opens WAN `tcp dport <ListenPort>` only when `VLESSInbound.Enabled == true`, preserving 100 / A+ audit when disabled).
  - Added `/api/v1/vpn/vless-inbound`, `/keygen`, `/clients`, `/clients/{id}/share` (JSON/SVG/PNG) endpoints and WireGuard `.conf` QR data URI, plus `VPNTab` Server Inbound card, Clients table, and QR modal.

## Stage 9: DHCP, DNS (`dnsmasq`) & Active Multi-WAN (Done)
- **Config Schema, Validation & Clone** (`internal/config/schema.go`):
  - Extended `DHCPConfig` (`Pools` with `Interface`, `RangeStart`, `RangeEnd`, `LeaseTime`, `Gateway`, `DNSServers`; `Reservations` MAC -> IP + Hostname), `DNSConfig` (`UpstreamServers`, `CacheSize`, `LocalDomain`, `Hosts`, `ConditionalForwarders`, `NFTSetMappings`), and `MultiWANConfig` (`Enabled`, `Mode`, `Channels`, `ProbeTargets`, `IntervalSec`, `FailThreshold`, `RecoverThreshold`) with validation (blocking DHCP binding on WAN interfaces, validating MAC/IP/range/lease/nftset) and `Clone()` deep copy.
- **Managed `dnsmasq` Compiler, Leases Parser & Supervisor** (`internal/netservices/`):
  - `dnsmasq_compiler.go`: Generates `dnsmasq.conf` with `bind-interfaces`, explicit `except-interface` / `no-dhcp-interface` for WAN, LAN/DMZ pools, `dhcp-host=` reservations, local `address=/`, conditional `server=/`, and `nftset=/domain/4#inet#gatecontrol#<set>`.
  - `leases.go`: Parses `dnsmasq.leases` (4/5-column format, infinite expiry) and marks static reservations.
  - `dnsmasq_supervisor.go`, `dnsmasq_linux.go`, `dnsmasq_stub.go`: Cross-platform supervisor (Linux subprocess + `SIGHUP` cache flush + `SIGTERM`/`SIGKILL` graceful shutdown; Windows mock supervisor with `leases.json` and simulated cache flush).
- **Active Multi-WAN Daemon** (`internal/netservices/multiwan.go`, `internal/events/store.go`):
  - Background probe loop with `FailThreshold` / `RecoverThreshold` hysteresis, mock-mode `SimulateDown` & `ForceActiveChannel`, automatic default route switching via `SystemDriver.ApplyRoutes` outside internal mutexes, and lock-free `CategoryNetwork` (`network`) event emission.
- **REST API & Web UI** (`internal/api/stage9_handlers.go`, `cmd/gatecontrold/main.go`, `web/src/components/NetServicesTab.tsx`):
  - Added `/api/v1/netservices/dhcp/leases`, `/api/v1/netservices/dns/status`, `/api/v1/netservices/dns/flush`, `/api/v1/netservices/multiwan/status`, and `/api/v1/netservices/multiwan/probe`.
  - Added `NetServicesTab.tsx` (3 sub-tabs: `DHCP`, `DNS (dnsmasq)`, `Active Multi-WAN` with live channel cards, `dnsmasq.conf` preview, and mock failover controls) and updated `types.ts`, `api.ts`, `i18n.ts`, `LogsTab.tsx`, and `App.tsx`.
- **Tests**: Added `internal/netservices/netservices_test.go` (80.8% coverage), `TestStage9NetServicesValidationAndClone`, and `TestStage9NetServicesEndpoints`.

## Stage 10: Content Filter, SNI Reverse Proxy & Explicit HTTP/CONNECT Proxy (Done)
- **Config Schema, Validation & Clone** (`internal/config/schema.go`):
  - Added `ContentFilter` (`ContentFilterConfig`, `ContentFilterRule`), `ReverseProxy` (`ReverseProxyConfig`, `ReverseProxyRule`), and `ExplicitProxy` (`ExplicitProxyConfig`) with safe-by-default disabled settings, deep `Clone()`, and `Validate()` checks (port conflicts against `AdminPort`, `PortalPort`, `TProxyPort`, `VLESSInbound.ListenPort`, and AV proxy ports; `UpstreamURL` & `CertID` validation; strict prohibition of publishing `ExplicitProxy` on WAN interfaces).
- **Content Filter Engine & Transparent Proxy Integration** (`internal/proxy/content_filter.go`, `internal/proxy/proxy.go`, `internal/events/store.go`):
  - Implemented top-down `EvaluateContentFilter` with recursive `URLGroups` expansion, wildcard URL masks, `TimeIntervalID` (including overnight windows), `SourceGroups`/`Users`, `AppIDs`, `BlockedMIMEs`, `BlockedExtensions`, `RedirectURL`/`BlockMessage`, and lock-free `events.CategoryContentFilter` (`content_filter`) event emission.
  - Integrated `ContentFilter` into the transparent HTTP/HTTPS proxy (`proxy.go`) with HTML block page (`RenderContentFilterBlockPage`).
- **SNI Reverse Proxy & Explicit HTTP/CONNECT Proxy** (`internal/proxy/reverse_proxy.go`, `internal/proxy/explicit_proxy.go`, `internal/firewall/compiler.go`, `cmd/gatecontrold/main.go`):
  - `ReverseProxy`: TLS SNI termination (`GetCertificate` via Stage 7 `CertStore`), `Host` routing, `ForceHTTPS`, `PreserveHost`, `AllowedIPGroups`, and `WebSocket` upgrade control; `compiler.go` opens WAN ports only when `ReverseProxy.Enabled == true`.
  - `ExplicitProxy`: HTTP forwarding and HTTPS `CONNECT` tunneling (`:3128` default), optional `Proxy-Authorization: Basic` against `config.Users` (`bcrypt`), `ContentFilter` enforcement, and `ClamAV` response scanning; `compiler.go` restricts `ExplicitProxy` exclusively to allowed LAN/DMZ interfaces and excludes it from Mihomo `mangle_prerouting`.
  - Wired both servers into `cmd/gatecontrold/main.go` with graceful shutdown and dynamic reload during Safe-Apply 60s transactions.
- **REST API & Web UI** (`internal/api/stage10_handlers.go`, `stage7_handlers.go`, `server.go`, `web/src/components/ProxyTab.tsx`):
  - Added `POST /api/v1/proxy/content-filter/test` and `GET /api/v1/proxy/status`, plus `SSLCertificates` config sync in `stage7_handlers.go`.
  - Added `ProxyTab.tsx` (`Веб-фильтр и Прокси` / `Web Filter & Proxy`) with 3 sub-tabs (Content Filter + URL Simulator, SNI Reverse Proxy + Stage 7 SSL Cert selector, Explicit Proxy) and updated `types.ts`, `api.ts`, `i18n.ts`, `LogsTab.tsx`, and `App.tsx`.
- **Tests**: Added `internal/proxy/stage10_test.go` (`internal/proxy` coverage: 80.6%), `TestStage10ProxyConfigValidationAndClone`, `TestCompileStage10ReverseAndExplicitProxy`, and `TestStage10ProxyEndpoints`.

### Stage 11: IPS Threat Feeds, MAC/GeoIP/ConnLimits & ClamAV Status (Completed)
- **Schema & Events** (`internal/config/schema.go`, `internal/events/store.go`):
  - Added `IPS` (5 built-in feeds: `feodo`, `dshield`, `compromised`, `spamhaus_drop`, `tor`; `Mode`: `log_only`/`drop`; `WhitelistCIDRs`; 3-tier `AnomalyProfile`: `off`/`low`/`medium`/`high`), `MACFilter` (per-interface `disabled`/`allowlist`/`denylist` + `LinkWithDHCP`), `ConnLimits` (`MaxConnPerHost`, `NewConnRatePerSec`, `Burst`, `ExemptIPGroups`), and `GeoIP` (`Mode`: `block`/`allow_only`, `Countries` ISO-2, `Direction`: `inbound`/`both`).
  - Added `CategoryIPS` (`ips`) to `internal/events/store.go`.
- **IPS Engine, Feed Parsers & GeoIP** (`internal/ips/`):
  - `feeds.go`: Parsers for all 5 feed formats (`plain`, `spamhaus_drop`, `dshield`, `tor`), atomic disk caching (`<dataDir>/ips/feeds/`), corruption/empty-response protection (preserving working cache), and deterministic mock feeds for Windows/dev mode.
  - `geoip.go`: Country CIDR loader/cache (`ipdeny.com` on Linux, deterministic mock zones in dev/tests) synced to `geoip_blocked_v4`.
  - `manager.go`: Background periodic updater, `SyncConfig`, `UpdateNow`, `CheckIP` (whitelist, threat feeds, GeoIP), and `SystemDriver.SyncSetElements` integration (`ips_threat_v4`, `geoip_blocked_v4`) with lock-free event emission.
- **nftables Compiler & ClamAV `zVERSION`** (`internal/firewall/compiler.go`, `internal/antivirus/clamav.go`):
  - Compiled `@ips_threat_v4`, `@ips_whitelist_v4`, 3-tier TCP/DPI anomaly rules (XMAS/NULL/SYN+FIN/SYN+RST/FIN-scan/SYN-flood/IP fragments/RST-flood), per-interface `ether saddr @mac_filter_<iface>` (with DHCP reservations), `chain conn_limits` (`meter` `ct count over` / `limit rate over`), and `@geoip_blocked_v4` inbound/outbound rules.
  - Added `ClamAVClient.Version(ctx)` (`zVERSION`) and `MockVersionInfo()`, exposed via `GET /api/v1/antivirus/status`.
- **REST API & Web UI** (`internal/api/stage11_handlers.go`, `cmd/gatecontrold/main.go`, `web/src/components/IPSTab.tsx`):
  - Added `GET /api/v1/ips/status`, `POST /api/v1/ips/feeds/update`, `POST /api/v1/ips/check`.
  - Added `IPSTab.tsx` (`IPS и Защита сети` with 3 sub-tabs: Threat Feeds & Anomalies + IP Check, MAC Filter, ConnLimits & GeoIP), ClamAV `zVERSION` display in `AntivirusTab.tsx`, and `ips` filter pill in `LogsTab.tsx`.
- **Tests & Verification**:
  - Added `internal/ips/ips_test.go` (`internal/ips` coverage: **84.9%**), `TestStage11IPSConfigValidationAndClone`, `TestCompileStage11IPSMACConnLimitsGeoIP`, `TestClamAVVersionAndParse`, and `TestStage11IPSEndpointsAndClamAVVersion`.
  - Passed `build.ps1 test`, `build.ps1 quality` (`go vet`, `tsc --noEmit`), `build.ps1 build`, `build.ps1 build-linux`, and live mock smoke test.

## Stage 12: QoS (`tc` HTB + `fq_codel`), Traffic Accounting & Linux Deploy v2 (Done)
- **Config Schema, Validation, Clone & Events** (`internal/config/schema.go`, `internal/events/store.go`):
  - Added `QoS` (`Enabled`, `UploadMbps`, `DownloadMbps`, `WANLimits`, ordered `QoSRule` with `Priority` 1–4, `GuaranteedKbps`, `CeilingKbps`, `PacketMark` strictly disjoint from `0x29a`), `Accounting` (`Enabled`, `ResetDayOfMonth` 1–28, `PollIntervalSec`, `QuotaAction` `throttle`/`block`/`log_only`, `QuotaThrottleKbps`), and `Group.QuotaGB`.
  - Added `CategoryQoS` (`qos`) and `CategoryAccounting` (`accounting`) to `internal/events/store.go`.
- **QoS `tc` Compiler & Driver Integration** (`internal/qos/tc_compiler.go`, `internal/firewall/compiler.go`, `internal/driver/`):
  - Implemented `CompileTC` generating atomic `tc qdisc`/`tc class` (HTB + `fq_codel` leaves) and `tc filter` (`fwmark` `0x10000–0x10FFE` + `0x10FFF` quota throttle class `1:999`).
  - Added `quota_exceeded_v4`, `quota_throttled_v4`, and `chain mangle_postrouting` (preserving `0x29a`) in `internal/firewall/compiler.go`.
  - Implemented `ApplyQoS` and `GetQoSStats` in `MockDriver` (`qos.json`) and `LinuxDriver` (`tc -s -j class show`).
- **Traffic Accounting & `QuotaGB` Engine** (`internal/accounting/manager.go`, `collector.go`):
  - Implemented per-user/host traffic collection (`conntrack -L` on Linux + mock generator on Windows), atomic `<dataDir>/accounting/usage.json` persistence, daily & `ResetDayOfMonth` auto-reset, and lock-free `QuotaGB` enforcement via `SyncSetElements`.
- **REST API & Web UI** (`internal/api/stage12_handlers.go`, `web/src/components/QoSAccountingTab.tsx`, `UsersTab.tsx`, `LogsTab.tsx`, `App.tsx`):
  - Added `GET /api/v1/qos/status`, `GET /api/v1/accounting/usage`, `POST /api/v1/accounting/reset`, and `Group.quotaGb` update support.
  - Added `QoSAccountingTab.tsx` (Bandwidth Control QoS + Traffic Accounting & Quotas), `QuotaGB` controls in `UsersTab.tsx`, and `qos`/`accounting` filters in `LogsTab.tsx`.
- **Linux Deploy v2 & Release Notes** (`deploy/install.sh`, `deploy/verify-linux.sh`, `CHANGELOG.md`):
  - Updated `install.sh` and `verify-linux.sh` for all v2.0 subsystems (`mihomo`, `wg`, `dnsmasq`, `tc`, `clamd`, `conntrack`, TProxy policy routing, v2.0 nftables sets, `tc` HTB verification) with strict LF line endings.
  - Added `v2.0.0` release notes to `CHANGELOG.md`.

## Stage 13: Virtual Appliance Images (ESXi, Proxmox/KVM, Hyper-V, Bare-Metal) (Done)
- **Appliance CLI Helpers** (`internal/config/manager.go`, `cmd/gatecontrold/main.go`, `internal/config/manager_test.go`):
  - Added `InitApplianceConfig` (`--init-appliance`), `ResetAdminAuth` (`--reset-admin`), and `SetLANAddress` (`--set-lan-ip`) for safe 2-interface appliance initialization (`eth0` WAN DHCP, `eth1` LAN `192.168.100.1/24`), LAN IP reconfiguration, and admin password/2FA reset.
- **Image Builder & `tty1` Admin Console** (`deploy/appliance/build-images.sh`, `deploy/appliance/gatecontrol-console.sh`):
  - Implemented Debian 12 (`bookworm`) nocloud image builder with `losetup` + `chroot`, installing `nftables`, `iproute2`, `dnsmasq`, `wireguard-tools`, `conntrack`, `ca-certificates`, `curl`, `open-vm-tools`, `qemu-guest-agent`, `hyperv-daemons`, `net.ipv4.ip_forward=1`, first-boot SSH host key regeneration, cleanup (`apt` cache, `/etc/machine-id`, `fstrim`/`zerofree`), and conversion to `.qcow2`, `.vhdx`, `.ova`, `.raw.zst` + `SHA256SUMS`.
  - Implemented pure-bash `tty1` admin console (`gatecontrol-console.sh`) showing version, service status, WAN/LAN IPs, Web UI URL, and interactive actions (LAN IP config, admin/2FA reset, `verify-linux.sh`, reboot/poweroff, shell).
- **OVF 1.0 Template, Validator & CI/CD** (`deploy/appliance/template.ovf`, `deploy/appliance/validate-ovf.sh`, `internal/appliance/ovf_test.go`, `.github/workflows/appliance-images.yml`, `deploy/appliance/README.md`):
  - Created ESXi 7.0/8.0 OVF 1.0 template (`vmx-15`, `lsilogic`, 2x `VmxNet3` WAN/LAN, 2 vCPU, 2048 MB RAM) with `validate-ovf.sh` and Go unit tests (`ovf_test.go`) verifying XML validity, manifest SHA-256 matching, and strict LF line endings.
  - Added `.github/workflows/appliance-images.yml` (`workflow_dispatch` + `v*` tags) and `deploy/appliance/README.md` import guide.

## Stage 14: Initial Setup Wizard & Complete Russian Admin Documentation (Done)
- **Setup Wizard Backend** (`internal/config/schema.go`, `internal/config/manager.go`, `internal/api/stage14_handlers.go`, `internal/api/server.go`):
  - Added `Config.SetupCompleted` (`setup_completed` in YAML / `setupCompleted` in JSON, `false` by default in `DefaultConfig()`, preserved across `Clone()` and `config.yaml`) and `Manager.MarkSetupCompleted()`.
  - Added `GET /api/v1/setup/status` (setup status, default password/2FA state, WAN/LAN interfaces, and `RunAudit` report), `POST /api/v1/setup/complete` (Zero-Fingerprint port validation, optional password update, WAN/LAN/Multi-WAN, DHCP/DNS, `safe_default`/`keep` firewall preset, optional Captive Portal / IPS / AppControl / Smart Routing, `Validate()`, `SetupCompleted = true`, and Safe-Apply 60s with full `json:"-"` secret preservation), and `POST /api/v1/setup/skip` (requiring password change or explicit `acknowledgeDefaultPassword: true` warning).
  - Enhanced `POST /api/v1/auth/totp/setup` with offline SVG `qrDataUri` generation.
  - Unit tests: `internal/api/stage14_test.go` and `TestStage14SetupCompletedPersistenceAndClone` in `internal/config/manager_test.go`.
- **6-Step Setup Wizard Web UI** (`web/src/components/SetupWizardModal.tsx`, `SettingsTab.tsx`, `SecurityTab.tsx`, `App.tsx`, `types.ts`, `api.ts`, `i18n.ts`):
  - Auto-opens on login when `setupCompleted === false` and can be re-opened via «Мастер настройки с нуля» in `SettingsTab.tsx`.
  - Implemented 6 validated steps with live previews, TOTP 2FA QR verification, predicted `RunAudit` score (`100 / A+`), explicit default-password skip warning, and inline Safe-Apply 60s countdown confirmation.
- **Complete Administrator Documentation** (`docs/`, `README.md`):
  - Created 10-part Russian documentation suite (`docs/README.md` + `docs/01-deployment.md` .. `docs/09-troubleshooting.md`) covering every deployment target, the 6-step Setup Wizard, all Web UI tabs/sub-tabs, REST APIs, ports, routing lint codes, CLI diagnostics, and per-chapter «Проверка результата» checklists, plus root `README.md`.

## Release Status: v2.0.0 Ready
All 14 stages are implemented, documented, unit-tested, and verified for both Windows (`mock_driver`) and Linux (`linux_driver`, `CGO_ENABLED=0`).
