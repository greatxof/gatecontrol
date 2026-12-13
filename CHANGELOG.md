# Changelog

## [2.0.0] - 2026-12-13

Major v2.0.0 release of **GateControl (`gatecontrold`)** completing all 12 implementation stages — full Kerio-inspired SMB UTM / NGFW gateway appliance.

### Added (Stages 7–12)
- **Definitions, Routing Table & Firewall 2.0 (Stage 7)**: Hierarchical `URLGroups` with wildcards, `TimeIntervals`, `IPGroups`, custom SSL certificate store (`CertStore`), `StaticRoutes`, `FIREWALL` (`input`) rule targets, hit counters, and `SimulatePacket` tester.
- **VLESS-Reality, Mihomo Smart Routing & WireGuard (Stage 8)**: Managed `mihomo` daemon in `TPROXY` + Real-IP Sniffer mode (`:17893`, `routing-mark: 0x29a`), VLESS-Reality Inbound & Outbounds (`x25519` keygen, `vless://` + QR codes), WireGuard tunnels with client `.conf` export, and Routing Rules Wizard & Validator.
- **DHCP, DNS (`dnsmasq`) & Active Multi-WAN (Stage 9)**: Managed `dnsmasq` for DHCPv4 pools/reservations, DNS cache + flush, local Hosts, conditional forwarding, `nftset=` mappings, and active Multi-WAN failover/load-balance probe daemon.
- **Content Filter, SNI Reverse Proxy & Explicit Proxy (Stage 10)**: Ordered Kerio-style Content Filter rules (URL groups, wildcards, L7 apps, MIME/extensions, time intervals), SNI-aware Reverse Proxy (`:80`/`:443`), and Explicit HTTP/CONNECT Proxy (`:3128`) with optional Basic Auth.
- **IPS Threat Feeds, MAC/GeoIP/ConnLimits & ClamAV Status (Stage 11)**: Auto-updating 5 threat feeds (`Feodo`, `DShield`, `Compromised`, `Spamhaus DROP`, `Tor`), 3-tier TCP/DPI anomaly rules, per-interface MAC filtering (linked with DHCP), per-host connection/rate limits, GeoIP country filtering, and `ClamAV` `zVERSION` status.
- **QoS (`tc` HTB + `fq_codel`), Traffic Accounting & Linux Deploy v2 (Stage 12)**:
  - Atomic `tc` HTB + `fq_codel` compiler (`internal/qos/`) with packet marks `0x10000–0x10FFE` (disjoint from Mihomo `0x29a`) and `mangle_postrouting` marking.
  - Per-user/per-host traffic accounting (`internal/accounting/`) with `conntrack` / mock collection, atomic `usage.json` persistence, automatic daily & monthly `ResetDayOfMonth` rollover, and `QuotaGB` enforcement (`throttle` via `tc` class `1:999` / `block` via `quota_exceeded_v4` / `log_only`).
  - `QoSAccountingTab.tsx`, `QuotaGB` support in `UsersTab.tsx`, and `deploy/install.sh` + `deploy/verify-linux.sh` v2.0.

## [1.0.0] - 2026-12-12

Initial production release of **GateControl (`gatecontrold`)** — SMB UTM / NGFW gateway appliance for Linux with an embedded React Web UI.

### Added
- **Core Firewall, NAT & Safe-Apply 60s**: Declarative YAML configuration (`config.yaml` + 20-revision history), atomic `nftables` compiler (`inet gatecontrol`, `ip gatecontrol_nat`), and 60-second automatic rollback for network/firewall changes.
- **Zero-Fingerprint Perimeter & Auth**: Stealth WAN default-drop policy, management port hardening (`:27520` Admin UI/API, `:17510` Captive Portal), `BruteforceWarden` auto-banning, RFC 6238 TOTP 2FA, and posture self-auditor.
- **Users, Groups & Captive Portal**: Local user/group management (`bcrypt`), dynamic `nftables` session sets, and built-in Captive Portal with Apple/Android/Windows/Firefox OS probe support.
- **L7 AppControl & NFQUEUE 100**: Signature catalog (`BitTorrent`, `AnyDesk`, `TeamViewer`, `RustDesk`, `RuDesktop`, `Ammyy`, `Radmin`), DNS/SNI/relay-set filtering, and pure-Go Netlink/NFQUEUE 100 packet inspection worker on Linux.
- **ClamAV Transparent Proxy & Optional SSL CA**: Transparent HTTP (`:18080`) / optional HTTPS MITM (`:18081`) proxy with `SO_ORIGINAL_DST`, `ClamAVClient` (`zINSTREAM`), local ECDSA P-256 Root CA management, and bypass lists.
- **Observability & Encrypted Backups**: Thread-safe security event store (`events.jsonl` rotation + `/api/v1/events` filtering + Logs UI) and `AES-256-GCM` + `Argon2id` encrypted `.gcbak` config/CA backup & restore.
- **Linux Deployment & Release CI/CD**: Hardened `systemd` unit (`deploy/gatecontrold.service`), `deploy/install.sh` installer/upgrader, `deploy/verify-linux.sh` post-install verification script, and tag-triggered GitHub Release workflow (`.github/workflows/release.yml`) with `linux/amd64`, `linux/arm64`, `windows/amd64` builds and `SHA256SUMS`.
