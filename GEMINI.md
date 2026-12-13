# GateControl (`analog kerio`) — Project Guide & Invariants

## 1. Architecture Overview
GateControl is a cross-platform-developed, Linux-targeted SMB UTM / NGFW gateway appliance (`gatecontrold`) inspired by Kerio Control.

- **Single Binary (`cmd/gatecontrold/main.go`)**:
  - Serves the Admin REST API & embedded React Web UI (`:27520` by default).
  - Serves the Captive Portal HTTP server (`:17510` by default) with OS captive-probe support.
- **Declarative Configuration (`internal/config/`)**:
  - `schema.go` defines `Config`, validation (`Validate()`), deep cloning (`Clone()`), and `DefaultConfig()`.
  - `manager.go` manages atomic YAML persistence (`config.yaml` + up to 20 revisions in `revisions/`), **Safe-Apply 60s** (`ApplyPending`, `ConfirmCommit`, `Rollback`), and `UpdateImmediate` for non-network-breaking CRUD (users/groups).
- **System Driver Abstraction (`internal/driver/`)**:
  - `SystemDriver` interface decouples policy compilation from OS execution.
  - `mock_driver.go`: Windows/macOS local dev & test driver; writes `nftables.nft`, `interfaces.json`, `sessions.json`, and `sets.json` into `--sandbox`.
  - `linux_driver.go`: Production Linux driver invoking `nft -f -`, `ip link`/`ip addr`/`ip route`, `nft add/delete/flush element`, and reading `/proc/net/dev`.
- **nftables Compiler (`internal/firewall/compiler.go`)**:
  - Compiles `Config` into an atomic `table inet gatecontrol` + `table ip gatecontrol_nat` script (`raw_prerouting`, `input`, `forward`, `prerouting` DNAT/Captive redirect, `postrouting` masquerade).
- **Security & Perimeter (`internal/security/`)**:
  - Zero-Fingerprint port validation, `BruteforceWarden`, RFC 6238 TOTP 2FA, and `RunAudit` self-auditor.
- **Stage 3 & 4 Subsystems**:
  - `internal/portal/`: Captive Portal login/status/logout + Apple/Android/Windows/Firefox OS probes.
  - `internal/appcontrol/`: L7 signature catalog (`BitTorrent`, `AnyDesk`, `TeamViewer`, `RustDesk`, `RuDesktop`, `Ammyy`, `Radmin`), combined DNS/SNI/relay-set/first-packet inspection engine, and NFQUEUE 100 userspace packet worker (`packet.go`, `nfqueue_linux.go`, `nfqueue_stub.go`).
  - `internal/antivirus/`: `ClamAVClient` (`zPING` / `zINSTREAM` over TCP or Unix socket, size limit, timeout, `fail_open`/`fail_closed`) + `CAManager` (optional ECDSA P-256 Root CA, leaf cert minting, SSL bypass domain matching).
  - `internal/proxy/`: Transparent HTTP/HTTPS (optional MITM via `CAManager`) scanning proxy with `SO_ORIGINAL_DST` on Linux (`original_dst_linux.go`, `original_dst_stub.go`), `ExemptGroups` & `SSLBypassDomains` bypass, and HTML threat block page.
  - **Stage 7 Subsystems (Definitions, Routing & Firewall 2.0)**:
  - `internal/config/schema.go`: `IPGroups` (CIDR/IP/range), hierarchical `URLGroups` with wildcards, `TimeIntervals`, `Services`, `SSLCertificates`, `Routing.StaticRoutes`, and multi-target `FirewallRule` (`FIREWALL` / `input` target, `@ipgroup:<id>`, `TimeIntervalID`).
  - `internal/security/certs_store.go`: Custom SSL certificate store (`<dataDir>/certs/custom`, PEM upload + ECDSA P-256 self-signed generation).
  - `internal/firewall/simulator.go`: `SimulatePacket` top-down firewall rule tester (`POST /api/v1/firewall/test`) + `Driver.ApplyRoutes`, `ListActiveRoutes`, `GetRuleCounters`.
- **Planned v2.0 Subsystems (Stages 8–12)**:
  - **Stage 8 — VLESS-Reality, Mihomo Smart Routing & WireGuard (`internal/mihomo/`)**: Managed `mihomo` daemon in `nftables` `TPROXY` + Real-IP Sniffer mode (`:17893`, `routing-mark: 0x29a` loop-prevention), VLESS-Reality Inbound (`x25519` keys, per-user UUIDs, `vless://` + QR), WireGuard tunnels, and multi-gateway policy routing (`WAN1`/`WAN2`/`VLESS`/`DIRECT`).
  - **Stage 9 — DHCP, DNS (`dnsmasq`) & Active Multi-WAN (`internal/netservices/`)**: Managed `dnsmasq` for DHCPv4 pools/reservations, DNS cache + flush, local Hosts, conditional domain forwarding, `nftset=` domain sets, and active Multi-WAN probe/failover daemon.
  - **Stage 10 — Content Filtering & Reverse/Explicit Proxy (`internal/proxy/`)**: Ordered Kerio-style Web/Content Filter rules (URL Groups, wildcards, L7 apps, MIME/file categories) + SNI-aware Reverse Proxy (`:80`/`:443`) + optional explicit HTTP/CONNECT proxy (`:3128`).
  - **Stage 11 — IPS Threat Feeds, MAC/GeoIP/ConnLimits & ClamAV Status (`internal/ips/`)**: Auto-updating 5 threat feeds (`Feodo`, `DShield`, `Compromised`, `Spamhaus DROP`, `Tor`), 3-tier TCP/DPI anomaly rules, per-interface MAC filter (linked with DHCP), per-host connection limits, GeoIP country filter, and `ClamAV` `VERSION` status.
  - **Stage 12 — QoS (`tc` HTB + `fq_codel`), Traffic Accounting & Linux Deploy v2 (`internal/qos/`, `internal/accounting/`)**: `tc` HTB + `fq_codel` shaping via `nftables` marks, per-user/host traffic accounting with `QuotaGB` enforcement, and updated `deploy/install.sh` + `deploy/verify-linux.sh`.
- **Quality Gate**: `sonar-project.properties` + `.github/workflows/sonar.yml` for SonarQube Cloud (`greatxof_gatecontrol`).
- **Embedded Web UI (`web/`)**:
  - React 18 + TypeScript + Vite + Tailwind CSS + Lucide icons, embedded into the Go binary via `web/embed.go` (`//go:embed dist`).

## 2. Tech Stack & Build / Test Commands
- **Backend**: Go `1.23`, `golang.org/x/crypto` (bcrypt), `gopkg.in/yaml.v3`.
- **Frontend**: Node.js + npm, React 18, TypeScript 5.7, Vite 6, Tailwind CSS 3.4.
- **Commands** (on Windows, use `-ExecutionPolicy Bypass` if scripts are restricted):
  - Run all Go unit tests:
    `powershell -ExecutionPolicy Bypass -File .\build.ps1 test`
    (or `go test -v ./...`)
  - Build Web UI + Windows binary (`bin\gatecontrold.exe`):
    `powershell -ExecutionPolicy Bypass -File .\build.ps1 build`
  - Cross-compile Linux `amd64` binary (`bin\gatecontrold-linux-amd64`, `CGO_ENABLED=0`):
    `powershell -ExecutionPolicy Bypass -File .\build.ps1 build-linux`
  - Run Go vet, coverage (`coverage.out`), frontend typecheck, and SonarQube Quality Gate:
    `powershell -ExecutionPolicy Bypass -File .\build.ps1 quality`
  - Run local dev server in mock mode (`http://127.0.0.1:27520/admin`):
    `powershell -ExecutionPolicy Bypass -File .\build.ps1 dev`

## 3. Critical Invariants
1. **Safe-Apply 60s Transaction**: Network/firewall changes go through `ApplyPending(cfg, 60s)` -> `ConfirmCommit()`. If unconfirmed within 60 seconds, `Rollback()` automatically restores the previous config and re-applies `nftables`.
2. **Secret Preservation**: `AdminPasswordHash`, `AdminTOTPSecret`, `User.PasswordHash`, and all future VPN/proxy/certificate private keys (`VLESSRealityPrivateKey`, `MihomoControllerSecret`, `WireGuardPrivateKey`) use `json:"-"` and must never be overwritten with empty strings when `ApplyPending` receives JSON from the Web UI.
3. **Mihomo TPROXY Loop Prevention**: `mihomo` outbound sockets must carry `routing-mark: 0x29a` (`666`) so `nftables` `mangle_prerouting` immediately returns them without re-intercepting into `:17893`.
4. **WAN Perimeter & Zero-Fingerprint Ports**:
   - Default Admin port is `:27520`; Captive Portal port is `:17510`.
   - Management ports must be in `[1024, 65535]`, must **not** contain `"443"`, and must **not** match `4080`, `4081`, `8006`, `8080`, `10000`.
   - `input` chain defaults to `policy drop` (Stealth WAN); Admin UI is isolated from WAN unless explicitly whitelisted.
4. **Cross-Platform Compatibility**: Shared packages (`config`, `firewall`, `security`, `appcontrol`, `antivirus`, `portal`, `api`) must compile cleanly on both `windows/amd64` and `linux/amd64` (`CGO_ENABLED=0`) without OS-specific syscall leaks. Every `SystemDriver` feature must have both `MockDriver` and `LinuxDriver` implementations.
5. **SSL Inspection & ClamAV Safety**:
   - `SSLInspectionEnabled` is **`false` by default** and must only be enabled explicitly by an administrator after deploying the local Root CA.
   - `ClamAVClient` must enforce `ClamAVMaxFileSizeMB`, `ClamAVTimeoutSec`, and `ClamAVFailPolicy` (`fail_open` by default).

## 4. Development Standards
- Write unit tests (`*_test.go`) for every new backend package or compiler/validation rule.
- Keep `web/src/types.ts`, `web/src/api.ts`, and Go JSON tags synchronized.
- **Mandatory SonarQube Quality Gate**: On every development stage before completion, generate Go/frontend coverage reports (`coverage.out` / `lcov`), run `build.ps1 quality` / SonarQube static analysis (or validate code against SonarQube Security, Reliability/Bugs, and Maintainability/Code Smells rules), fix all detected issues, and achieve **Quality Gate `PASSED`**.
- Run `go test ./...`, `build.ps1 quality`, `build.ps1 build`, and `build.ps1 build-linux` before considering a stage complete.
