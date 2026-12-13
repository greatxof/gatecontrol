package security

import (
	"fmt"
	"strings"
	"time"
)

type AuditInput struct {
	AdminPort          int
	PortalPort         int
	AllowAdminOnWAN    bool
	AdminWANWhitelist  []string
	SSHEnabled         bool
	DefaultPassword    bool
	AdminTOTPEnabled   bool
	StealthWAN         bool
	BlockWANPing       bool
	PortScanTrap       bool
	BogonFilter        bool
	ThreatFeedsEnabled bool
	DangerousDNATPorts []string // e.g. ["3389 (RDP -> any)", "22 (SSH -> any)"]
	ActiveBannedCount  int
}

type AuditCheck struct {
	ID        string `json:"id"`
	Severity  string `json:"severity"` // critical | high | medium | low | pass
	Passed    bool   `json:"passed"`
	TitleRU   string `json:"titleRu"`
	TitleEN   string `json:"titleEn"`
	DetailRU  string `json:"detailRu"`
	DetailEN  string `json:"detailEn"`
	FixHintRU string `json:"fixHintRu"`
	FixHintEN string `json:"fixHintEn"`
}

type AuditReport struct {
	Score             int          `json:"score"`
	Grade             string       `json:"grade"`
	Timestamp         time.Time    `json:"timestamp"`
	ActiveBannedCount int          `json:"activeBannedCount"`
	Checks            []AuditCheck `json:"checks"`
}

// RunAudit evaluates the gateway's external exposure and hardening posture.
func RunAudit(in AuditInput) AuditReport {
	score := 100
	checks := make([]AuditCheck, 0, 10)

	// 1. Zero-fingerprint admin port (no 443, no 4080/4081)
	if err := ValidateManagementPort(in.AdminPort); err != nil {
		score -= 15
		checks = append(checks, AuditCheck{
			ID:        "port_fingerprint",
			Severity:  "high",
			Passed:    false,
			TitleRU:   "Узнаваемый или запрещённый порт админки",
			TitleEN:   "Fingerprinted or forbidden admin port",
			DetailRU:  fmt.Sprintf("Порт %d (%v) легко обнаруживается сканерами.", in.AdminPort, err),
			DetailEN:  fmt.Sprintf("Port %d (%v) is easily fingerprinted by scanners.", in.AdminPort, err),
			FixHintRU: "Смените порт управления в разделе «Система» (без цифр 443).",
			FixHintEN: "Change management port in System settings (no '443' digits).",
		})
	} else {
		checks = append(checks, AuditCheck{
			ID:       "port_fingerprint",
			Severity: "pass",
			Passed:   true,
			TitleRU:  "Нестандартный порт админки (Zero-Fingerprint)",
			TitleEN:  "Non-standard admin port (Zero-Fingerprint)",
			DetailRU: fmt.Sprintf("Порт :%d не содержит '443' и не совпадает с портами Kerio.", in.AdminPort),
			DetailEN: fmt.Sprintf("Port :%d avoids '443' and known Kerio ports.", in.AdminPort),
		})
	}

	// 2. Admin isolation from WAN
	if in.AllowAdminOnWAN && len(in.AdminWANWhitelist) == 0 {
		score -= 25
		checks = append(checks, AuditCheck{
			ID:        "admin_wan",
			Severity:  "critical",
			Passed:    false,
			TitleRU:   "Веб-админка открыта на весь интернет (WAN)",
			TitleEN:   "Web Admin exposed to entire WAN",
			DetailRU:  "Управление открыто с WAN без белого списка IP-адресов.",
			DetailEN:  "Management interface is open on WAN without an IP whitelist.",
			FixHintRU: "Отключите доступ с WAN или задайте строгий белый список доверенных IP.",
			FixHintEN: "Disable WAN admin access or configure a strict IP whitelist.",
		})
	} else if in.AllowAdminOnWAN {
		score -= 5
		checks = append(checks, AuditCheck{
			ID:        "admin_wan",
			Severity:  "low",
			Passed:    true,
			TitleRU:   "Админка на WAN ограничена белым списком",
			TitleEN:   "WAN Admin restricted by whitelist",
			DetailRU:  fmt.Sprintf("Доступ с WAN разрешён только для: %s", strings.Join(in.AdminWANWhitelist, ", ")),
			DetailEN:  fmt.Sprintf("WAN access restricted to: %s", strings.Join(in.AdminWANWhitelist, ", ")),
			FixHintRU: "Рекомендуется подключаться через VPN вместо прямого доступа с WAN.",
			FixHintEN: "Prefer VPN access over direct WAN management.",
		})
	} else {
		checks = append(checks, AuditCheck{
			ID:       "admin_wan",
			Severity: "pass",
			Passed:   true,
			TitleRU:  "Управление изолировано от WAN",
			TitleEN:  "Management isolated from WAN",
			DetailRU: "Доступ к панели администратора разрешён только из LAN / VPN.",
			DetailEN: "Admin UI is accessible only from LAN / VPN.",
		})
	}

	// 3. Default password check
	if in.DefaultPassword {
		score -= 25
		checks = append(checks, AuditCheck{
			ID:        "default_password",
			Severity:  "critical",
			Passed:    false,
			TitleRU:   "Используется пароль администратора по умолчанию",
			TitleEN:   "Default administrator password in use",
			DetailRU:  "Стартовый пароль не был изменён после развёртывания.",
			DetailEN:  "Initial default password has not been changed.",
			FixHintRU: "Немедленно смените пароль в разделе «Система -> Настройки».",
			FixHintEN: "Change the administrator password immediately in System settings.",
		})
	} else {
		checks = append(checks, AuditCheck{
			ID:       "default_password",
			Severity: "pass",
			Passed:   true,
			TitleRU:  "Пароль администратора изменён",
			TitleEN:  "Custom administrator password set",
			DetailRU: "Пароль по умолчанию заменён.",
			DetailEN: "Default password has been replaced.",
		})
	}

	// 4. 2FA TOTP
	if !in.AdminTOTPEnabled {
		score -= 10
		checks = append(checks, AuditCheck{
			ID:        "totp_2fa",
			Severity:  "medium",
			Passed:    false,
			TitleRU:   "Двухфакторная аутентификация (2FA) отключена",
			TitleEN:   "Two-factor authentication (2FA) disabled",
			DetailRU:  "Вход в админку защищён только паролем.",
			DetailEN:  "Admin login relies on password only.",
			FixHintRU: "Включите 2FA TOTP во вкладке «Защита периметра».",
			FixHintEN: "Enable 2FA TOTP in the Perimeter Security tab.",
		})
	} else {
		checks = append(checks, AuditCheck{
			ID:       "totp_2fa",
			Severity: "pass",
			Passed:   true,
			TitleRU:  "2FA TOTP активен",
			TitleEN:  "2FA TOTP enabled",
			DetailRU: "Вход администратора защищён одноразовыми кодами RFC 6238.",
			DetailEN: "Admin login protected by RFC 6238 one-time codes.",
		})
	}

	// 5. Stealth WAN + Port Scan Trap + Bogon Filter
	if !in.StealthWAN || !in.PortScanTrap {
		score -= 15
		checks = append(checks, AuditCheck{
			ID:        "stealth_trap",
			Severity:  "high",
			Passed:    false,
			TitleRU:   "Ослаблен Stealth-режим или ловушка сканеров портов",
			TitleEN:   "Stealth WAN or Port-Scan Trap disabled",
			DetailRU:  "Шлюз не блокирует автоматически сканеры портов на внешнем интерфейсе.",
			DetailEN:  "Gateway does not automatically ban WAN port scanners.",
			FixHintRU: "Активируйте Stealth WAN и Port-Scan Trap в «Защите периметра».",
			FixHintEN: "Enable Stealth WAN and Port-Scan Trap in Perimeter Security.",
		})
	} else {
		checks = append(checks, AuditCheck{
			ID:       "stealth_trap",
			Severity: "pass",
			Passed:   true,
			TitleRU:  "Stealth WAN и авто-бан сканеров активны",
			TitleEN:  "Stealth WAN & Port-Scan auto-ban active",
			DetailRU: "Закрытые порты тихо отбрасываются (DROP), сканеры банятся в raw prerouting.",
			DetailEN: "Closed ports silently drop traffic; scanners are auto-banned in raw prerouting.",
		})
	}

	if !in.BogonFilter || !in.ThreatFeedsEnabled {
		score -= 10
		checks = append(checks, AuditCheck{
			ID:        "feeds_bogon",
			Severity:  "medium",
			Passed:    false,
			TitleRU:   "Отключена фильтрация Bogon или Threat Feeds",
			TitleEN:   "Bogon filter or Threat Feeds disabled",
			DetailRU:  "Анти-спуфинг и списки известных ботнетов работают не в полном объёме.",
			DetailEN:  "Anti-spoofing or malicious IP feeds are disabled.",
			FixHintRU: "Включите Bogon Filter и Threat Feeds.",
			FixHintEN: "Enable Bogon Filter and Threat Feeds.",
		})
	} else {
		checks = append(checks, AuditCheck{
			ID:       "feeds_bogon",
			Severity: "pass",
			Passed:   true,
			TitleRU:  "Анти-спуфинг Bogon и Threat Feeds активны",
			TitleEN:  "Bogon anti-spoofing & Threat Feeds active",
			DetailRU: "Поддельные локальные подсети и ботнеты отсекаются до conntrack.",
			DetailEN: "Spoofed private subnets and botnets are dropped before conntrack.",
		})
	}

	// 6. SSH check
	if in.SSHEnabled {
		score -= 5
		checks = append(checks, AuditCheck{
			ID:        "ssh_enabled",
			Severity:  "low",
			Passed:    false,
			TitleRU:   "Включён SSH-доступ",
			TitleEN:   "SSH service enabled",
			DetailRU:  "SSH увеличивает поверхность атаки. Для настройки используйте Web UI или консоль tty1.",
			DetailEN:  "SSH increases attack surface. Prefer Web UI or tty1 console.",
			FixHintRU: "Отключите SSH, когда он не нужен для отладки.",
			FixHintEN: "Disable SSH when not needed for diagnostics.",
		})
	} else {
		checks = append(checks, AuditCheck{
			ID:       "ssh_enabled",
			Severity: "pass",
			Passed:   true,
			TitleRU:  "SSH отключён",
			TitleEN:  "SSH disabled",
			DetailRU: "Служба SSH не запущена.",
			DetailEN: "SSH daemon is disabled.",
		})
	}

	// 7. Dangerous DNAT exposures
	if len(in.DangerousDNATPorts) > 0 {
		score -= 15
		checks = append(checks, AuditCheck{
			ID:        "dangerous_dnat",
			Severity:  "high",
			Passed:    false,
			TitleRU:   "Обнаружен опасный проброс портов (DNAT) из WAN",
			TitleEN:   "Risky DNAT port forwarding from WAN detected",
			DetailRU:  "Проброшены чувствительные порты: " + strings.Join(in.DangerousDNATPorts, ", "),
			DetailEN:  "Sensitive ports forwarded: " + strings.Join(in.DangerousDNATPorts, ", "),
			FixHintRU: "Уберите проброс 3389/445/22 с WAN и используйте WireGuard / IPsec VPN.",
			FixHintEN: "Remove 3389/445/22 DNAT and use WireGuard / IPsec VPN instead.",
		})
	} else {
		checks = append(checks, AuditCheck{
			ID:       "dangerous_dnat",
			Severity: "pass",
			Passed:   true,
			TitleRU:  "Опасных пробросов портов (RDP/SMB/SSH) с WAN нет",
			TitleEN:  "No risky WAN DNAT rules (RDP/SMB/SSH)",
			DetailRU: "Критичные внутренние сервисы не выставлены в интернет.",
			DetailEN: "Critical internal services are not exposed to WAN.",
		})
	}

	if score < 0 {
		score = 0
	}
	grade := "A+"
	switch {
	case score < 50:
		grade = "D"
	case score < 70:
		grade = "C"
	case score < 85:
		grade = "B"
	case score < 95:
		grade = "A"
	}

	return AuditReport{
		Score:             score,
		Grade:             grade,
		Timestamp:         time.Now(),
		ActiveBannedCount: in.ActiveBannedCount,
		Checks:            checks,
	}
}
