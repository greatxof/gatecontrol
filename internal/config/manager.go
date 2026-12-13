package config

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
	"gopkg.in/yaml.v3"
)

const maxRevisions = 20

type ApplyFunc func(cfg *Config) error

type TransactionState struct {
	Pending     bool      `json:"pending"`
	ExpiresAt   time.Time `json:"expiresAt,omitempty"`
	SecondsLeft int       `json:"secondsLeft"`
}

type Manager struct {
	mu           sync.RWMutex
	configPath   string
	revisionsDir string
	current      *Config

	pending      bool
	previous     *Config
	expiresAt    time.Time
	rollbackTick *time.Timer
	applyFn      ApplyFunc
	onEvent      func(action, severity, message string)
}

// SetEventSink registers a callback invoked (outside internal locks) for Safe-Apply and Rollback events.
func (m *Manager) SetEventSink(fn func(action, severity, message string)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onEvent = fn
}

func NewManager(dataDir string, applyFn ApplyFunc) (*Manager, error) {
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return nil, err
	}
	revDir := filepath.Join(dataDir, "revisions")
	if err := os.MkdirAll(revDir, 0o750); err != nil {
		return nil, err
	}
	cfgPath := filepath.Join(dataDir, "config.yaml")

	m := &Manager{
		configPath:   cfgPath,
		revisionsDir: revDir,
		applyFn:      applyFn,
	}

	if data, err := os.ReadFile(cfgPath); err == nil {
		var loaded Config
		if err := yaml.Unmarshal(data, &loaded); err != nil {
			return nil, fmt.Errorf("parse %s: %w", cfgPath, err)
		}
		if err := loaded.Validate(); err != nil {
			return nil, fmt.Errorf("validate %s: %w", cfgPath, err)
		}
		m.current = &loaded
	} else {
		m.current = DefaultConfig()
		if err := m.saveLocked(m.current); err != nil {
			return nil, err
		}
	}

	return m, nil
}

func (m *Manager) Get() *Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.current.Clone()
}

// UpdateSystemAuth updates password hash / TOTP settings immediately without triggering 60s network rollback.
func (m *Manager) UpdateSystemAuth(fn func(sys *SystemConfig)) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	next := m.current.Clone()
	fn(&next.System)
	if err := next.Validate(); err != nil {
		return err
	}
	if err := m.saveLocked(next); err != nil {
		return err
	}
	m.current = next
	return nil
}

// MarkSetupCompleted persists SetupCompleted = true without mutating network interfaces or starting a 60s rollback timer.
func (m *Manager) MarkSetupCompleted() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	next := m.current.Clone()
	next.SetupCompleted = true
	if err := next.Validate(); err != nil {
		return err
	}
	if err := m.saveLocked(next); err != nil {
		return err
	}
	m.current = next
	return nil
}

// UpdateImmediate mutates, validates, applies, and persists non-network-breaking config changes
// (such as users and groups CRUD) without starting the 60s network rollback timer.
func (m *Manager) UpdateImmediate(fn func(cfg *Config) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	next := m.current.Clone()
	if err := fn(next); err != nil {
		return err
	}
	if err := next.Validate(); err != nil {
		return err
	}
	if m.applyFn != nil {
		if err := m.applyFn(next); err != nil {
			return fmt.Errorf("apply failed: %w", err)
		}
	}
	if err := m.saveLocked(next); err != nil {
		return err
	}
	m.current = next
	return nil
}

func (m *Manager) TransactionState() TransactionState {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.pending {
		return TransactionState{Pending: false, SecondsLeft: 0}
	}
	rem := int(time.Until(m.expiresAt).Seconds())
	if rem < 0 {
		rem = 0
	}
	return TransactionState{
		Pending:     true,
		ExpiresAt:   m.expiresAt,
		SecondsLeft: rem,
	}
}

// ApplyPending validates newCfg, applies it via applyFn, and starts a rollback timer.
// If ConfirmCommit is not called within timeout, the previous config is automatically restored.
func (m *Manager) ApplyPending(newCfg *Config, timeout time.Duration) error {
	if err := newCfg.Validate(); err != nil {
		return err
	}
	if timeout <= 0 {
		timeout = 60 * time.Second
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.rollbackTick != nil {
		m.rollbackTick.Stop()
		m.rollbackTick = nil
	}

	// Preserve secret fields if omitted in API payload
	if newCfg.System.AdminPasswordHash == "" {
		newCfg.System.AdminPasswordHash = m.current.System.AdminPasswordHash
	}
	if newCfg.System.AdminTOTPSecret == "" {
		newCfg.System.AdminTOTPSecret = m.current.System.AdminTOTPSecret
	}

	// Preserve existing User.PasswordHash when omitted by JSON serialization
	byID := make(map[string]string, len(m.current.Users))
	byUsername := make(map[string]string, len(m.current.Users))
	for _, u := range m.current.Users {
		if u.PasswordHash != "" {
			if u.ID != "" {
				byID[u.ID] = u.PasswordHash
			}
			if u.Username != "" {
				byUsername[u.Username] = u.PasswordHash
			}
		}
	}
	for i := range newCfg.Users {
		if newCfg.Users[i].PasswordHash == "" {
			if h, ok := byID[newCfg.Users[i].ID]; ok {
				newCfg.Users[i].PasswordHash = h
			} else if h, ok := byUsername[newCfg.Users[i].Username]; ok {
				newCfg.Users[i].PasswordHash = h
			}
		}
		newCfg.Users[i].HasPassword = newCfg.Users[i].PasswordHash != ""
	}
	preserveVPNSecrets(newCfg, m.current)

	prev := m.current.Clone()
	if m.applyFn != nil {
		if err := m.applyFn(newCfg); err != nil {
			// Immediately restore previous state if applyFn failed
			_ = m.applyFn(prev)
			cb := m.onEvent
			m.mu.Unlock()
			if cb != nil {
				cb("apply_failed", "error", "Safe-Apply failed and reverted: "+err.Error())
			}
			m.mu.Lock()
			return fmt.Errorf("apply failed: %w", err)
		}
	}

	m.previous = prev
	m.current = newCfg.Clone()
	m.pending = true
	m.expiresAt = time.Now().Add(timeout)
	m.rollbackTick = time.AfterFunc(timeout, func() {
		_ = m.rollback("Safe-Apply timeout expired; configuration automatically rolled back")
	})
	cb := m.onEvent
	m.mu.Unlock()
	if cb != nil {
		cb("apply_pending", "warn", fmt.Sprintf("Safe-Apply started (%ds confirmation window)", int(timeout.Seconds())))
	}
	m.mu.Lock()
	return nil
}

// ConfirmCommit finalizes the pending configuration and persists a new revision.
func (m *Manager) ConfirmCommit() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.pending {
		return nil
	}
	if m.rollbackTick != nil {
		m.rollbackTick.Stop()
		m.rollbackTick = nil
	}
	if err := m.saveLocked(m.current); err != nil {
		return err
	}
	m.pending = false
	m.previous = nil
	cb := m.onEvent
	m.mu.Unlock()
	if cb != nil {
		cb("commit", "info", "Safe-Apply configuration confirmed and persisted")
	}
	m.mu.Lock()
	return nil
}

// Rollback immediately restores the previous configuration and re-applies it.
func (m *Manager) Rollback() error {
	return m.rollback("Safe-Apply configuration manually rolled back")
}

func (m *Manager) rollback(reason string) error {
	m.mu.Lock()
	if !m.pending || m.previous == nil {
		m.mu.Unlock()
		return nil
	}
	if m.rollbackTick != nil {
		m.rollbackTick.Stop()
		m.rollbackTick = nil
	}
	prev := m.previous
	m.current = prev
	m.pending = false
	m.previous = nil
	cb := m.onEvent
	var applyErr error
	if m.applyFn != nil {
		applyErr = m.applyFn(prev)
	}
	m.mu.Unlock()
	if cb != nil {
		if applyErr != nil {
			cb("rollback_failed", "error", reason+": "+applyErr.Error())
		} else {
			cb("rollback", "warn", reason)
		}
	}
	return applyErr
}

func (m *Manager) ExportYAML() ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return yaml.Marshal(m.current)
}

func (m *Manager) ImportYAML(data []byte) (*Config, error) {
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("invalid YAML: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validation error: %w", err)
	}
	return &cfg, nil
}

func (m *Manager) saveLocked(cfg *Config) error {
	raw, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	tmpPath := m.configPath + ".tmp"
	if err := os.WriteFile(tmpPath, raw, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, m.configPath); err != nil {
		return err
	}
	revName := fmt.Sprintf("rev-%s.yaml", time.Now().Format("20060102-150405.000"))
	_ = os.WriteFile(filepath.Join(m.revisionsDir, revName), raw, 0o600)
	m.pruneRevisionsLocked()
	return nil
}

func preserveVPNSecrets(newCfg, curCfg *Config) {
	if newCfg == nil || curCfg == nil {
		return
	}
	if newCfg.VPN.SmartRouting.ControllerSecret == "" {
		newCfg.VPN.SmartRouting.ControllerSecret = curCfg.VPN.SmartRouting.ControllerSecret
	}
	if newCfg.VPN.VLESSInbound.PrivateKey == "" {
		newCfg.VPN.VLESSInbound.PrivateKey = curCfg.VPN.VLESSInbound.PrivateKey
		if newCfg.VPN.VLESSInbound.PublicKey == "" {
			newCfg.VPN.VLESSInbound.PublicKey = curCfg.VPN.VLESSInbound.PublicKey
		}
	}
	newCfg.VPN.VLESSInbound.HasPrivateKey = newCfg.VPN.VLESSInbound.PrivateKey != ""

	curIfacesByID := make(map[string]WireGuardInterface, len(curCfg.VPN.WireGuard.Interfaces))
	curIfacesByName := make(map[string]WireGuardInterface, len(curCfg.VPN.WireGuard.Interfaces))
	for _, w := range curCfg.VPN.WireGuard.Interfaces {
		if w.ID != "" {
			curIfacesByID[w.ID] = w
		}
		if w.Name != "" {
			curIfacesByName[w.Name] = w
		}
	}

	for i := range newCfg.VPN.WireGuard.Interfaces {
		nw := &newCfg.VPN.WireGuard.Interfaces[i]
		cw, ok := curIfacesByID[nw.ID]
		if !ok {
			cw, ok = curIfacesByName[nw.Name]
		}
		if ok && nw.PrivateKey == "" {
			nw.PrivateKey = cw.PrivateKey
		}
		nw.HasPrivateKey = nw.PrivateKey != ""

		if !ok {
			for j := range nw.Peers {
				nw.Peers[j].HasPrivateKey = nw.Peers[j].PrivateKey != ""
				nw.Peers[j].HasPresharedKey = nw.Peers[j].PresharedKey != ""
			}
			continue
		}

		curPeersByID := make(map[string]WireGuardPeer, len(cw.Peers))
		curPeersByPub := make(map[string]WireGuardPeer, len(cw.Peers))
		for _, p := range cw.Peers {
			if p.ID != "" {
				curPeersByID[p.ID] = p
			}
			if p.PublicKey != "" {
				curPeersByPub[p.PublicKey] = p
			}
		}
		for j := range nw.Peers {
			np := &nw.Peers[j]
			cp, pOk := curPeersByID[np.ID]
			if !pOk {
				cp, pOk = curPeersByPub[np.PublicKey]
			}
			if pOk {
				if np.PrivateKey == "" {
					np.PrivateKey = cp.PrivateKey
				}
				if np.PresharedKey == "" {
					np.PresharedKey = cp.PresharedKey
				}
			}
			np.HasPrivateKey = np.PrivateKey != ""
			np.HasPresharedKey = np.PresharedKey != ""
		}
	}
}

func (m *Manager) pruneRevisionsLocked() {
	entries, err := os.ReadDir(m.revisionsDir)
	if err != nil || len(entries) <= maxRevisions {
		return
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for i := 0; i < len(names)-maxRevisions; i++ {
		_ = os.Remove(filepath.Join(m.revisionsDir, names[i]))
	}
}

// InitApplianceConfig initializes a clean 2-interface virtual appliance config.yaml
// (eth0 WAN DHCP + eth1 LAN 192.168.100.1/24) in dataDir.
func InitApplianceConfig(dataDir string) error {
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return err
	}
	revDir := filepath.Join(dataDir, "revisions")
	if err := os.MkdirAll(revDir, 0o750); err != nil {
		return err
	}

	cfg := DefaultConfig()
	cfg.Interfaces = []InterfaceConfig{
		{
			ID:      "if_wan1",
			Name:    "eth0",
			Role:    "wan",
			Mode:    "dhcp",
			MTU:     1500,
			Weight:  100,
			Enabled: true,
			Comment: "Primary WAN (DHCP)",
		},
		{
			ID:      "if_lan",
			Name:    "eth1",
			Role:    "lan",
			Mode:    "static",
			Address: "192.168.100.1/24",
			MTU:     1500,
			Enabled: true,
			Comment: "Corporate LAN",
		},
	}
	cfg.MultiWAN.Enabled = false
	if len(cfg.DHCP.Pools) > 0 {
		cfg.DHCP.Pools[0].Interface = "eth1"
		cfg.DHCP.Pools[0].RangeStart = "192.168.100.100"
		cfg.DHCP.Pools[0].RangeEnd = "192.168.100.220"
		cfg.DHCP.Pools[0].Gateway = "192.168.100.1"
		cfg.DHCP.Pools[0].DNSServers = []string{"192.168.100.1"}
	}
	if len(cfg.DNS.Hosts) > 0 {
		cfg.DNS.Hosts[0].IP = "192.168.100.1"
	}
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("validate appliance config: %w", err)
	}

	m := &Manager{
		configPath:   filepath.Join(dataDir, "config.yaml"),
		revisionsDir: revDir,
		current:      cfg,
	}
	return m.saveLocked(cfg)
}

// ResetAdminAuth restores the default administrator password and disables 2FA (TOTP).
func (m *Manager) ResetAdminAuth() error {
	hash, err := bcrypt.GenerateFromPassword([]byte(DefaultAdminPasswordPlain), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("hash default admin password: %w", err)
	}
	return m.UpdateSystemAuth(func(sys *SystemConfig) {
		sys.AdminPasswordHash = string(hash)
		sys.AdminTOTPSecret = ""
		sys.AdminTOTPEnabled = false
		sys.DefaultPassword = true
	})
}

// SetLANAddress updates the primary LAN interface static IPv4 CIDR and associated DHCP gateway/DNS.
func (m *Manager) SetLANAddress(cidr string) error {
	trimmed := strings.TrimSpace(cidr)
	ip, _, err := net.ParseCIDR(trimmed)
	if err != nil || ip == nil || ip.To4() == nil {
		return fmt.Errorf("invalid IPv4 CIDR %q (expected e.g. 192.168.100.1/24)", cidr)
	}
	ipv4Str := ip.To4().String()

	m.mu.Lock()
	defer m.mu.Unlock()
	next := m.current.Clone()
	lanIface := ""
	for i := range next.Interfaces {
		if next.Interfaces[i].Role == "lan" {
			next.Interfaces[i].Mode = "static"
			next.Interfaces[i].Address = trimmed
			next.Interfaces[i].Enabled = true
			lanIface = next.Interfaces[i].Name
			break
		}
	}
	if lanIface == "" {
		return fmt.Errorf("no interface with role 'lan' found in config")
	}
	for i := range next.DHCP.Pools {
		if next.DHCP.Pools[i].Interface == lanIface {
			next.DHCP.Pools[i].Gateway = ipv4Str
			next.DHCP.Pools[i].DNSServers = []string{ipv4Str}
		}
	}
	if err := next.Validate(); err != nil {
		return err
	}
	if err := m.saveLocked(next); err != nil {
		return err
	}
	m.current = next
	return nil
}
