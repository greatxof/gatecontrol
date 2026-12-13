package netservices

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"gatecontrol/internal/config"
)

// DnsmasqStatus describes the runtime state of the managed dnsmasq daemon.
type DnsmasqStatus struct {
	Enabled      bool   `json:"enabled"`
	DHCPEnabled  bool   `json:"dhcpEnabled"`
	DNSEnabled   bool   `json:"dnsEnabled"`
	Running      bool   `json:"running"`
	Healthy      bool   `json:"healthy"`
	Mode         string `json:"mode"` // mock | linux
	BinaryPath   string `json:"binaryPath"`
	BinaryFound  bool   `json:"binaryFound"`
	PID          int    `json:"pid"`
	ConfigPath   string `json:"configPath"`
	LeasesPath   string `json:"leasesPath"`
	CacheSize    int    `json:"cacheSize"`
	FlushCount   int    `json:"flushCount"`
	LastFlush    string `json:"lastFlush,omitempty"`
	LastRestart  string `json:"lastRestart,omitempty"`
	LastError    string `json:"lastError,omitempty"`
	UptimeSec    int64  `json:"uptimeSec"`
}

// DnsmasqSupervisor manages the dnsmasq subprocess on Linux or simulates it in mock mode.
type DnsmasqSupervisor struct {
	mu             sync.Mutex
	mode           string
	workDir        string
	configPath     string
	leasesPath     string
	mockLeasesPath string
	binaryPath     string
	enabled        bool
	dhcpEnabled    bool
	dnsEnabled     bool
	cacheSize      int
	lastConfigHash string
	lastConf       string
	running        bool
	binaryFound    bool
	flushCount     int
	lastFlush      time.Time
	lastRestart    time.Time
	startedAt      time.Time
	lastError      string
	cmd            *exec.Cmd
	lastCfg        *config.Config
}

// NewDnsmasqSupervisor creates a new supervisor for the given mode ("mock" or "linux").
func NewDnsmasqSupervisor(mode, workDir string) *DnsmasqSupervisor {
	return &DnsmasqSupervisor{
		mode:           mode,
		workDir:        workDir,
		configPath:     filepath.Join(workDir, "dnsmasq.conf"),
		leasesPath:     filepath.Join(workDir, "dnsmasq.leases"),
		mockLeasesPath: filepath.Join(workDir, "leases.json"),
		binaryPath:     "dnsmasq",
	}
}

// Apply compiles dnsmasq.conf and starts, restarts, or stops dnsmasq accordingly.
func (s *DnsmasqSupervisor) Apply(cfg *config.Config) error {
	if cfg == nil {
		return fmt.Errorf("nil config")
	}
	confStr, err := CompileDnsmasqConfig(cfg, s.leasesPath)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := os.MkdirAll(s.workDir, 0o750); err != nil {
		return err
	}
	if err := os.WriteFile(s.configPath, []byte(confStr), 0o600); err != nil {
		return err
	}

	active := cfg.DHCP.Enabled || cfg.DNS.Enabled
	s.enabled = active
	s.dhcpEnabled = cfg.DHCP.Enabled
	s.dnsEnabled = cfg.DNS.Enabled
	s.cacheSize = cfg.DNS.CacheSize
	if s.cacheSize <= 0 {
		s.cacheSize = 2048
	}
	s.lastConf = confStr
	s.lastCfg = cfg.Clone()

	sum := sha256.Sum256([]byte(confStr))
	newHash := hex.EncodeToString(sum[:])

	if !active {
		s.stopLocked()
		s.lastConfigHash = newHash
		s.lastError = ""
		return nil
	}

	if s.mode != "linux" {
		s.binaryFound = true
		if !s.running || s.lastConfigHash != newHash {
			now := time.Now()
			s.running = true
			s.startedAt = now
			s.lastRestart = now
		}
		s.ensureMockLeasesLocked(cfg)
		s.lastConfigHash = newHash
		s.lastError = ""
		return nil
	}

	resolved, err := exec.LookPath(s.binaryPath)
	if err != nil {
		s.binaryFound = false
		s.running = false
		s.lastError = "dnsmasq binary not found in PATH"
		s.lastConfigHash = newHash
		return nil
	}
	s.binaryFound = true
	if !s.isProcessAliveLocked() || s.lastConfigHash != newHash {
		s.stopLocked()
		if err := s.startLinuxLocked(resolved); err != nil {
			s.lastError = err.Error()
			return nil
		}
	}
	s.lastConfigHash = newHash
	s.lastError = ""
	return nil
}

// ConfigPreview returns the compiled dnsmasq.conf for the given configuration.
func (s *DnsmasqSupervisor) ConfigPreview(cfg *config.Config) (string, error) {
	if cfg == nil {
		s.mu.Lock()
		last := s.lastConf
		s.mu.Unlock()
		return last, nil
	}
	return CompileDnsmasqConfig(cfg, s.leasesPath)
}

// FlushCache clears the DNS cache (SIGHUP on Linux, simulated counter in mock mode).
func (s *DnsmasqSupervisor) FlushCache() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.enabled || !s.dnsEnabled {
		return fmt.Errorf("dns service is disabled")
	}
	if s.mode != "linux" {
		s.flushCount++
		s.lastFlush = time.Now()
		return nil
	}
	if !s.isProcessAliveLocked() {
		return fmt.Errorf("dnsmasq is not running")
	}
	if err := signalReload(s.cmd); err != nil {
		return err
	}
	s.flushCount++
	s.lastFlush = time.Now()
	return nil
}

// Restart forces a restart of the dnsmasq daemon.
func (s *DnsmasqSupervisor) Restart() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.enabled {
		return fmt.Errorf("netservices dhcp/dns are disabled")
	}
	now := time.Now()
	if s.mode != "linux" {
		s.running = true
		s.binaryFound = true
		s.startedAt = now
		s.lastRestart = now
		s.lastError = ""
		return nil
	}
	resolved, err := exec.LookPath(s.binaryPath)
	if err != nil {
		s.binaryFound = false
		s.running = false
		s.lastError = "dnsmasq binary not found: " + err.Error()
		return err
	}
	s.binaryFound = true
	s.stopLocked()
	if err := s.startLinuxLocked(resolved); err != nil {
		s.lastError = err.Error()
		return err
	}
	s.lastError = ""
	return nil
}

// Stop gracefully shuts down dnsmasq if running.
func (s *DnsmasqSupervisor) Stop() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopLocked()
	return nil
}

// ListLeases returns active DHCP leases, enriched with static reservation flags.
func (s *DnsmasqSupervisor) ListLeases() []DHCPLeaseEntry {
	s.mu.Lock()
	defer s.mu.Unlock()

	var reservations []config.DHCPReservation
	if s.lastCfg != nil {
		reservations = s.lastCfg.DHCP.Reservations
	}

	if s.mode == "linux" {
		raw, err := os.ReadFile(s.leasesPath)
		if err != nil {
			return []DHCPLeaseEntry{}
		}
		return MarkStaticLeases(ParseDnsmasqLeases(string(raw)), reservations)
	}

	raw, err := os.ReadFile(s.mockLeasesPath)
	if err != nil {
		return []DHCPLeaseEntry{}
	}
	var entries []DHCPLeaseEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return []DHCPLeaseEntry{}
	}
	return MarkStaticLeases(entries, reservations)
}

// Status returns the current runtime status of dnsmasq.
func (s *DnsmasqSupervisor) Status() DnsmasqStatus {
	s.mu.Lock()
	defer s.mu.Unlock()

	running := s.running
	pid := 0
	if s.mode == "linux" {
		running = s.isProcessAliveLocked()
		s.running = running
		if running && s.cmd != nil && s.cmd.Process != nil {
			pid = s.cmd.Process.Pid
		}
	} else if running {
		pid = os.Getpid()
	}

	var uptime int64
	if running && !s.startedAt.IsZero() {
		uptime = int64(time.Since(s.startedAt).Seconds())
	}
	var lastRestart string
	if !s.lastRestart.IsZero() {
		lastRestart = s.lastRestart.Format(time.RFC3339)
	}
	var lastFlush string
	if !s.lastFlush.IsZero() {
		lastFlush = s.lastFlush.Format(time.RFC3339)
	}

	return DnsmasqStatus{
		Enabled:     s.enabled,
		DHCPEnabled: s.dhcpEnabled,
		DNSEnabled:  s.dnsEnabled,
		Running:     running,
		Healthy:     s.enabled && running,
		Mode:        s.mode,
		BinaryPath:  s.binaryPath,
		BinaryFound: s.binaryFound,
		PID:         pid,
		ConfigPath:  s.configPath,
		LeasesPath:  s.leasesPath,
		CacheSize:   s.cacheSize,
		FlushCount:  s.flushCount,
		LastFlush:   lastFlush,
		LastRestart: lastRestart,
		LastError:   s.lastError,
		UptimeSec:   uptime,
	}
}

func (s *DnsmasqSupervisor) ensureMockLeasesLocked(cfg *config.Config) {
	if _, err := os.Stat(s.mockLeasesPath); err == nil {
		return
	}
	now := time.Now().UTC()
	exp := now.Add(24 * time.Hour)
	leases := []DHCPLeaseEntry{
		{
			ExpiresAt: exp.Unix(),
			Expires:   exp.Format(time.RFC3339),
			MAC:       "00:11:22:33:44:55",
			IP:        "192.168.10.105",
			Hostname:  "workstation-01",
			ClientID:  "01:00:11:22:33:44:55",
		},
		{
			ExpiresAt: exp.Unix(),
			Expires:   exp.Format(time.RFC3339),
			MAC:       "aa:bb:cc:dd:ee:02",
			IP:        "192.168.10.112",
			Hostname:  "laptop-ivan",
		},
	}
	for _, r := range cfg.DHCP.Reservations {
		leases = append(leases, DHCPLeaseEntry{
			ExpiresAt: 0,
			Expires:   "infinite",
			MAC:       r.MAC,
			IP:        r.IP,
			Hostname:  r.Hostname,
			Static:    true,
		})
	}
	if raw, err := json.MarshalIndent(leases, "", "  "); err == nil {
		_ = os.WriteFile(s.mockLeasesPath, raw, 0o640)
	}
}

func (s *DnsmasqSupervisor) startLinuxLocked(bin string) error {
	cmd := exec.Command(bin, "--keep-in-foreground", "--conf-file="+s.configPath)
	if err := cmd.Start(); err != nil {
		s.running = false
		return fmt.Errorf("start dnsmasq: %w", err)
	}
	s.cmd = cmd
	s.running = true
	now := time.Now()
	s.startedAt = now
	s.lastRestart = now
	go func(c *exec.Cmd) {
		_ = c.Wait()
	}(cmd)
	return nil
}

func (s *DnsmasqSupervisor) stopLocked() {
	if s.cmd != nil && s.cmd.Process != nil {
		_ = terminateProcess(s.cmd)
	}
	s.cmd = nil
	s.running = false
}

func (s *DnsmasqSupervisor) isProcessAliveLocked() bool {
	if s.cmd == nil || s.cmd.Process == nil {
		return false
	}
	if s.cmd.ProcessState != nil && s.cmd.ProcessState.Exited() {
		return false
	}
	return isProcessAlive(s.cmd)
}
