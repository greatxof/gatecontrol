package vpn

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"gatecontrol/internal/config"
)

// MihomoStatus represents the runtime health and configuration state of the managed mihomo engine.
type MihomoStatus struct {
	Enabled     bool   `json:"enabled"`
	Running     bool   `json:"running"`
	Healthy     bool   `json:"healthy"`
	Mode        string `json:"mode"`      // mock | linux
	ProxyMode   string `json:"proxyMode"` // tproxy | tun
	BinaryPath  string `json:"binaryPath"`
	BinaryFound bool   `json:"binaryFound"`
	PID         int    `json:"pid"`
	ConfigPath  string `json:"configPath"`
	RoutingMark int    `json:"routingMark"`
	TProxyPort  int    `json:"tproxyPort"`
	LastRestart string `json:"lastRestart,omitempty"`
	LastError   string `json:"lastError,omitempty"`
	UptimeSec   int64  `json:"uptimeSec"`
}

// MihomoSupervisor manages the mihomo subprocess on Linux or simulates it in mock mode.
type MihomoSupervisor struct {
	mu             sync.Mutex
	mode           string
	workDir        string
	configPath     string
	binaryPath     string
	controllerAddr string
	enabled        bool
	proxyMode      string
	routingMark    int
	tproxyPort     int
	lastConfigHash string
	lastYAML       string
	running        bool
	binaryFound    bool
	lastError      string
	lastRestart    time.Time
	startedAt      time.Time
	cmd            *exec.Cmd
	lastCfg        *config.Config
}

// NewMihomoSupervisor creates a MihomoSupervisor for the given driver mode ("mock" or "linux").
func NewMihomoSupervisor(mode, workDir string) *MihomoSupervisor {
	return &MihomoSupervisor{
		mode:       mode,
		workDir:    workDir,
		configPath: filepath.Join(workDir, "mihomo.yaml"),
		binaryPath: "mihomo",
	}
}

// Apply compiles mihomo.yaml and starts, reloads, or stops the mihomo daemon accordingly.
func (s *MihomoSupervisor) Apply(cfg *config.Config) error {
	if cfg == nil {
		return fmt.Errorf("nil config")
	}
	yamlStr, err := CompileMihomoConfig(cfg)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := os.MkdirAll(s.workDir, 0o750); err != nil {
		return err
	}
	if err := os.WriteFile(s.configPath, []byte(yamlStr), 0o600); err != nil {
		return err
	}

	sr := applySmartRoutingDefaults(cfg.VPN.SmartRouting)
	active := sr.Enabled || cfg.VPN.VLESSInbound.Enabled
	s.enabled = active
	s.proxyMode = sr.Mode
	s.routingMark = sr.RoutingMark
	s.tproxyPort = sr.TProxyPort
	s.controllerAddr = sr.ControllerAddr
	s.lastYAML = yamlStr
	s.lastCfg = cfg.Clone()
	if sr.BinaryPath != "" {
		s.binaryPath = sr.BinaryPath
	} else {
		s.binaryPath = "mihomo"
	}

	sum := sha256.Sum256([]byte(yamlStr))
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
		s.lastConfigHash = newHash
		s.lastError = ""
		return nil
	}

	// Linux subprocess supervision
	resolved, err := exec.LookPath(s.binaryPath)
	if err != nil {
		s.binaryFound = false
		s.running = false
		s.lastError = "mihomo binary not found in PATH"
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

// Restart forces a restart of the mihomo engine using the latest configuration.
func (s *MihomoSupervisor) Restart() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.enabled {
		return fmt.Errorf("smart routing is disabled")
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
		s.lastError = "mihomo binary not found: " + err.Error()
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

// Stop gracefully shuts down the mihomo process if running.
func (s *MihomoSupervisor) Stop() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopLocked()
	return nil
}

// Status returns the current runtime status of mihomo.
func (s *MihomoSupervisor) Status() MihomoStatus {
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

	healthy := false
	if s.enabled && running {
		if s.mode != "linux" {
			healthy = true
		} else if s.controllerAddr != "" {
			conn, err := net.DialTimeout("tcp", s.controllerAddr, 250*time.Millisecond)
			if err == nil {
				_ = conn.Close()
				healthy = true
			}
		} else {
			healthy = true
		}
	}

	var uptime int64
	if running && !s.startedAt.IsZero() {
		uptime = int64(time.Since(s.startedAt).Seconds())
	}
	var lastRestart string
	if !s.lastRestart.IsZero() {
		lastRestart = s.lastRestart.Format(time.RFC3339)
	}

	return MihomoStatus{
		Enabled:     s.enabled,
		Running:     running,
		Healthy:     healthy,
		Mode:        s.mode,
		ProxyMode:   s.proxyMode,
		BinaryPath:  s.binaryPath,
		BinaryFound: s.binaryFound,
		PID:         pid,
		ConfigPath:  s.configPath,
		RoutingMark: s.routingMark,
		TProxyPort:  s.tproxyPort,
		LastRestart: lastRestart,
		LastError:   s.lastError,
		UptimeSec:   uptime,
	}
}

func (s *MihomoSupervisor) startLinuxLocked(bin string) error {
	cmd := exec.Command(bin, "-d", s.workDir, "-f", s.configPath)
	if err := cmd.Start(); err != nil {
		s.running = false
		return fmt.Errorf("start mihomo: %w", err)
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

func (s *MihomoSupervisor) stopLocked() {
	if s.cmd != nil && s.cmd.Process != nil {
		_ = terminateProcess(s.cmd)
	}
	s.cmd = nil
	s.running = false
}

func (s *MihomoSupervisor) isProcessAliveLocked() bool {
	if s.cmd == nil || s.cmd.Process == nil {
		return false
	}
	if s.cmd.ProcessState != nil && s.cmd.ProcessState.Exited() {
		return false
	}
	return isProcessAlive(s.cmd)
}
