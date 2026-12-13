package events

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Category identifies the subsystem that produced an event.
type Category string

const (
	CategoryAppControl Category = "appcontrol"
	CategoryAntivirus  Category = "antivirus"
	CategoryPortal     Category = "portal"
	CategoryConfig     Category = "config"
	CategorySecurity   Category = "security"
	CategoryBackup        Category = "backup"
	CategoryNetwork       Category = "network"
	CategoryContentFilter Category = "content_filter"
	CategoryIPS           Category = "ips"
	CategoryQoS           Category = "qos"
	CategoryAccounting    Category = "accounting"
)

// Severity indicates the importance or enforcement outcome of an event.
type Severity string

const (
	SeverityInfo  Severity = "info"
	SeverityWarn  Severity = "warn"
	SeverityError Severity = "error"
	SeverityBlock Severity = "block"
)

// Event represents a security, audit, or configuration event.
type Event struct {
	ID        uint64            `json:"id"`
	Timestamp time.Time         `json:"timestamp"`
	Type      Category          `json:"type"`
	Severity  Severity          `json:"severity"`
	Action    string            `json:"action"`
	SrcIP     string            `json:"srcIp,omitempty"`
	DstIP     string            `json:"dstIp,omitempty"`
	User      string            `json:"user,omitempty"`
	Target    string            `json:"target,omitempty"`
	Message   string            `json:"message"`
	Details   map[string]string `json:"details,omitempty"`
}

// Filter specifies criteria for querying stored events.
type Filter struct {
	Type     string
	Severity string
	IP       string
	Search   string
	From     time.Time
	To       time.Time
	Limit    int
}

// StoreOptions configures the ring buffer and optional JSONL persistence.
type StoreOptions struct {
	Capacity         int
	FilePath         string
	MaxFileSizeBytes int64
	MaxBackups       int
}

// Store is a thread-safe in-memory ring buffer with optional rotating JSONL persistence.
type Store struct {
	mu               sync.RWMutex
	capacity         int
	ring             []Event
	head             int
	count            int
	nextID           uint64
	filePath         string
	maxFileSizeBytes int64
	maxBackups       int
	file             *os.File
	fileSize         int64
}

// NewStore creates a new Event Store, loading existing JSONL events if FilePath is configured.
func NewStore(opts StoreOptions) (*Store, error) {
	capSize := opts.Capacity
	if capSize <= 0 {
		capSize = 1000
	}
	maxBytes := opts.MaxFileSizeBytes
	if maxBytes <= 0 {
		maxBytes = 5 << 20 // 5 MiB
	}
	maxBackups := opts.MaxBackups
	if maxBackups <= 0 {
		maxBackups = 3
	}

	s := &Store{
		capacity:         capSize,
		ring:             make([]Event, capSize),
		nextID:           1,
		filePath:         opts.FilePath,
		maxFileSizeBytes: maxBytes,
		maxBackups:       maxBackups,
	}

	if s.filePath != "" {
		if err := os.MkdirAll(filepath.Dir(s.filePath), 0o750); err != nil {
			return nil, fmt.Errorf("create events dir: %w", err)
		}
		if err := s.loadExistingLocked(); err != nil {
			return nil, err
		}
		f, err := os.OpenFile(s.filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return nil, fmt.Errorf("open events file: %w", err)
		}
		if info, err := f.Stat(); err == nil {
			s.fileSize = info.Size()
		}
		s.file = f
	}

	return s, nil
}

func (s *Store) loadExistingLocked() error {
	f, err := os.Open(s.filePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read events file: %w", err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	var maxID uint64
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var ev Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			continue
		}
		if ev.ID > maxID {
			maxID = ev.ID
		}
		s.pushRingLocked(ev)
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("scan events file: %w", err)
	}
	if maxID >= s.nextID {
		s.nextID = maxID + 1
	}
	return nil
}

func (s *Store) pushRingLocked(ev Event) {
	s.ring[s.head] = ev
	s.head = (s.head + 1) % s.capacity
	if s.count < s.capacity {
		s.count++
	}
}

// Record adds an event to the ring buffer and persists it to JSONL if configured.
func (s *Store) Record(ev Event) Event {
	s.mu.Lock()
	defer s.mu.Unlock()

	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	} else {
		ev.Timestamp = ev.Timestamp.UTC()
	}
	if ev.Severity == "" {
		ev.Severity = SeverityInfo
	}
	ev.ID = s.nextID
	s.nextID++

	s.pushRingLocked(ev)

	if s.file != nil {
		raw, err := json.Marshal(ev)
		if err == nil {
			raw = append(raw, '\n')
			if n, werr := s.file.Write(raw); werr == nil {
				s.fileSize += int64(n)
				if s.fileSize >= s.maxFileSizeBytes {
					_ = s.rotateLocked()
				}
			}
		}
	}

	return ev
}

func (s *Store) rotateLocked() error {
	if s.file != nil {
		_ = s.file.Close()
		s.file = nil
	}

	oldest := fmt.Sprintf("%s.%d", s.filePath, s.maxBackups)
	_ = os.Remove(oldest)

	for i := s.maxBackups - 1; i >= 1; i-- {
		src := fmt.Sprintf("%s.%d", s.filePath, i)
		dst := fmt.Sprintf("%s.%d", s.filePath, i+1)
		if _, err := os.Stat(src); err == nil {
			_ = os.Remove(dst)
			_ = os.Rename(src, dst)
		}
	}

	dst1 := fmt.Sprintf("%s.1", s.filePath)
	_ = os.Remove(dst1)
	if err := os.Rename(s.filePath, dst1); err != nil && !os.IsNotExist(err) {
		return err
	}

	f, err := os.OpenFile(s.filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	s.file = f
	s.fileSize = 0
	return nil
}

// Query returns matching events in reverse chronological order (newest first).
func (s *Store) Query(f Filter) []Event {
	s.mu.RLock()
	defer s.mu.RUnlock()

	limit := f.Limit
	if limit <= 0 {
		limit = 200
	}
	if limit > 1000 {
		limit = 1000
	}

	types := parseCSVSet(f.Type)
	severities := parseCSVSet(f.Severity)
	ipFilter := strings.TrimSpace(f.IP)
	search := strings.ToLower(strings.TrimSpace(f.Search))

	out := make([]Event, 0, minInt(s.count, limit))
	for i := 0; i < s.count; i++ {
		idx := (s.head - 1 - i + s.capacity) % s.capacity
		ev := s.ring[idx]
		if !matchesFilter(ev, types, severities, ipFilter, search, f.From, f.To) {
			continue
		}
		out = append(out, ev)
		if len(out) >= limit {
			break
		}
	}
	return out
}

// Counts returns the number of events currently in the ring buffer grouped by Category.
func (s *Store) Counts() map[string]int {
	s.mu.RLock()
	defer s.mu.RUnlock()

	counts := make(map[string]int)
	for i := 0; i < s.count; i++ {
		idx := (s.head - 1 - i + s.capacity) % s.capacity
		ev := s.ring[idx]
		counts[string(ev.Type)]++
	}
	return counts
}

// Close flushes and closes the underlying JSONL file if open.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file != nil {
		err := s.file.Close()
		s.file = nil
		return err
	}
	return nil
}

func parseCSVSet(raw string) map[string]bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	set := make(map[string]bool, len(parts))
	for _, p := range parts {
		if trimmed := strings.ToLower(strings.TrimSpace(p)); trimmed != "" {
			set[trimmed] = true
		}
	}
	if len(set) == 0 {
		return nil
	}
	return set
}

func matchesFilter(ev Event, types, severities map[string]bool, ipFilter, search string, from, to time.Time) bool {
	if types != nil && !types[strings.ToLower(string(ev.Type))] {
		return false
	}
	if severities != nil && !severities[strings.ToLower(string(ev.Severity))] {
		return false
	}
	if ipFilter != "" && ev.SrcIP != ipFilter && ev.DstIP != ipFilter {
		return false
	}
	if !from.IsZero() && ev.Timestamp.Before(from) {
		return false
	}
	if !to.IsZero() && ev.Timestamp.After(to) {
		return false
	}
	if search != "" {
		matched := strings.Contains(strings.ToLower(ev.Message), search) ||
			strings.Contains(strings.ToLower(ev.Target), search) ||
			strings.Contains(strings.ToLower(ev.User), search) ||
			strings.Contains(strings.ToLower(ev.Action), search)
		if !matched {
			return false
		}
	}
	return true
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
