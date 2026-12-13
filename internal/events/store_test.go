package events

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestStoreRingBufferAndQuery(t *testing.T) {
	store, err := NewStore(StoreOptions{Capacity: 5})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()

	base := time.Now().UTC().Add(-10 * time.Minute)
	for i := 0; i < 7; i++ {
		cat := CategoryAppControl
		sev := SeverityBlock
		ip := "192.168.10.20"
		if i%2 == 1 {
			cat = CategoryPortal
			sev = SeverityInfo
			ip = "192.168.10.30"
		}
		store.Record(Event{
			Timestamp: base.Add(time.Duration(i) * time.Minute),
			Type:      cat,
			Severity:  sev,
			Action:    fmt.Sprintf("act_%d", i),
			SrcIP:     ip,
			User:      "alice",
			Target:    "anydesk.com",
			Message:   fmt.Sprintf("event number %d", i),
		})
	}

	all := store.Query(Filter{})
	if len(all) != 5 {
		t.Fatalf("expected 5 events in ring buffer, got %d", len(all))
	}
	// Newest first (IDs 7, 6, 5, 4, 3)
	if all[0].ID != 7 || all[4].ID != 3 {
		t.Fatalf("unexpected ordering/IDs: first=%d last=%d", all[0].ID, all[4].ID)
	}

	// Filter by type & IP
	filtered := store.Query(Filter{Type: "portal", IP: "192.168.10.30"})
	if len(filtered) != 2 {
		t.Fatalf("expected 2 portal events for 192.168.10.30, got %d", len(filtered))
	}

	// Filter by search & severity
	searched := store.Query(Filter{Severity: "block", Search: "NUMBER 6"})
	if len(searched) != 1 || searched[0].ID != 7 {
		t.Fatalf("expected 1 matching event for search, got %+v", searched)
	}

	// Filter by time window
	windowed := store.Query(Filter{
		From: base.Add(3 * time.Minute),
		To:   base.Add(5 * time.Minute),
	})
	if len(windowed) != 3 {
		t.Fatalf("expected 3 events in time window, got %d", len(windowed))
	}

	// Limit clamping
	limited := store.Query(Filter{Limit: 2})
	if len(limited) != 2 {
		t.Fatalf("expected 2 limited events, got %d", len(limited))
	}

	counts := store.Counts()
	if counts["appcontrol"] != 3 || counts["portal"] != 2 {
		t.Fatalf("unexpected counts: %+v", counts)
	}
}

func TestStoreConcurrency(t *testing.T) {
	store, err := NewStore(StoreOptions{Capacity: 100})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				store.Record(Event{
					Type:    CategoryConfig,
					Action:  "apply",
					Message: fmt.Sprintf("w=%d i=%d", worker, i),
				})
				_ = store.Query(Filter{Limit: 10})
			}
		}(g)
	}
	wg.Wait()

	res := store.Query(Filter{Limit: 200})
	if len(res) != 100 {
		t.Fatalf("expected 100 events after concurrent writes, got %d", len(res))
	}
}

func TestStorePersistenceAndRotation(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "events.jsonl")

	store, err := NewStore(StoreOptions{
		Capacity:         50,
		FilePath:         logPath,
		MaxFileSizeBytes: 350,
		MaxBackups:       2,
	})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	for i := 0; i < 15; i++ {
		store.Record(Event{
			Type:     CategoryAntivirus,
			Severity: SeverityBlock,
			Action:   "clamav_block",
			SrcIP:    "192.168.10.55",
			Target:   "malware.example.com",
			Message:  fmt.Sprintf("Blocked EICAR payload iteration %d", i),
		})
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if _, err := os.Stat(logPath + ".1"); err != nil {
		t.Fatalf("expected rotated backup .1 to exist: %v", err)
	}
	if _, err := os.Stat(logPath + ".2"); err != nil {
		t.Fatalf("expected rotated backup .2 to exist: %v", err)
	}

	// Reopen and verify events from current active file load and nextID advances
	reopened, err := NewStore(StoreOptions{
		Capacity:         50,
		FilePath:         logPath,
		MaxFileSizeBytes: 1024 * 1024,
		MaxBackups:       2,
	})
	if err != nil {
		t.Fatalf("reopen NewStore: %v", err)
	}
	defer reopened.Close()

	loaded := reopened.Query(Filter{})
	if len(loaded) == 0 {
		t.Fatalf("expected at least 1 event loaded from active jsonl")
	}
	next := reopened.Record(Event{
		Type:    CategoryBackup,
		Action:  "export",
		Message: "after reopen",
	})
	if next.ID <= loaded[0].ID {
		t.Fatalf("expected nextID %d > %d", next.ID, loaded[0].ID)
	}
}
