package metaratelimit

import (
	"os"
	"testing"
	"time"
)

// trackerWithStore builds a small tracker whose maxEntries is full of active
// lockouts, backed by a persistent ban store.
func lockedTracker(t *testing.T, store *BanStore) *Tracker {
	t.Helper()
	tr := New(Config{
		Thresholds:        []Threshold{{Failures: 5, Lockout: time.Hour}},
		Window:            time.Hour,
		MaxEntries:        3,
		BanStore:          store,
		FailClosedLockout: time.Minute,
	})
	for _, k := range []string{"a", "b", "c"} {
		for i := 0; i < 5; i++ {
			tr.RecordFailure("ip", k)
		}
	}
	return tr
}

func TestFailClosedPersistsBan(t *testing.T) {
	store := newTestStore(t)
	tr := lockedTracker(t, store)

	if lock := tr.RecordFailure("ip", "1.2.3.4"); lock == 0 {
		t.Fatal("expected fail-closed lockout")
	}
	if err := store.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	bans := store.ActiveBans(time.Now())
	found := false
	for _, b := range bans {
		if b.Source == "1.2.3.4" && b.Reason == "ip" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected persisted ban for 1.2.3.4, got %+v", bans)
	}
}

func TestFailClosedRestoredAfterRestart(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenBanStore(dir)
	if err != nil {
		t.Fatalf("OpenBanStore: %v", err)
	}
	tr := lockedTracker(t, store)
	if lock := tr.RecordFailure("ip", "5.6.7.8"); lock == 0 {
		t.Fatal("expected fail-closed lockout")
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Simulate restart: reopen the store and build a fresh tracker.
	store2, err := OpenBanStore(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer store2.Close()
	tr2 := New(Config{
		Thresholds:        []Threshold{{Failures: 5, Lockout: time.Hour}},
		Window:            time.Hour,
		MaxEntries:        3,
		BanStore:          store2,
		FailClosedLockout: time.Minute,
	})
	if rem := tr2.LockRemaining("ip", "5.6.7.8"); rem <= 0 {
		t.Fatalf("expected restored ban to be enforced, got remaining %v", rem)
	}
}

func TestPersistedBanNotShortenedByRetry(t *testing.T) {
	dir := t.TempDir()
	store, _ := OpenBanStore(dir)
	defer store.Close()
	tr := lockedTracker(t, store)
	_ = tr.RecordFailure("ip", "9.9.9.9")
	_ = store.Flush()

	// A retry while the restored ban is active must not clear it.
	if lock := tr.RecordFailure("ip", "9.9.9.9"); lock == 0 {
		t.Fatal("retry must not clear an active persisted ban")
	}
	if rem := tr.LockRemaining("ip", "9.9.9.9"); rem <= 0 {
		t.Fatal("persisted ban must remain active after retry")
	}
}

func TestAdminRecoveryClearsPersistedBan(t *testing.T) {
	dir := t.TempDir()
	store, _ := OpenBanStore(dir)
	defer store.Close()
	tr := lockedTracker(t, store)
	_ = tr.RecordFailure("ip", "10.0.0.1")
	_ = store.Flush()

	if _, err := store.AdminClearAll("integration-test-recovery"); err != nil {
		t.Fatalf("AdminClearAll: %v", err)
	}

	store2, _ := OpenBanStore(dir)
	defer store2.Close()
	tr2 := New(Config{
		Thresholds:        []Threshold{{Failures: 5, Lockout: time.Hour}},
		Window:            time.Hour,
		MaxEntries:        3,
		BanStore:          store2,
		FailClosedLockout: time.Minute,
	})
	if rem := tr2.LockRemaining("ip", "10.0.0.1"); rem != 0 {
		t.Fatalf("admin recovery must clear the ban, got remaining %v", rem)
	}
}

func TestPersistenceFailureFallsBackInMemory(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenBanStore(dir)
	if err != nil {
		t.Fatalf("OpenBanStore: %v", err)
	}
	tr := lockedTracker(t, store)

	// Break the store's backing directory so persistence fails.
	if err := os.RemoveAll(dir); err != nil {
		t.Fatalf("removeAll: %v", err)
	}
	lock := tr.RecordFailure("ip", "11.11.11.11")
	if lock == 0 {
		t.Fatal("in-memory fail-closed must still block even if persistence fails")
	}
	// Persistence errors surface on flush (writes are coalesced).
	_ = store.Flush()
	if err := tr.BanStoreError(); err == nil {
		t.Fatal("persistence failure must be surfaced via BanStoreError")
	}
	_ = store.Close()
}
