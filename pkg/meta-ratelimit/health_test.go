package metaratelimit

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCorruptionMarksRecoveryRequired(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()

	s, err := OpenBanStore(dir)
	if err != nil {
		t.Fatalf("OpenBanStore: %v", err)
	}
	if err := s.RecordBan(testBan("192.0.2.1", now, now.Add(time.Hour))); err != nil {
		t.Fatalf("RecordBan: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Corrupt the payload byte.
	banPath := filepath.Join(dir, banFileName)
	data, _ := os.ReadFile(banPath)
	data[18] ^= 0xFF
	if err := os.WriteFile(banPath, data, 0o600); err != nil {
		t.Fatalf("corrupt write: %v", err)
	}

	s2, err := OpenBanStore(dir)
	if err != nil {
		t.Fatalf("reopen must not fail startup: %v", err)
	}
	defer s2.Close()
	if s2.Health() != BanStoreRecoveryRequired {
		t.Fatalf("expected recovery-required, got %v", s2.Health())
	}
	if blocked, _, _ := s2.LoginGate(time.Now()); !blocked {
		t.Fatal("login gate must block while recovery is required")
	}
}

func TestRecoveryRestoresHealthy(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()

	s, err := OpenBanStore(dir)
	if err != nil {
		t.Fatalf("OpenBanStore: %v", err)
	}
	if err := s.RecordBan(testBan("192.0.2.1", now, now.Add(time.Hour))); err != nil {
		t.Fatalf("RecordBan: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Corrupt the file.
	banPath := filepath.Join(dir, banFileName)
	data, _ := os.ReadFile(banPath)
	data[18] ^= 0xFF
	_ = os.WriteFile(banPath, data, 0o600)

	s2, err := OpenBanStore(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()
	if s2.Health() != BanStoreRecoveryRequired {
		t.Fatalf("expected recovery-required, got %v", s2.Health())
	}

	if err := s2.Recover("test-recovery"); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if s2.Health() != BanStoreHealthy {
		t.Fatalf("expected healthy after recovery, got %v", s2.Health())
	}
	if blocked, _, _ := s2.LoginGate(time.Now()); blocked {
		t.Fatal("login gate must clear after recovery")
	}
	// The recovered store can record and persist a ban again.
	if err := s2.RecordBan(testBan("198.51.100.1", time.Now(), time.Now().Add(time.Hour))); err != nil {
		t.Fatalf("RecordBan after recovery: %v", err)
	}
	if err := s2.Flush(); err != nil {
		t.Fatalf("Flush after recovery: %v", err)
	}
}

func TestFlushFailureDegradesAndBlocksLogin(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenBanStore(dir)
	if err != nil {
		t.Fatalf("OpenBanStore: %v", err)
	}
	defer s.Close()

	if err := s.RecordBan(testBan("192.0.2.1", time.Now(), time.Now().Add(time.Hour))); err != nil {
		t.Fatalf("RecordBan: %v", err)
	}
	// Break the backing directory so the write fails.
	if err := os.RemoveAll(dir); err != nil {
		t.Fatalf("RemoveAll: %v", err)
	}
	if err := s.Flush(); err == nil {
		t.Fatal("expected flush failure")
	}
	if s.Health() != BanStoreDegraded {
		t.Fatalf("expected degraded, got %v", s.Health())
	}
	if blocked, _, reason := s.LoginGate(time.Now()); !blocked {
		t.Fatalf("login gate must block while degraded (reason=%q)", reason)
	}
	if s.LastError() == nil {
		t.Fatal("expected a recorded persistence error")
	}
}

func TestDirectorySyncFailureDegrades(t *testing.T) {
	orig := dirSync
	dirSync = func(string) error { return errors.New("injected dir sync failure") }
	defer func() { dirSync = orig }()

	s := newTestStore(t)
	if err := s.RecordBan(testBan("192.0.2.1", time.Now(), time.Now().Add(time.Hour))); err != nil {
		t.Fatalf("RecordBan: %v", err)
	}
	if err := s.Flush(); err == nil {
		t.Fatal("expected flush error on directory sync failure")
	}
	if s.Health() != BanStoreDegraded {
		t.Fatalf("expected degraded, got %v", s.Health())
	}
	if blocked, _, _ := s.LoginGate(time.Now()); !blocked {
		t.Fatal("login gate must block after directory sync failure")
	}
}

func TestGlobalFailClosedExpiry(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenBanStore(dir)
	if err != nil {
		t.Fatalf("OpenBanStore: %v", err)
	}
	defer s.Close()
	s.SetGlobalFailClosedDuration(time.Minute)

	clock := &testClock{t: time.Now()}
	s.now = clock.now

	if err := s.RecordBan(testBan("192.0.2.1", clock.t, clock.t.Add(time.Hour))); err != nil {
		t.Fatalf("RecordBan: %v", err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatalf("RemoveAll: %v", err)
	}
	if err := s.Flush(); err == nil {
		t.Fatal("expected flush failure")
	}
	if blocked, until, _ := s.LoginGate(clock.t); !blocked || until.IsZero() {
		t.Fatalf("expected blocked with expiry, blocked=%v until=%v", blocked, until)
	}

	// Advance past the fail-closed expiry; the gate must reopen.
	clock.advance(2 * time.Minute)
	if blocked, _, _ := s.LoginGate(clock.t); blocked {
		t.Fatal("global fail-closed must expire")
	}
}

func TestRecordBanFailureSurfacedByTracker(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenBanStore(dir)
	if err != nil {
		t.Fatalf("OpenBanStore: %v", err)
	}
	defer store.Close()

	tr := New(Config{
		Thresholds: []Threshold{{Failures: 5, Lockout: time.Hour}},
		Window:     time.Hour,
		MaxEntries: 3,
		BanStore:   store,
	})
	for _, k := range []string{"a", "b", "c"} {
		for i := 0; i < 5; i++ {
			tr.RecordFailure("ip", k)
		}
	}

	// Make the store dirty, then break storage and flush so it degrades.
	_ = store.RecordBan(testBan("192.0.2.1", time.Now(), time.Now().Add(time.Hour)))
	if err := os.RemoveAll(dir); err != nil {
		t.Fatalf("RemoveAll: %v", err)
	}
	_ = store.Flush()
	if store.Health() != BanStoreDegraded {
		t.Fatalf("expected degraded store, got %v", store.Health())
	}

	// A fail-closed RecordBan on a degraded store must surface an error.
	_ = tr.RecordFailure("ip", "new-source")
	if err := tr.BanStoreError(); err == nil {
		t.Fatal("Tracker must surface a RecordBan persistence error")
	}
}

func TestLoginGateIndependentOfSourceIP(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenBanStore(dir)
	if err != nil {
		t.Fatalf("OpenBanStore: %v", err)
	}
	defer s.Close()

	if err := s.RecordBan(testBan("192.0.2.1", time.Now(), time.Now().Add(time.Hour))); err != nil {
		t.Fatalf("RecordBan: %v", err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatalf("RemoveAll: %v", err)
	}
	if err := s.Flush(); err == nil {
		t.Fatal("expected flush failure")
	}

	// The global gate must block regardless of the request source IP.
	for _, ip := range []string{"198.51.100.9", "203.0.113.7", "10.0.0.5"} {
		if blocked, _, _ := s.LoginGate(time.Now()); !blocked {
			t.Fatalf("login gate must block source %s", ip)
		}
	}
}

func TestRecoverAfterDegradedClearsGate(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenBanStore(dir)
	if err != nil {
		t.Fatalf("OpenBanStore: %v", err)
	}
	defer s.Close()

	if err := s.RecordBan(testBan("192.0.2.1", time.Now(), time.Now().Add(time.Hour))); err != nil {
		t.Fatalf("RecordBan: %v", err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatalf("RemoveAll: %v", err)
	}
	if err := s.Flush(); err == nil {
		t.Fatal("expected flush failure")
	}

	// Recreate the directory so persistence can succeed again, then recover.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := s.Recover("test-degraded-recovery"); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if s.Health() != BanStoreHealthy {
		t.Fatalf("expected healthy after recovery, got %v", s.Health())
	}
	if blocked, _, _ := s.LoginGate(time.Now()); blocked {
		t.Fatal("login gate must clear after recovery")
	}
}
