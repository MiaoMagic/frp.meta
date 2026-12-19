package metaratelimit

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// failSwitch is a concurrency-safe injectable failure toggle.
type failSwitch struct {
	mu  sync.Mutex
	err error
}

func (f *failSwitch) set(err error) {
	f.mu.Lock()
	f.err = err
	f.mu.Unlock()
}

func (f *failSwitch) get() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.err
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("condition not met within %v", timeout)
}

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
	if blocked, _ := s2.LoginGate(); !blocked {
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
	if blocked, _ := s2.LoginGate(); blocked {
		t.Fatal("login gate must clear after recovery")
	}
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
	if err := os.RemoveAll(dir); err != nil {
		t.Fatalf("RemoveAll: %v", err)
	}
	if err := s.Flush(); err == nil {
		t.Fatal("expected flush failure")
	}
	if s.Health() != BanStoreDegraded {
		t.Fatalf("expected degraded, got %v", s.Health())
	}
	if blocked, reason := s.LoginGate(); !blocked {
		t.Fatalf("login gate must block while degraded (reason=%q)", reason)
	}
	if s.LastError() == nil {
		t.Fatal("expected a recorded persistence error")
	}
}

func TestDirectorySyncFailureDegrades(t *testing.T) {
	orig := dirSync
	dirSync = func(string) error { return errors.New("injected dir sync failure") }
	t.Cleanup(func() { dirSync = orig })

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
	if blocked, _ := s.LoginGate(); !blocked {
		t.Fatal("login gate must block after directory sync failure")
	}
}

func TestDirectorySyncRecovery(t *testing.T) {
	orig := dirSync
	fs := &failSwitch{}
	dirSync = func(string) error { return fs.get() }
	t.Cleanup(func() { dirSync = orig })

	s := newTestStore(t)
	s.SetRetryInterval(2 * time.Millisecond)

	fs.set(errors.New("injected dir sync failure"))
	_ = s.RecordBan(testBan("192.0.2.1", time.Now(), time.Now().Add(time.Hour)))
	if err := s.Flush(); err == nil {
		t.Fatal("expected flush error")
	}
	if s.Health() != BanStoreDegraded {
		t.Fatalf("expected degraded, got %v", s.Health())
	}

	fs.set(nil)
	waitFor(t, 2*time.Second, func() bool { return s.Health() == BanStoreHealthy })
	if blocked, _ := s.LoginGate(); blocked {
		t.Fatal("login gate must clear after directory sync recovery")
	}
}

func TestDegradedDoesNotAutoExpire(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenBanStore(dir)
	if err != nil {
		t.Fatalf("OpenBanStore: %v", err)
	}
	defer s.Close()

	clock := &testClock{t: time.Now()}
	s.now = clock.now

	_ = s.RecordBan(testBan("192.0.2.1", clock.t, clock.t.Add(time.Hour)))
	if err := os.RemoveAll(dir); err != nil {
		t.Fatalf("RemoveAll: %v", err)
	}
	_ = s.Flush()
	if s.Health() != BanStoreDegraded {
		t.Fatalf("expected degraded, got %v", s.Health())
	}

	// Advance far beyond any former fail-closed duration; login must remain
	// blocked because the store has not recovered to HEALTHY.
	clock.advance(24 * time.Hour)
	if blocked, _ := s.LoginGate(); !blocked {
		t.Fatal("degraded store must not re-open login after time passes")
	}
}

func TestDegradedAutoRecovery(t *testing.T) {
	orig := writeAtomic
	fs := &failSwitch{}
	writeAtomic = func(dir, name string, data []byte) (Durability, error) {
		if err := fs.get(); err != nil {
			return DurabilityFailed, err
		}
		return orig(dir, name, data)
	}
	t.Cleanup(func() { writeAtomic = orig })

	s := newTestStore(t)
	s.SetRetryInterval(2 * time.Millisecond)

	fs.set(errors.New("injected write failure"))
	_ = s.RecordBan(testBan("192.0.2.1", time.Now(), time.Now().Add(time.Hour)))
	_ = s.Flush()
	if s.Health() != BanStoreDegraded {
		t.Fatalf("expected degraded, got %v", s.Health())
	}
	if blocked, _ := s.LoginGate(); !blocked {
		t.Fatal("login gate must block while degraded")
	}

	fs.set(nil)
	waitFor(t, 2*time.Second, func() bool { return s.Health() == BanStoreHealthy })
	if blocked, _ := s.LoginGate(); blocked {
		t.Fatal("login gate must clear after automatic recovery")
	}
}

func TestRecoveryFailureContinuesRejection(t *testing.T) {
	orig := writeAtomic
	writeAtomic = func(dir, name string, data []byte) (Durability, error) {
		return DurabilityFailed, errors.New("persistent write failure")
	}
	t.Cleanup(func() { writeAtomic = orig })

	s := newTestStore(t)
	s.SetRetryInterval(time.Millisecond)

	_ = s.RecordBan(testBan("192.0.2.1", time.Now(), time.Now().Add(time.Hour)))
	_ = s.Flush()
	if s.Health() != BanStoreDegraded {
		t.Fatalf("expected degraded, got %v", s.Health())
	}

	// Wait a few retry cycles and confirm rejection persists.
	time.Sleep(20 * time.Millisecond)
	if s.Health() != BanStoreDegraded {
		t.Fatalf("expected to stay degraded, got %v", s.Health())
	}
	if blocked, _ := s.LoginGate(); !blocked {
		t.Fatal("login gate must keep rejecting while recovery fails")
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

	_ = store.RecordBan(testBan("192.0.2.1", time.Now(), time.Now().Add(time.Hour)))
	if err := os.RemoveAll(dir); err != nil {
		t.Fatalf("RemoveAll: %v", err)
	}
	_ = store.Flush()
	if store.Health() != BanStoreDegraded {
		t.Fatalf("expected degraded store, got %v", store.Health())
	}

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
	for range 3 {
		if blocked, _ := s.LoginGate(); !blocked {
			t.Fatal("login gate must block independent of source IP")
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

	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := s.Recover("test-degraded-recovery"); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if s.Health() != BanStoreHealthy {
		t.Fatalf("expected healthy after recovery, got %v", s.Health())
	}
	if blocked, _ := s.LoginGate(); blocked {
		t.Fatal("login gate must clear after recovery")
	}
}

func TestHealthLoginGateConsistency(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenBanStore(dir)
	if err != nil {
		t.Fatalf("OpenBanStore: %v", err)
	}
	defer s.Close()

	if blocked, _ := s.LoginGate(); blocked {
		t.Fatal("healthy store must allow login")
	}

	// Degrade via write failure and confirm the gate matches health.
	_ = s.RecordBan(testBan("192.0.2.1", time.Now(), time.Now().Add(time.Hour)))
	_ = os.RemoveAll(dir)
	_ = s.Flush()
	if blocked, _ := s.LoginGate(); !blocked || s.Health() != BanStoreDegraded {
		t.Fatalf("health=%v must match login gate (blocked=%v)", s.Health(), blocked)
	}
}

func TestCloseStopsRecoveryWorker(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenBanStore(dir)
	if err != nil {
		t.Fatalf("OpenBanStore: %v", err)
	}
	s.SetRetryInterval(time.Millisecond)

	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case <-s.doneCh:
		// worker exited
	default:
		t.Fatal("recovery worker did not stop on Close")
	}
	// Double close must be safe (idempotent).
	if err := s.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestNextBackoff(t *testing.T) {
	max := 30 * time.Second
	cases := []struct {
		cur, want time.Duration
	}{
		{time.Second, 2 * time.Second},
		{2 * time.Second, 4 * time.Second},
		{4 * time.Second, 8 * time.Second},
		{8 * time.Second, 16 * time.Second},
		{16 * time.Second, 30 * time.Second},
		{30 * time.Second, 30 * time.Second},
	}
	for _, c := range cases {
		if got := nextBackoff(c.cur, max); got != c.want {
			t.Fatalf("nextBackoff(%v, %v) = %v, want %v", c.cur, max, got, c.want)
		}
	}
}

func TestConcurrentHealthOperations(t *testing.T) {
	s := newTestStore(t)
	now := time.Now()
	var wg sync.WaitGroup
	for g := 0; g < 10; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				_ = s.RecordBan(testBan("192.0.2."+string(rune('1'+g)), now, now.Add(time.Hour)))
				_ = s.Flush()
				_, _ = s.LoginGate()
				_ = s.Health()
			}
		}(g)
	}
	wg.Wait()
	_ = s.Close()
}

func TestConcurrentRecoveryAndFlush(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenBanStore(dir)
	if err != nil {
		t.Fatalf("OpenBanStore: %v", err)
	}
	s.SetRetryInterval(time.Millisecond)

	var wg sync.WaitGroup
	for g := 0; g < 5; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				_ = s.RecordBan(testBan("198.51.100.1", time.Now(), time.Now().Add(time.Hour)))
				_ = s.Flush()
				_ = s.Recover("concurrent-recovery")
			}
		}()
	}
	wg.Wait()
	_ = s.Close()
}
