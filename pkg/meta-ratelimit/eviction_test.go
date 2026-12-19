package metaratelimit

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

// testClock is a manually advanced clock for deterministic expiry tests.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func TestEscalation5Then10Then20(t *testing.T) {
	tr := New(testConfig())

	for i := 1; i <= 20; i++ {
		lock := tr.RecordFailure("ip", "escalate")
		switch i {
		case 5:
			if lock != 15*time.Minute {
				t.Fatalf("5th failure: expected 15m, got %v", lock)
			}
		case 10:
			if lock != time.Hour {
				t.Fatalf("10th failure: expected 1h, got %v", lock)
			}
		case 20:
			if lock != 24*time.Hour {
				t.Fatalf("20th failure: expected 24h, got %v", lock)
			}
		}
	}
}

func TestAutoUnlockAfterExpiry(t *testing.T) {
	c := &testClock{t: time.Now()}
	tr := New(testConfig())
	tr.now = c.now

	for i := 0; i < 5; i++ {
		tr.RecordFailure("ip", "expiry")
	}
	if !tr.Locked("ip", "expiry") {
		t.Fatal("expected lockout")
	}

	c.advance(16 * time.Minute) // beyond the 15m lockout
	if tr.Locked("ip", "expiry") {
		t.Fatal("expected auto-unlock after lockout expires")
	}
}

func TestExpiredEntriesCleanedBeforeEviction(t *testing.T) {
	c := &testClock{t: time.Now()}
	tr := New(Config{
		Thresholds: []Threshold{{Failures: 5, Lockout: time.Hour}},
		Window:     time.Minute,
		MaxEntries: 2,
	})
	tr.now = c.now

	tr.RecordFailure("ip", "a")
	tr.RecordFailure("ip", "b")
	if tr.Count() != 2 {
		t.Fatalf("expected 2 entries, got %d", tr.Count())
	}

	c.advance(2 * time.Minute) // both become stale
	tr.RecordFailure("ip", "c")
	if tr.Count() != 1 {
		t.Fatalf("stale entries must be cleaned, got %d", tr.Count())
	}
	if tr.Locked("ip", "c") {
		t.Fatal("c must not be locked")
	}
}

func TestActiveLockoutProtectedFromEviction(t *testing.T) {
	tr := New(Config{
		Thresholds: []Threshold{{Failures: 5, Lockout: time.Hour}},
		Window:     time.Hour,
		MaxEntries: 3,
	})

	for _, k := range []string{"a", "b", "c"} {
		for i := 0; i < 5; i++ {
			tr.RecordFailure("ip", k)
		}
		if !tr.Locked("ip", k) {
			t.Fatalf("%s must be locked", k)
		}
	}

	// The map is full of active lockouts. A new source must fail closed and no
	// active lockout may be evicted.
	if lock := tr.RecordFailure("ip", "new"); lock != tr.failClosedLockout {
		t.Fatalf("expected fail-closed lockout, got %v", lock)
	}
	if tr.Count() != 3 {
		t.Fatalf("no active lockout may be evicted, count=%d", tr.Count())
	}
	for _, k := range []string{"a", "b", "c"} {
		if !tr.Locked("ip", k) {
			t.Fatalf("%s must remain locked after fail-closed insertion", k)
		}
	}
}

func TestNonBlockedEvictedBeforeBlocked(t *testing.T) {
	tr := New(Config{
		Thresholds: []Threshold{{Failures: 5, Lockout: time.Hour}},
		Window:     time.Hour,
		MaxEntries: 3,
	})

	for _, k := range []string{"a", "b"} {
		for i := 0; i < 5; i++ {
			tr.RecordFailure("ip", k)
		}
	}
	tr.RecordFailure("ip", "c") // non-blocked (1 failure)

	// New entry must evict the non-blocked "c", never the blocked a/b.
	tr.RecordFailure("ip", "d")
	if !tr.Locked("ip", "a") || !tr.Locked("ip", "b") {
		t.Fatal("blocked entries must survive eviction")
	}
	if tr.Locked("ip", "c") {
		t.Fatal("c must have been evicted")
	}
	if tr.Count() != 3 {
		t.Fatalf("expected bounded map, count=%d", tr.Count())
	}
}

func TestCapacityExhaustionManyRandomIPs(t *testing.T) {
	tr := New(Config{
		Thresholds: []Threshold{{Failures: 5, Lockout: time.Hour}},
		Window:     time.Hour,
		MaxEntries: 10,
	})
	for i := 0; i < 10000; i++ {
		tr.RecordFailure("ip", fmt.Sprintf("ip-%d", i))
	}
	if tr.Count() > 10 {
		t.Fatalf("expected bounded tracker, got %d entries", tr.Count())
	}
}

func TestLockedIPRetryStaysLocked(t *testing.T) {
	tr := New(testConfig())
	for i := 0; i < 5; i++ {
		tr.RecordFailure("ip", "retry")
	}
	if !tr.Locked("ip", "retry") {
		t.Fatal("expected lockout")
	}
	if lock := tr.RecordFailure("ip", "retry"); lock == 0 {
		t.Fatal("retry while locked must remain locked")
	}
	if !tr.Locked("ip", "retry") {
		t.Fatal("must stay locked after retry")
	}
}

func TestConcurrentRecordFailureBounded(t *testing.T) {
	tr := New(Config{
		Thresholds: []Threshold{{Failures: 5, Lockout: time.Minute}},
		Window:     time.Minute,
		MaxEntries: 100,
	})
	var wg sync.WaitGroup
	for g := 0; g < 20; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				tr.RecordFailure("ip", fmt.Sprintf("g%d-ip%d", g, i%10))
			}
		}(g)
	}
	wg.Wait()
	if tr.Count() > 100 {
		t.Fatalf("bounded map violated under concurrency: %d", tr.Count())
	}
}

func TestConcurrentRecordAndLockCheck(t *testing.T) {
	tr := New(testConfig())
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				tr.RecordFailure("ip", "shared")
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				_ = tr.Locked("ip", "shared")
				_ = tr.LockRemaining("ip", "shared")
			}
		}()
	}
	wg.Wait()
}
