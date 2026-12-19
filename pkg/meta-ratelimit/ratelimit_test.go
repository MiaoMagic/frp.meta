package metaratelimit

import (
	"testing"
	"time"
)

func testConfig() Config {
	return Config{
		Thresholds: []Threshold{
			{Failures: 5, Lockout: 15 * time.Minute},
			{Failures: 10, Lockout: time.Hour},
			{Failures: 20, Lockout: 24 * time.Hour},
		},
		Window:     10 * time.Minute,
		MaxEntries: 1000,
	}
}

func TestProgressiveLockout(t *testing.T) {
	tr := New(testConfig())

	// Four failures should not lock.
	for i := 0; i < 4; i++ {
		if lock := tr.RecordFailure("ip", "1.1.1.1"); lock != 0 {
			t.Fatalf("unexpected lockout after %d failures: %v", i+1, lock)
		}
	}
	if tr.Locked("ip", "1.1.1.1") {
		t.Fatal("expected no lockout before threshold")
	}

	// Fifth failure triggers 15m.
	if lock := tr.RecordFailure("ip", "1.1.1.1"); lock != 15*time.Minute {
		t.Fatalf("expected 15m lockout, got %v", lock)
	}
	if tr.Locked("ip", "1.1.1.1") {
		// Locked returns true since lock is active.
	} else {
		t.Fatal("expected ip to be locked")
	}
}

func TestLockRemainingAndExpiry(t *testing.T) {
	tr := New(testConfig())
	for i := 0; i < 5; i++ {
		tr.RecordFailure("ip", "2.2.2.2")
	}
	if !tr.Locked("ip", "2.2.2.2") {
		t.Fatal("expected lockout")
	}
	rem := tr.LockRemaining("ip", "2.2.2.2")
	if rem <= 0 || rem > 15*time.Minute {
		t.Fatalf("unexpected remaining lock: %v", rem)
	}
	// Reset clears the lock.
	tr.Reset("ip", "2.2.2.2")
	if tr.Locked("ip", "2.2.2.2") {
		t.Fatal("expected reset to clear lock")
	}
}

func TestIndependentKinds(t *testing.T) {
	tr := New(testConfig())
	for i := 0; i < 5; i++ {
		tr.RecordFailure("captcha", "3.3.3.3")
	}
	if !tr.Locked("captcha", "3.3.3.3") {
		t.Fatal("expected captcha kind locked")
	}
	if tr.Locked("ip", "3.3.3.3") {
		t.Fatal("ip kind must be independent of captcha kind")
	}
}

func TestBoundedMemory(t *testing.T) {
	tr := New(Config{
		Thresholds: []Threshold{{Failures: 5, Lockout: time.Minute}},
		Window:     time.Minute,
		MaxEntries: 10,
	})
	for i := 0; i < 100; i++ {
		tr.RecordFailure("ip", string(rune('a'+i%26))+string(rune('0'+i%10))+string(rune('a'+i)))
	}
	if tr.Count() > 10 {
		t.Fatalf("expected bounded tracker, got %d entries", tr.Count())
	}
}

func TestFixedWindowLimiter(t *testing.T) {
	l := NewFixedWindowLimiter(3, time.Minute, 100)
	for i := 0; i < 3; i++ {
		if !l.Allow("key") {
			t.Fatalf("expected allow within limit at %d", i)
		}
	}
	if l.Allow("key") {
		t.Fatal("expected deny beyond limit")
	}
	if !l.Allow("other") {
		t.Fatal("expected independent keys to be allowed")
	}
}
