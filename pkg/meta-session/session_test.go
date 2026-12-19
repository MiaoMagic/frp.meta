package metasesion

import (
	"testing"
	"time"
)

func TestNewGetAndDelete(t *testing.T) {
	store := NewStore(time.Minute, time.Hour, 100)
	sess, err := store.New("admin")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if sess.ID == "" {
		t.Fatal("expected non-empty session id")
	}

	got, ok := store.Get(sess.ID)
	if !ok || got.Username != "admin" {
		t.Fatalf("expected session to be retrievable, got %+v ok=%v", got, ok)
	}

	store.Delete(sess.ID)
	if _, ok := store.Get(sess.ID); ok {
		t.Fatal("expected session to be deleted")
	}
}

func TestSessionIDsAreUnique(t *testing.T) {
	store := NewStore(time.Minute, time.Hour, 100)
	a, _ := store.New("admin")
	b, _ := store.New("admin")
	if a.ID == b.ID {
		t.Fatal("expected unique session ids")
	}
}

func TestRotateIssuesNewID(t *testing.T) {
	store := NewStore(time.Minute, time.Hour, 100)
	sess, _ := store.New("admin")

	rotated, err := store.Rotate(sess.ID)
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if rotated.ID == sess.ID {
		t.Fatal("expected a new session id after rotation")
	}
	if rotated.Username != "admin" {
		t.Fatalf("expected username preserved, got %q", rotated.Username)
	}
	// Old ID must be invalidated (session fixation defense).
	if _, ok := store.Get(sess.ID); ok {
		t.Fatal("old session id must be invalidated after rotation")
	}
	if _, ok := store.Get(rotated.ID); !ok {
		t.Fatal("new session id must be valid")
	}
}

func TestIdleExpiration(t *testing.T) {
	store := NewStore(100*time.Millisecond, time.Hour, 100)
	sess, _ := store.New("admin")
	time.Sleep(150 * time.Millisecond)
	if _, ok := store.Get(sess.ID); ok {
		t.Fatal("expected session to expire after idle timeout")
	}
}

func TestAbsoluteExpiration(t *testing.T) {
	store := NewStore(time.Hour, 300*time.Millisecond, 100)
	sess, _ := store.New("admin")
	// Keep touching before the absolute limit; idle refresh must not extend it.
	time.Sleep(100 * time.Millisecond)
	if _, ok := store.Get(sess.ID); !ok {
		t.Fatal("session expired too early")
	}
	time.Sleep(100 * time.Millisecond)
	if _, ok := store.Get(sess.ID); !ok {
		t.Fatal("session expired too early")
	}
	time.Sleep(150 * time.Millisecond)
	if _, ok := store.Get(sess.ID); ok {
		t.Fatal("expected absolute expiry to override idle refreshes")
	}
}

func TestBoundedStoreEvicts(t *testing.T) {
	store := NewStore(time.Minute, time.Hour, 3)
	for i := 0; i < 10; i++ {
		if _, err := store.New("admin"); err != nil {
			t.Fatalf("New: %v", err)
		}
	}
	if store.Len() > 3 {
		t.Fatalf("expected store to stay bounded, got %d sessions", store.Len())
	}
}

func TestGC(t *testing.T) {
	store := NewStore(100*time.Millisecond, time.Hour, 100)
	for i := 0; i < 5; i++ {
		_, _ = store.New("admin")
	}
	time.Sleep(150 * time.Millisecond)
	if removed := store.GC(); removed != 5 {
		t.Fatalf("expected 5 expired sessions removed, got %d", removed)
	}
	if store.Len() != 0 {
		t.Fatalf("expected empty store after GC, got %d", store.Len())
	}
}
