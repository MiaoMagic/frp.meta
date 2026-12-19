package metaratelimit

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func newTestStore(t *testing.T) *BanStore {
	t.Helper()
	dir := t.TempDir()
	s, err := OpenBanStore(dir)
	if err != nil {
		t.Fatalf("OpenBanStore: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestBanStoreRoundTripRecovery(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()

	s, err := OpenBanStore(dir)
	if err != nil {
		t.Fatalf("OpenBanStore: %v", err)
	}
	ban := testBan("192.0.2.1", now, now.Add(time.Hour))
	if err := s.RecordBan(ban); err != nil {
		t.Fatalf("RecordBan: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Reopen and verify the ban was restored.
	s2, err := OpenBanStore(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()
	bans := s2.ActiveBans(time.Now())
	if len(bans) != 1 || bans[0].Source != "192.0.2.1" {
		t.Fatalf("expected restored ban, got %+v", bans)
	}
}

func TestBanStoreExpiredSkippedOnLoad(t *testing.T) {
	dir := t.TempDir()

	// Open once to generate the key, then write an already-expired ban.dat
	// directly to exercise the load path deterministically (no sleeps).
	s, err := OpenBanStore(dir)
	if err != nil {
		t.Fatalf("OpenBanStore: %v", err)
	}
	key := append([]byte(nil), s.key...)
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	now := time.Now()
	expired := testBan("192.0.2.1", now.Add(-2*time.Hour), now.Add(-time.Hour))
	data, err := encodeBans([]Ban{expired}, key)
	if err != nil {
		t.Fatalf("encodeBans: %v", err)
	}
	if _, err := writeFileAtomic(dir, banFileName, data); err != nil {
		t.Fatalf("writeFileAtomic: %v", err)
	}

	s2, err := OpenBanStore(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()
	if got := s2.ActiveBans(time.Now()); len(got) != 0 {
		t.Fatalf("expired ban must not be restored, got %+v", got)
	}
}

func TestBanStoreCorruptFilePreserved(t *testing.T) {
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

	// Corrupt a byte in the payload.
	banPath := filepath.Join(dir, banFileName)
	data, _ := os.ReadFile(banPath)
	data[18] ^= 0xFF
	if err := os.WriteFile(banPath, data, 0o600); err != nil {
		t.Fatalf("corrupt write: %v", err)
	}

	s2, err := OpenBanStore(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()
	if got := s2.ActiveBans(time.Now()); len(got) != 0 {
		t.Fatalf("corrupt file must not yield records, got %+v", got)
	}
	if s2.Health() != BanStoreRecoveryRequired {
		t.Fatalf("expected recovery-required after corruption, got %v", s2.Health())
	}
	// Original file must be preserved, not silently deleted.
	matches, _ := filepath.Glob(filepath.Join(dir, banFileName+".corrupt.*"))
	if len(matches) == 0 {
		t.Fatal("corrupt file must be preserved with a .corrupt suffix")
	}
}

func TestBanStoreMissingKeyWithData(t *testing.T) {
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

	if err := os.Remove(filepath.Join(dir, keyFileName)); err != nil {
		t.Fatalf("remove key: %v", err)
	}
	s2, err := OpenBanStore(dir)
	if err != nil {
		t.Fatalf("OpenBanStore must not fail startup, got %v", err)
	}
	defer s2.Close()
	if s2.Health() != BanStoreRecoveryRequired {
		t.Fatalf("expected recovery-required when key is missing but ban.dat exists, got %v", s2.Health())
	}
}

func TestBanStoreWrongKeyRejected(t *testing.T) {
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

	// Replace the key file with a different valid-length key.
	if err := os.WriteFile(filepath.Join(dir, keyFileName), bytes.Repeat([]byte{0x77}, 32), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	s2, err := OpenBanStore(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()
	if got := s2.ActiveBans(time.Now()); len(got) != 0 {
		t.Fatalf("HMAC mismatch must not yield records, got %+v", got)
	}
}

func TestBanStoreAtomicWriteNoTempLeftover(t *testing.T) {
	s := newTestStore(t)
	now := time.Now()
	if err := s.RecordBan(testBan("192.0.2.1", now, now.Add(time.Hour))); err != nil {
		t.Fatalf("RecordBan: %v", err)
	}
	if err := s.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	matches, _ := filepath.Glob(filepath.Join(s.dir, banFileName+".tmp-*"))
	if len(matches) != 0 {
		t.Fatalf("expected no leftover temp files, got %v", matches)
	}
}

func TestBanStoreFilePermissions(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenBanStore(dir)
	if err != nil {
		t.Fatalf("OpenBanStore: %v", err)
	}
	now := time.Now()
	_ = s.RecordBan(testBan("192.0.2.1", now, now.Add(time.Hour)))
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	info, err := os.Stat(filepath.Join(dir, banFileName))
	if err != nil {
		t.Fatalf("stat ban.dat: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("ban.dat mode = %o, want 0600", info.Mode().Perm())
	}
	keyInfo, err := os.Stat(filepath.Join(dir, keyFileName))
	if err != nil {
		t.Fatalf("stat ban.key: %v", err)
	}
	if keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("ban.key mode = %o, want 0600", keyInfo.Mode().Perm())
	}
}

func TestBanStoreAdminClearAll(t *testing.T) {
	s := newTestStore(t)
	now := time.Now()
	_ = s.RecordBan(testBan("192.0.2.1", now, now.Add(time.Hour)))
	_ = s.RecordBan(testBan("192.0.2.2", now, now.Add(time.Hour)))

	n, err := s.AdminClearAll("test-recovery")
	if err != nil {
		t.Fatalf("AdminClearAll: %v", err)
	}
	if n != 2 {
		t.Fatalf("expected 2 cleared, got %d", n)
	}
	if got := s.ListBans(); len(got) != 0 {
		t.Fatalf("expected empty store after clear, got %+v", got)
	}
}

func TestBanStoreDedupUpsert(t *testing.T) {
	s := newTestStore(t)
	now := time.Now()
	_ = s.RecordBan(testBan("192.0.2.1", now, now.Add(time.Hour)))
	_ = s.RecordBan(testBan("192.0.2.1", now.Add(time.Minute), now.Add(2*time.Hour)))
	if got := s.ListBans(); len(got) != 1 {
		t.Fatalf("expected dedup to one ban, got %d", len(got))
	}
}

func TestBanStoreAtCapacityRejectsNewSource(t *testing.T) {
	s := newTestStore(t)
	s.maxRecords = 2
	now := time.Now()
	_ = s.RecordBan(testBan("192.0.2.1", now, now.Add(time.Hour)))
	_ = s.RecordBan(testBan("192.0.2.2", now, now.Add(time.Hour)))
	if err := s.RecordBan(testBan("192.0.2.3", now, now.Add(time.Hour))); err == nil {
		t.Fatal("expected capacity rejection for a new source")
	}
}

func TestBanStoreOversizedFileRejected(t *testing.T) {
	dir := t.TempDir()
	// Generate a key first.
	s, err := OpenBanStore(dir)
	if err != nil {
		t.Fatalf("OpenBanStore: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Create a sparse oversized ban.dat.
	f, err := os.Create(filepath.Join(dir, banFileName))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := f.Truncate(banMaxFileSize + 1); err != nil {
		_ = f.Close()
		t.Fatalf("truncate: %v", err)
	}
	_ = f.Close()

	s2, err := OpenBanStore(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()
	if got := s2.ActiveBans(time.Now()); len(got) != 0 {
		t.Fatalf("oversized file must not yield records, got %+v", got)
	}
	matches, _ := filepath.Glob(filepath.Join(dir, banFileName+".corrupt.*"))
	if len(matches) == 0 {
		t.Fatal("oversized file must be preserved with a .corrupt suffix")
	}
}

func TestBanStoreRenameFailure(t *testing.T) {
	s := newTestStore(t)
	now := time.Now()
	_ = s.RecordBan(testBan("192.0.2.1", now, now.Add(time.Hour)))
	// Make the target path a directory so the atomic rename fails.
	if err := os.Mkdir(filepath.Join(s.dir, banFileName), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := s.Flush(); err == nil {
		t.Fatal("expected rename failure")
	}
	if s.LastError() == nil {
		t.Fatal("expected a recorded persistence error")
	}
}

func TestBanStoreConcurrentRecord(t *testing.T) {
	s := newTestStore(t)
	now := time.Now()
	var wg sync.WaitGroup
	for g := 0; g < 20; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				_ = s.RecordBan(testBan("192.0.2."+string(rune('1'+g)), now, now.Add(time.Hour)))
			}
		}(g)
	}
	wg.Wait()
	if err := s.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
}
