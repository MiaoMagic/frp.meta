package metaratelimit

import (
	"crypto/rand"
	"errors"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"
)

const (
	banFileName = "ban.dat"
	keyFileName = "ban.key"
	// defaultFlushInterval bounds how often the store writes ban.dat. Rapid
	// fail-closed events are coalesced into at most one write per interval.
	defaultFlushInterval = time.Second
)

// BanStore persists fail-closed bans to a versioned, checksummed, HMAC'd file
// and restores them at startup. It is bounded in record count and file size and
// coalesces writes. Only fail-closed bans are stored; ordinary failure counts,
// sessions, and authentication material are never persisted.
type BanStore struct {
	mu            sync.Mutex
	dir           string
	key           []byte
	bans          map[string]Ban // key: reason + "\x00" + source
	maxRecords    int
	flushInterval time.Duration
	now           func() time.Time

	dirty   bool
	lastErr error

	closeOnce sync.Once
	closeCh   chan struct{}
	doneCh    chan struct{}
}

// OpenBanStore opens (or initializes) a persistent ban store in dir. It creates
// the directory (0700) and the HMAC key file (0600) if absent, loads and
// verifies ban.dat, removes stale temporary files, and starts the write
// coalescer. Callers must eventually call Close.
func OpenBanStore(dir string) (*BanStore, error) {
	if dir == "" {
		return nil, errors.New("metaratelimit: ban store directory is empty")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := chmodDir(dir, 0o700); err != nil {
		return nil, err
	}

	s := &BanStore{
		dir:           dir,
		bans:          make(map[string]Ban),
		maxRecords:    banMaxRecords,
		flushInterval: defaultFlushInterval,
		now:           time.Now,
		closeCh:       make(chan struct{}),
		doneCh:        make(chan struct{}),
	}

	key, err := s.loadOrCreateKey()
	if err != nil {
		return nil, err
	}
	s.key = key

	if err := s.load(); err != nil {
		// load() already preserved a corrupt file and logged; the store starts
		// empty but remains operational.
		log.Printf("metaratelimit: ban store starting empty after load error: %v", err)
	}

	s.cleanupTempFiles()
	go s.flushLoop()
	return s, nil
}

// loadOrCreateKey returns the 32-byte HMAC key, generating it only when neither
// the key file nor ban.dat exists. If the key is missing but ban.dat exists,
// the key is not silently regenerated and old data is not accepted.
func (s *BanStore) loadOrCreateKey() ([]byte, error) {
	keyPath := filepath.Join(s.dir, keyFileName)
	banPath := filepath.Join(s.dir, banFileName)

	key, err := os.ReadFile(keyPath)
	switch {
	case err == nil:
		if len(key) != 32 {
			return nil, errors.New("metaratelimit: ban key file has invalid length")
		}
		return key, nil
	case errors.Is(err, os.ErrNotExist):
		if _, statErr := os.Stat(banPath); statErr == nil {
			return nil, errors.New("metaratelimit: ban key is missing but ban.dat exists; refusing to regenerate")
		}
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		if err := writeKeyFile(keyPath, key); err != nil {
			return nil, err
		}
		return key, nil
	default:
		return nil, err
	}
}

func writeKeyFile(path string, key []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(key); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// load reads and verifies ban.dat. On any corruption it preserves the original
// file (renamed to *.corrupt) and returns an error without trusting any record.
func (s *BanStore) load() error {
	banPath := filepath.Join(s.dir, banFileName)
	info, err := os.Stat(banPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Size() > banMaxFileSize {
		s.preserveCorrupt(banPath)
		return errOversizedFile
	}

	data, err := os.ReadFile(banPath)
	if err != nil {
		return err
	}

	bans, err := decodeBans(data, s.key)
	if err != nil {
		s.preserveCorrupt(banPath)
		return err
	}

	now := s.now()
	for _, b := range bans {
		if b.Expired(now) {
			continue
		}
		s.bans[banKey(b)] = b
	}
	return nil
}

// preserveCorrupt renames a corrupt ban.dat out of the way so the original data
// is retained for administrator inspection instead of being silently cleared.
func (s *BanStore) preserveCorrupt(banPath string) {
	corrupt := banPath + ".corrupt." + time.Now().Format("20060102T150405.000000000")
	if err := os.Rename(banPath, corrupt); err != nil {
		log.Printf("metaratelimit: failed to preserve corrupt ban file %s: %v", banPath, err)
		return
	}
	log.Printf("metaratelimit: corrupt ban file preserved at %s", corrupt)
}

// cleanupTempFiles removes leftover temporary files from interrupted writes.
func (s *BanStore) cleanupTempFiles() {
	matches, err := filepath.Glob(filepath.Join(s.dir, banFileName+".tmp-*"))
	if err != nil {
		return
	}
	for _, m := range matches {
		_ = os.Remove(m)
	}
}

// RecordBan records a fail-closed ban. Duplicate sources are upserted (the
// later-expiring ban wins). The write is coalesced by the background flusher;
// use Flush or Close to force durability.
func (s *BanStore) RecordBan(b Ban) error {
	if b.RecordType != RecordFailClosedBan {
		err := errInvalidRecord
		s.setErr(err)
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.removeExpiredLocked(s.now())

	k := banKey(b)
	if _, exists := s.bans[k]; !exists && len(s.bans) >= s.maxRecords {
		err := errors.New("metaratelimit: ban store at capacity")
		s.lastErr = err
		return err
	}
	if prev, exists := s.bans[k]; exists && prev.ExpiresAt.After(b.ExpiresAt) {
		// Keep the longer-lived ban already on file.
		return nil
	}
	s.bans[k] = b
	s.dirty = true
	return nil
}

// setErr records an error without taking the lock (for pre-lock validation).
func (s *BanStore) setErr(err error) {
	s.mu.Lock()
	s.lastErr = err
	s.mu.Unlock()
}

// ActiveBan returns the active ban for (reason, source), if any.
func (s *BanStore) ActiveBan(reason, source string, now time.Time) (Ban, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.bans[reason+"\x00"+source]
	if !ok || b.Expired(now) {
		return Ban{}, false
	}
	return b, true
}

// ActiveBans returns a snapshot of all unexpired bans.
func (s *BanStore) ActiveBans(now time.Time) []Ban {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.removeExpiredLocked(now)
	out := make([]Ban, 0, len(s.bans))
	for _, b := range s.bans {
		out = append(out, b)
	}
	return out
}

// ListBans returns a snapshot of every in-memory ban (including not-yet-flushed
// entries), for local audit.
func (s *BanStore) ListBans() []Ban {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Ban, 0, len(s.bans))
	for _, b := range s.bans {
		out = append(out, b)
	}
	return out
}

// RemoveExpired removes expired bans and returns the number removed.
func (s *BanStore) RemoveExpired(now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.removeExpiredLocked(now)
}

func (s *BanStore) removeExpiredLocked(now time.Time) int {
	removed := 0
	for k, b := range s.bans {
		if b.Expired(now) {
			delete(s.bans, k)
			removed++
			s.dirty = true
		}
	}
	return removed
}

// AdminClearAll removes every ban and immediately persists the empty state. It
// is a local recovery operation (never exposed over HTTP) and requires an
// explicit reason for the audit trail.
func (s *BanStore) AdminClearAll(reason string) (int, error) {
	s.mu.Lock()
	n := len(s.bans)
	for k := range s.bans {
		delete(s.bans, k)
	}
	s.dirty = true
	err := s.flushLocked()
	s.mu.Unlock()

	log.Printf("metaratelimit: admin cleared %d ban(s), reason=%q", n, reason)
	return n, err
}

// Flush writes pending bans to disk synchronously and returns any error.
func (s *BanStore) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.flushLocked()
}

// LastError returns the most recent persistence error, if any.
func (s *BanStore) LastError() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastErr
}

// flushLocked serializes and atomically writes ban.dat if dirty. Caller holds
// s.mu.
func (s *BanStore) flushLocked() error {
	if !s.dirty {
		return nil
	}
	bans := make([]Ban, 0, len(s.bans))
	for _, b := range s.bans {
		if !b.Expired(s.now()) {
			bans = append(bans, b)
		}
	}
	data, err := encodeBans(bans, s.key)
	if err != nil {
		s.lastErr = err
		return err
	}
	if err := writeFileAtomic(s.dir, banFileName, data); err != nil {
		s.lastErr = err
		return err
	}
	s.dirty = false
	s.lastErr = nil
	return nil
}

// flushLoop coalesces writes to at most one per flushInterval.
func (s *BanStore) flushLoop() {
	defer close(s.doneCh)
	t := time.NewTicker(s.flushInterval)
	defer t.Stop()
	for {
		select {
		case <-s.closeCh:
			s.mu.Lock()
			_ = s.flushLocked()
			s.mu.Unlock()
			return
		case <-t.C:
			s.mu.Lock()
			_ = s.flushLocked()
			s.mu.Unlock()
		}
	}
}

// Close flushes pending bans and stops the background flusher.
func (s *BanStore) Close() error {
	var err error
	s.closeOnce.Do(func() {
		close(s.closeCh)
		<-s.doneCh
		s.mu.Lock()
		err = s.flushLocked()
		s.mu.Unlock()
	})
	return err
}

func banKey(b Ban) string {
	return b.Reason + "\x00" + b.Source
}

// writeFileAtomic writes data to a unique temporary file in dir, fsyncs it,
// atomically replaces the target, and fsyncs the directory. Temporary files are
// cleaned up on failure. On Windows the final replace is a remove+rename (not
// atomic against concurrent readers); on POSIX it is an atomic rename.
func writeFileAtomic(dir, name string, data []byte) (err error) {
	f, err := os.CreateTemp(dir, name+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := f.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err = f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}

	if err = replaceFile(tmpName, filepath.Join(dir, name)); err != nil {
		return err
	}
	syncDir(dir)
	return nil
}

// replaceFile replaces dst with tmp. POSIX rename is atomic; Windows rename
// cannot replace an existing file, so it falls back to remove+rename, which is
// documented as non-atomic on that platform.
func replaceFile(tmp, dst string) error {
	if runtime.GOOS == "windows" {
		if err := os.Rename(tmp, dst); err == nil {
			return nil
		}
		if err := os.Remove(dst); err != nil && !os.IsNotExist(err) {
			return err
		}
		return os.Rename(tmp, dst)
	}
	return os.Rename(tmp, dst)
}

// syncDir best-effort fsyncs a directory so a rename is durable. Platforms that
// do not support directory fsync return an error which is ignored.
func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

// chmodDir ensures the directory mode is 0700 (best-effort on platforms where
// directory permissions are not meaningful).
func chmodDir(dir string, mode os.FileMode) error {
	return os.Chmod(dir, mode)
}
