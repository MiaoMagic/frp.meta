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
	// defaultGlobalFailClosedDuration bounds the global login-rejection state
	// activated when persistence is degraded.
	defaultGlobalFailClosedDuration = 15 * time.Minute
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

	health                   BanStoreHealth
	failClosed               *FailClosedState
	globalFailClosedDuration time.Duration

	dirty   bool
	lastErr error

	closeOnce sync.Once
	closeCh   chan struct{}
	doneCh    chan struct{}
}

// OpenBanStore opens (or initializes) a persistent ban store in dir. It creates
// the directory (0700) and the HMAC key file (0600) if absent, loads and
// verifies ban.dat, removes stale temporary files, and starts the write
// coalescer. Corruption of the key or ban.dat puts the store into
// BanStoreRecoveryRequired rather than failing startup. Callers must eventually
// call Close.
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
		dir:                      dir,
		bans:                     make(map[string]Ban),
		maxRecords:               banMaxRecords,
		flushInterval:            defaultFlushInterval,
		now:                      time.Now,
		health:                   BanStoreHealthy,
		globalFailClosedDuration: defaultGlobalFailClosedDuration,
		closeCh:                  make(chan struct{}),
		doneCh:                   make(chan struct{}),
	}

	s.mu.Lock()
	s.initKeyLocked()
	if len(s.key) == 32 {
		if err := s.loadLocked(); err != nil {
			s.markRecoveryRequiredLocked(err.Error())
		}
	}
	s.mu.Unlock()

	s.cleanupTempFiles()
	go s.flushLoop()
	return s, nil
}

// SetGlobalFailClosedDuration overrides the global fail-closed duration (for
// tests and deployments that want a different bound).
func (s *BanStore) SetGlobalFailClosedDuration(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d > 0 {
		s.globalFailClosedDuration = d
	}
}

// initKeyLocked loads or generates the 32-byte HMAC key. On any key problem the
// store is marked BanStoreRecoveryRequired; the key is never silently
// regenerated when ban.dat already exists. Caller holds s.mu.
func (s *BanStore) initKeyLocked() {
	keyPath := filepath.Join(s.dir, keyFileName)
	banPath := filepath.Join(s.dir, banFileName)

	key, err := os.ReadFile(keyPath)
	switch {
	case err == nil:
		if len(key) != 32 {
			s.markRecoveryRequiredLocked("ban key file has invalid length")
			return
		}
		s.key = key
	case errors.Is(err, os.ErrNotExist):
		if _, statErr := os.Stat(banPath); statErr == nil {
			s.markRecoveryRequiredLocked("ban key is missing but ban.dat exists; refusing to regenerate")
			return
		}
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			s.markRecoveryRequiredLocked("cannot generate ban key: " + err.Error())
			return
		}
		if err := writeKeyFile(keyPath, key); err != nil {
			s.markRecoveryRequiredLocked("cannot write ban key: " + err.Error())
			return
		}
		s.key = key
	default:
		s.markRecoveryRequiredLocked("cannot read ban key: " + err.Error())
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

// loadLocked reads and verifies ban.dat. On corruption it preserves the
// original file (renamed to *.corrupt) and returns an error without trusting
// any record. Caller holds s.mu.
func (s *BanStore) loadLocked() error {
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
// later-expiring ban wins). The ban is always added to memory for this-process
// enforcement; when the store is not healthy, a non-nil error is returned so
// persistence failure is never reported as success. The write itself is
// coalesced by the background flusher; use Flush or Close to force durability.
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
		return nil
	}
	s.bans[k] = b
	s.dirty = true

	if s.health != BanStoreHealthy {
		err := s.currentHealthErrorLocked()
		s.lastErr = err
		return err
	}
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

// Health returns the current health state of the persistent store.
func (s *BanStore) Health() BanStoreHealth {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.health
}

// LoginGate reports whether the dashboard login endpoint should be rejected
// because the security store is degraded or awaiting recovery. When blocked it
// returns the expiry (zero for recovery-required, which has no auto-expiry) and
// a reason.
func (s *BanStore) LoginGate(now time.Time) (blocked bool, until time.Time, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch s.health {
	case BanStoreRecoveryRequired:
		return true, time.Time{}, "ban store recovery required"
	case BanStoreDegraded:
		if s.failClosed != nil && !s.failClosed.Expired(now) {
			return true, s.failClosed.ExpiresAt, s.failClosed.Reason
		}
		s.failClosed = nil
		return false, time.Time{}, ""
	default:
		return false, time.Time{}, ""
	}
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

// Recover performs an explicit local administrator recovery. It regenerates a
// usable key if necessary, rewrites a clean authenticated empty store, and
// transitions the store back to BanStoreHealthy. It never deletes preserved
// *.corrupt files.
func (s *BanStore) Recover(reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.key) != 32 {
		keyPath := filepath.Join(s.dir, keyFileName)
		_ = os.Remove(keyPath) // remove a corrupt/missing key before regenerating
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			s.lastErr = err
			return err
		}
		if err := writeKeyFile(keyPath, key); err != nil {
			s.lastErr = err
			return err
		}
		s.key = key
	}

	s.bans = make(map[string]Ban)
	s.health = BanStoreHealthy
	s.failClosed = nil
	s.dirty = true
	if err := s.flushLocked(); err != nil {
		return err
	}
	s.lastErr = nil
	log.Printf("metaratelimit: admin recovered ban store, reason=%q", reason)
	return nil
}

// Flush writes pending bans to disk synchronously and returns any error.
func (s *BanStore) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.flushLocked()
}

// LastError returns the most recent persistence or health error, if any.
func (s *BanStore) LastError() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastErr
}

// flushLocked serializes and atomically writes ban.dat if dirty. It transitions
// the health state based on the durability result. Caller holds s.mu.
func (s *BanStore) flushLocked() error {
	if s.health == BanStoreRecoveryRequired {
		return errRecoveryRequired
	}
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
		s.markDegradedLocked(err.Error())
		return err
	}

	d, err := writeFileAtomic(s.dir, banFileName, data)
	switch d {
	case DurabilityCommitted:
		s.dirty = false
		s.lastErr = nil
		if s.health == BanStoreDegraded {
			s.health = BanStoreHealthy
			s.failClosed = nil
		}
		return nil
	case DurabilityUnconfirmed:
		// The rename succeeded (data is on disk) but directory fsync failed;
		// durability is unconfirmed. In-memory state stays correct and the
		// store degrades; a later flush retries.
		s.dirty = false
		s.lastErr = err
		s.markDegradedLocked(err.Error())
		return err
	default: // DurabilityFailed
		s.lastErr = err
		s.markDegradedLocked(err.Error())
		return err
	}
}

// markDegradedLocked transitions the store to BanStoreDegraded and activates the
// global fail-closed state (unless recovery is required, which is stickier).
func (s *BanStore) markDegradedLocked(reason string) {
	if s.health == BanStoreRecoveryRequired {
		return
	}
	if s.health != BanStoreDegraded {
		log.Printf("metaratelimit: ban store degraded: %s", reason)
	}
	s.health = BanStoreDegraded
	if s.failClosed == nil || !s.failClosed.Active {
		now := s.now()
		s.failClosed = &FailClosedState{
			Active:    true,
			Since:     now,
			ExpiresAt: now.Add(s.globalFailClosedDuration),
			Reason:    reason,
		}
	}
}

// markRecoveryRequiredLocked transitions the store to BanStoreRecoveryRequired.
func (s *BanStore) markRecoveryRequiredLocked(reason string) {
	s.health = BanStoreRecoveryRequired
	s.failClosed = nil
	s.lastErr = errRecoveryRequired
	log.Printf("metaratelimit: ban store recovery required: %s", reason)
}

// currentHealthErrorLocked returns the error describing a non-healthy state.
func (s *BanStore) currentHealthErrorLocked() error {
	switch s.health {
	case BanStoreRecoveryRequired:
		return errRecoveryRequired
	case BanStoreDegraded:
		return errDegraded
	default:
		return nil
	}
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
// atomically replaces the target, and fsyncs the directory. It reports the
// durability outcome. On Windows the final replace is a remove+rename (not
// atomic against concurrent readers); on POSIX it is an atomic rename.
func writeFileAtomic(dir, name string, data []byte) (Durability, error) {
	f, err := os.CreateTemp(dir, name+".tmp-*")
	if err != nil {
		return DurabilityFailed, err
	}
	tmpName := f.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return DurabilityFailed, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return DurabilityFailed, err
	}
	if err := f.Close(); err != nil {
		return DurabilityFailed, err
	}

	if err := replaceFile(tmpName, filepath.Join(dir, name)); err != nil {
		return DurabilityFailed, err
	}
	committed = true

	if err := dirSync(dir); err != nil {
		return DurabilityUnconfirmed, err
	}
	return DurabilityCommitted, nil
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

// syncDir fsyncs a directory so a rename is durable. Directory fsync is not
// meaningful on Windows, so it reports success there. Platforms that do not
// support directory fsync return an error, which is surfaced as
// DurabilityUnconfirmed.
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	if err := d.Sync(); err != nil {
		_ = d.Close()
		return err
	}
	return d.Close()
}

// dirSync is overridable in tests to simulate directory fsync failures.
var dirSync = syncDir

// chmodDir ensures the directory mode is 0700.
func chmodDir(dir string, mode os.FileMode) error {
	return os.Chmod(dir, mode)
}
