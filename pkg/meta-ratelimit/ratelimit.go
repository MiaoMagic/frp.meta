// Package metaratelimit implements bounded, sliding-window failure tracking with
// progressive lockout for the frps web login. It tracks failures per key (for
// example an IP address or an account) and supports independent failure
// categories such as login, CAPTCHA, and Turnstile. All state expires
// automatically; no key is ever locked permanently.
package metaratelimit

import (
	"sort"
	"sync"
	"time"
)

// Threshold maps a cumulative failure count to a lockout duration.
type Threshold struct {
	Failures int
	Lockout  time.Duration
}

// Config configures a Tracker.
type Config struct {
	// Thresholds are evaluated in ascending failure order; reaching a given
	// failure count triggers its lockout duration.
	Thresholds []Threshold
	// Window is the period over which failures are counted.
	Window time.Duration
	// MaxEntries bounds total tracked keys (all kinds combined).
	MaxEntries int
	// BanStore, when non-nil, persists fail-closed bans and restores them at
	// startup. The caller owns the store's lifecycle.
	BanStore *BanStore
	// FailClosedLockout is the ban duration applied to a fail-closed source.
	// Defaults to 15 minutes when <= 0.
	FailClosedLockout time.Duration
}

// Tracker tracks failures per key with bounded memory and automatic expiry.
type Tracker struct {
	mu         sync.Mutex
	entries    map[string]*entry
	thresholds []Threshold
	window     time.Duration
	maxEntries int
	now        func() time.Time

	banStore          *BanStore
	failClosedLockout time.Duration
	banStoreErr       error
}

type entry struct {
	failures    []time.Time
	lockedUntil time.Time
	lastSeen    time.Time
}

// defaultFailClosedLockout is the default ban duration applied to a fail-closed
// source. It is returned by RecordFailure as a positive duration so callers
// reject the attempt, and is persisted when a BanStore is configured.
const defaultFailClosedLockout = 15 * time.Minute

// New returns a Tracker. cfg.Thresholds is copied and sorted. When cfg.BanStore
// is non-nil, active persisted bans are restored into the tracker.
func New(cfg Config) *Tracker {
	thresholds := append([]Threshold(nil), cfg.Thresholds...)
	sort.Slice(thresholds, func(i, j int) bool { return thresholds[i].Failures < thresholds[j].Failures })
	if cfg.Window <= 0 {
		cfg.Window = 10 * time.Minute
	}
	if cfg.MaxEntries <= 0 {
		cfg.MaxEntries = 100000
	}
	failClosedLockout := cfg.FailClosedLockout
	if failClosedLockout <= 0 {
		failClosedLockout = defaultFailClosedLockout
	}
	t := &Tracker{
		entries:           make(map[string]*entry),
		thresholds:        thresholds,
		window:            cfg.Window,
		maxEntries:        cfg.MaxEntries,
		now:               time.Now,
		banStore:          cfg.BanStore,
		failClosedLockout: failClosedLockout,
	}
	return t
}

// RecordFailure records a failure for the given kind/key and returns the lockout
// duration that is now in effect (0 if the key is not locked). When the tracker
// is full of active lockout records, a new source is fail-closed: the failure is
// not stored and a positive failClosedLockout is returned so the caller rejects
// the attempt rather than evicting a live lockout.
func (t *Tracker) RecordFailure(kind, key string) time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()

	now := t.now()
	id := kind + "\x00" + key

	if e, ok := t.entries[id]; ok {
		e.lastSeen = now
		e.failures = append(e.failures, now)
		e.failures = prune(e.failures, now.Add(-t.window))
		return t.setLockout(e, now)
	}

	// New key: make room without evicting any active lockout record.
	if len(t.entries) >= t.maxEntries && !t.makeRoomLocked(now) {
		if t.banStore != nil {
			ban := Ban{
				RecordType: RecordFailClosedBan,
				Source:     key,
				Reason:     kind,
				CreatedAt:  now,
				ExpiresAt:  now.Add(t.failClosedLockout),
			}
			if err := t.banStore.RecordBan(ban); err != nil {
				// Never ignore the error: surface it so the caller can observe
				// that persistence is degraded. The ban store's own health state
				// activates the global login gate.
				t.banStoreErr = err
			}
		}
		return t.failClosedLockout
	}

	e := &entry{lastSeen: now, failures: []time.Time{now}}
	e.failures = prune(e.failures, now.Add(-t.window))
	t.entries[id] = e
	return t.setLockout(e, now)
}

// Locked reports whether kind/key is currently locked.
func (t *Tracker) Locked(kind, key string) bool {
	return t.LockRemaining(kind, key) > 0
}

// LockRemaining returns the remaining lockout duration (0 when not locked).
// Expired lockouts are cleared on access.
func (t *Tracker) LockRemaining(kind, key string) time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()

	now := t.now()
	id := kind + "\x00" + key
	e := t.entries[id]
	if e != nil && !e.lockedUntil.IsZero() {
		remaining := e.lockedUntil.Sub(now)
		if remaining > 0 {
			return remaining
		}
		delete(t.entries, id)
	}

	// Fall back to the persistent ban store (fail-closed bans survive restart).
	if t.banStore != nil {
		if b, ok := t.banStore.ActiveBan(kind, key, now); ok {
			return b.ExpiresAt.Sub(now)
		}
	}
	return 0
}

// Reset clears all failure state for kind/key.
func (t *Tracker) Reset(kind, key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.entries, kind+"\x00"+key)
}

// Count returns the number of tracked keys.
func (t *Tracker) Count() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.entries)
}

// BanStoreError returns the most recent persistence or health error from the
// underlying ban store, or nil. Persistence failures never silently pretend to
// have succeeded.
func (t *Tracker) BanStoreError() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.banStoreErr != nil {
		return t.banStoreErr
	}
	if t.banStore != nil {
		return t.banStore.LastError()
	}
	return nil
}

// LoginGate reports whether dashboard login should be rejected because the
// persistent ban store is degraded or awaiting recovery.
func (t *Tracker) LoginGate(now time.Time) (bool, time.Time, string) {
	if t.banStore == nil {
		return false, time.Time{}, ""
	}
	return t.banStore.LoginGate(now)
}

func (t *Tracker) lockoutFor(failures int) time.Duration {
	var lock time.Duration
	for _, th := range t.thresholds {
		if failures >= th.Failures {
			lock = th.Lockout
		} else {
			break
		}
	}
	return lock
}

// setLockout computes and stores the lockout for an entry's current failure
// count and returns the duration now in effect. An existing active lockout
// (for example a restored persistent ban) is never shortened by a new failure.
func (t *Tracker) setLockout(e *entry, now time.Time) time.Duration {
	lockFor := t.lockoutFor(len(e.failures))
	if lockFor > 0 {
		e.lockedUntil = now.Add(lockFor)
		return lockFor
	}
	if !e.lockedUntil.IsZero() && now.Before(e.lockedUntil) {
		return e.lockedUntil.Sub(now)
	}
	e.lockedUntil = time.Time{}
	return 0
}

// makeRoomLocked frees space for a new entry following the eviction priority:
//  1. expired entries (stale and not blocking);
//  2. non-blocked entries, oldest first;
//  3. reject (return false) when only active lockout records remain.
//
// It never evicts an entry with an active lockout. Caller must hold t.mu.
func (t *Tracker) makeRoomLocked(now time.Time) bool {
	// 1. Expired entries.
	for id, e := range t.entries {
		if !t.isBlockedLocked(e, now) && t.isStaleLocked(e, now) {
			delete(t.entries, id)
		}
	}
	if len(t.entries) < t.maxEntries {
		return true
	}

	// 2. Non-blocked entries, oldest first.
	for len(t.entries) >= t.maxEntries {
		oldestID, ok := t.oldestNonBlockedLocked(now)
		if !ok {
			// 3. Only active lockout records remain; fail closed.
			return false
		}
		delete(t.entries, oldestID)
	}
	return true
}

// isBlockedLocked reports whether an entry currently has an active lockout.
func (t *Tracker) isBlockedLocked(e *entry, now time.Time) bool {
	return !e.lockedUntil.IsZero() && now.Before(e.lockedUntil)
}

// isStaleLocked reports whether an entry has no recent activity and can be
// dropped as expired.
func (t *Tracker) isStaleLocked(e *entry, now time.Time) bool {
	return now.Sub(e.lastSeen) >= t.window
}

// oldestNonBlockedLocked returns the key of the non-blocked entry with the
// oldest lastSeen time, or ok=false when no non-blocked entry exists.
func (t *Tracker) oldestNonBlockedLocked(now time.Time) (string, bool) {
	var oldestID string
	var oldest time.Time
	for id, e := range t.entries {
		if t.isBlockedLocked(e, now) {
			continue
		}
		if oldestID == "" || e.lastSeen.Before(oldest) {
			oldest = e.lastSeen
			oldestID = id
		}
	}
	return oldestID, oldestID != ""
}

// prune removes timestamps older than cutoff, preserving order.
func prune(ts []time.Time, cutoff time.Time) []time.Time {
	i := 0
	for i < len(ts) && ts[i].Before(cutoff) {
		i++
	}
	if i == 0 {
		return ts
	}
	out := make([]time.Time, len(ts)-i)
	copy(out, ts[i:])
	return out
}

// FixedWindowLimiter is a bounded, fixed-window counter used to independently
// rate-limit high-frequency endpoints such as challenge issuance.
type FixedWindowLimiter struct {
	mu         sync.Mutex
	windows    map[string]*fixedWindow
	max        int
	window     time.Duration
	maxEntries int
	now        func() time.Time
}

type fixedWindow struct {
	start time.Time
	count int
}

// NewFixedWindowLimiter returns a limiter allowing max requests per window per
// key. maxEntries bounds memory.
func NewFixedWindowLimiter(max int, window time.Duration, maxEntries int) *FixedWindowLimiter {
	if max <= 0 {
		max = 60
	}
	if window <= 0 {
		window = time.Minute
	}
	if maxEntries <= 0 {
		maxEntries = 100000
	}
	return &FixedWindowLimiter{
		windows:    make(map[string]*fixedWindow),
		max:        max,
		window:     window,
		maxEntries: maxEntries,
		now:        time.Now,
	}
}

// Allow reports whether the request is within the rate limit and records it.
func (l *FixedWindowLimiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	w, ok := l.windows[key]
	if !ok || now.Sub(w.start) >= l.window {
		w = &fixedWindow{start: now}
		l.windows[key] = w
	}
	if w.count >= l.max {
		return false
	}
	w.count++

	if len(l.windows) > l.maxEntries {
		l.evictLocked(now)
	}
	return true
}

func (l *FixedWindowLimiter) evictLocked(now time.Time) {
	for k, w := range l.windows {
		if now.Sub(w.start) >= l.window {
			delete(l.windows, k)
		}
	}
	for len(l.windows) > l.maxEntries {
		var oldestKey string
		var oldest time.Time
		for k, w := range l.windows {
			if oldest.IsZero() || w.start.Before(oldest) {
				oldest = w.start
				oldestKey = k
			}
		}
		if oldestKey == "" {
			break
		}
		delete(l.windows, oldestKey)
	}
}
