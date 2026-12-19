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
}

// Tracker tracks failures per key with bounded memory and automatic expiry.
type Tracker struct {
	mu         sync.Mutex
	entries    map[string]*entry
	thresholds []Threshold
	window     time.Duration
	maxEntries int
	now        func() time.Time
}

type entry struct {
	failures    []time.Time
	lockedUntil time.Time
	lastSeen    time.Time
}

// New returns a Tracker. cfg.Thresholds is copied and sorted.
func New(cfg Config) *Tracker {
	thresholds := append([]Threshold(nil), cfg.Thresholds...)
	sort.Slice(thresholds, func(i, j int) bool { return thresholds[i].Failures < thresholds[j].Failures })
	if cfg.Window <= 0 {
		cfg.Window = 10 * time.Minute
	}
	if cfg.MaxEntries <= 0 {
		cfg.MaxEntries = 100000
	}
	return &Tracker{
		entries:    make(map[string]*entry),
		thresholds: thresholds,
		window:     cfg.Window,
		maxEntries: cfg.MaxEntries,
		now:        time.Now,
	}
}

// RecordFailure records a failure for the given kind/key and returns the lockout
// duration that is now in effect (0 if the key is not locked).
func (t *Tracker) RecordFailure(kind, key string) time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()

	now := t.now()
	e := t.getLocked(kind, key, now)
	if e == nil {
		e = &entry{lastSeen: now}
		t.setLocked(kind, key, e)
	}
	e.lastSeen = now
	e.failures = append(e.failures, now)
	e.failures = prune(e.failures, now.Add(-t.window))

	lockFor := t.lockoutFor(len(e.failures))
	if lockFor > 0 {
		e.lockedUntil = now.Add(lockFor)
	} else {
		e.lockedUntil = time.Time{}
	}
	t.evictLocked()
	return lockFor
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
	e := t.getLocked(kind, key, now)
	if e == nil || e.lockedUntil.IsZero() {
		return 0
	}
	remaining := e.lockedUntil.Sub(now)
	if remaining <= 0 {
		delete(t.entries, kind+"\x00"+key)
		return 0
	}
	return remaining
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

func (t *Tracker) getLocked(kind, key string, now time.Time) *entry {
	return t.entries[kind+"\x00"+key]
}

func (t *Tracker) setLocked(kind, key string, e *entry) {
	t.entries[kind+"\x00"+key] = e
}

// evictLocked keeps memory bounded. Caller must hold t.mu.
func (t *Tracker) evictLocked() {
	if len(t.entries) <= t.maxEntries {
		return
	}
	now := t.now()
	// First drop expired lockouts and stale entries.
	for k, e := range t.entries {
		if !e.lockedUntil.IsZero() && now.After(e.lockedUntil) {
			delete(t.entries, k)
		}
	}
	for len(t.entries) > t.maxEntries {
		var oldestKey string
		var oldest time.Time
		for k, e := range t.entries {
			if oldest.IsZero() || e.lastSeen.Before(oldest) {
				oldest = e.lastSeen
				oldestKey = k
			}
		}
		if oldestKey == "" {
			break
		}
		delete(t.entries, oldestKey)
	}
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
