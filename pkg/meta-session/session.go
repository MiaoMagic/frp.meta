// Package metasesion provides a bounded, in-memory session store for the
// frp.meta web login. Session IDs are high-entropy values generated with
// crypto/rand and are never persisted; a server restart therefore invalidates
// every session. The store enforces both idle and absolute expiration.
package metasesion

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"sync"
	"time"
)

// ErrSessionNotFound is returned when a session ID is unknown or expired.
var ErrSessionNotFound = errors.New("metasesion: session not found")

// Session is a single authenticated browser session.
type Session struct {
	// ID is the high-entropy session identifier.
	ID string
	// Username is the authenticated administrator username.
	Username string
	// CreatedAt is when the session was created (or last rotated from).
	CreatedAt time.Time
	// LastSeen is the last time the session was touched.
	LastSeen time.Time
	// ExpiresAt is the absolute expiration time.
	ExpiresAt time.Time

	idleTimeout     time.Duration
	absoluteTimeout time.Duration
}

// Expired reports whether the session has exceeded its idle or absolute limit
// as of now.
func (s *Session) Expired(now time.Time) bool {
	if now.After(s.ExpiresAt) {
		return true
	}
	return now.Sub(s.LastSeen) > s.idleTimeout
}

// Store is a concurrency-safe in-memory session store.
type Store struct {
	mu              sync.Mutex
	sessions        map[string]*Session
	idleTimeout     time.Duration
	absoluteTimeout time.Duration
	maxSessions     int
	now             func() time.Time
}

// NewStore returns an empty store. maxSessions bounds memory; when zero a sane
// default is applied.
func NewStore(idleTimeout, absoluteTimeout time.Duration, maxSessions int) *Store {
	if maxSessions <= 0 {
		maxSessions = 4096
	}
	return &Store{
		sessions:        make(map[string]*Session),
		idleTimeout:     idleTimeout,
		absoluteTimeout: absoluteTimeout,
		maxSessions:     maxSessions,
		now:             time.Now,
	}
}

// New creates a session for username.
func (s *Store) New(username string) (*Session, error) {
	id, err := newID()
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.evictLocked()

	now := s.now()
	sess := &Session{
		ID:              id,
		Username:        username,
		CreatedAt:       now,
		LastSeen:        now,
		ExpiresAt:       now.Add(s.absoluteTimeout),
		idleTimeout:     s.idleTimeout,
		absoluteTimeout: s.absoluteTimeout,
	}
	s.sessions[id] = sess
	return sess, nil
}

// Get returns the session for id if it exists and has not expired, touching its
// idle timer. The returned session is a copy so callers cannot mutate the
// store's internal state without going through the Store methods.
func (s *Store) Get(id string) (*Session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	sess, ok := s.sessions[id]
	if !ok {
		return nil, false
	}
	now := s.now()
	if sess.Expired(now) {
		delete(s.sessions, id)
		return nil, false
	}
	sess.LastSeen = now
	return cloneSession(sess), true
}

// Rotate issues a new session ID for the session previously identified by
// oldID, preserving its username and creation time. It is used after login to
// defend against session fixation. The old ID is destroyed.
func (s *Store) Rotate(oldID string) (*Session, error) {
	newID, err := newID()
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	old, ok := s.sessions[oldID]
	if !ok {
		return nil, ErrSessionNotFound
	}
	now := s.now()
	if old.Expired(now) {
		delete(s.sessions, oldID)
		return nil, ErrSessionNotFound
	}

	delete(s.sessions, oldID)
	rotated := &Session{
		ID:              newID,
		Username:        old.Username,
		CreatedAt:       old.CreatedAt,
		LastSeen:        now,
		ExpiresAt:       old.ExpiresAt,
		idleTimeout:     old.idleTimeout,
		absoluteTimeout: old.absoluteTimeout,
	}
	s.sessions[newID] = rotated
	return cloneSession(rotated), nil
}

// Delete removes a session, if present.
func (s *Store) Delete(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, id)
}

// Len returns the number of live sessions. Expired sessions are not reaped
// here; callers wanting an exact count should use GC.
func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions)
}

// GC removes expired sessions and returns the number removed.
func (s *Store) GC() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	removed := 0
	for id, sess := range s.sessions {
		if sess.Expired(now) {
			delete(s.sessions, id)
			removed++
		}
	}
	return removed
}

// evictLocked removes expired sessions and, if still over the bound, evicts the
// sessions closest to expiration first. Caller must hold s.mu.
func (s *Store) evictLocked() {
	now := s.now()
	for id, sess := range s.sessions {
		if sess.Expired(now) {
			delete(s.sessions, id)
		}
	}
	for len(s.sessions) >= s.maxSessions {
		var oldestID string
		var oldest *Session
		for id, sess := range s.sessions {
			if oldest == nil || sess.ExpiresAt.Before(oldest.ExpiresAt) {
				oldest = sess
				oldestID = id
			}
		}
		if oldestID == "" {
			break
		}
		delete(s.sessions, oldestID)
	}
}

func cloneSession(s *Session) *Session {
	if s == nil {
		return nil
	}
	c := *s
	return &c
}

// newID returns a 256-bit session identifier encoded with base64url.
func newID() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
