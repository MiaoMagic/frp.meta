package metadashboard

import (
	"sync"
	"time"

	"github.com/fatedier/frp/pkg/util/log"
)

// EventType identifies a security-relevant event.
type EventType string

const (
	EventLoginSuccess      EventType = "login_success"
	EventLoginFailure      EventType = "login_failure"
	EventLoginBlocked      EventType = "login_blocked"
	EventAccountRisk       EventType = "account_risk"
	EventIPRateLimit       EventType = "ip_rate_limit"
	EventCaptchaFailure    EventType = "captcha_failure"
	EventTurnstileFailure  EventType = "turnstile_failure"
	EventWAFDetection      EventType = "waf_detection"
	EventWAFBlock          EventType = "waf_block"
	EventInvalidSession    EventType = "invalid_session"
	EventCSRFFailure       EventType = "csrf_failure"
	EventUntrustedProxyHdr EventType = "untrusted_proxy_header"
)

// SecurityEvent is a single, redacted audit record. It must never carry
// passwords, session IDs, CAPTCHA answers, Turnstile secrets, or full cookies.
type SecurityEvent struct {
	Time     time.Time
	Type     EventType
	ClientIP string
	// Account is a username, recorded only where useful for audit. It never
	// contains credentials.
	Account string
	// Detail carries a non-sensitive description such as a WAF rule name.
	Detail string
}

// eventStore is a bounded ring buffer of security events.
type eventStore struct {
	mu     sync.Mutex
	events []SecurityEvent
	max    int
}

func newEventStore(max int) *eventStore {
	if max <= 0 {
		max = 1024
	}
	return &eventStore{max: max}
}

// record appends an event and mirrors it to the frp log with the same
// redaction guarantees.
func (s *eventStore) record(e SecurityEvent) {
	s.mu.Lock()
	s.events = append(s.events, e)
	if len(s.events) > s.max {
		s.events = append([]SecurityEvent(nil), s.events[len(s.events)-s.max:]...)
	}
	s.mu.Unlock()

	// Structured, redacted log line. Secrets are never interpolated here.
	log.Warnf("dashboard security event: type=%s client_ip=%s account=%s detail=%s",
		e.Type, e.ClientIP, e.Account, e.Detail)
}

func (s *eventStore) snapshot() []SecurityEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]SecurityEvent, len(s.events))
	copy(out, s.events)
	return out
}
