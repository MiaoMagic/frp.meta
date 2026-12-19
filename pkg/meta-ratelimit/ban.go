package metaratelimit

import "time"

// RecordType discriminates the kind of persistent security record stored in the
// ban store. Only fail-closed bans are persisted; ordinary failure counts,
// short cool-downs, sessions, and authentication material are never written.
type RecordType uint8

const (
	// RecordFailClosedBan is a temporary ban issued when the rate limiter is at
	// capacity and cannot safely track a new source without evicting an active
	// lockout.
	RecordFailClosedBan RecordType = 1
)

// Reason codes stored alongside a ban. The reason records which tracker kind
// triggered the fail-closed ban; it is used at startup to restore the ban under
// the same kind.
const (
	ReasonFailClosed = "fail_closed"
)

// Ban is a single persistent, expiring fail-closed ban.
type Ban struct {
	// RecordType discriminates the record (currently only RecordFailClosedBan).
	RecordType RecordType
	// Source is the normalized source identifier, for example a canonical IP
	// address. It must never contain authentication material.
	Source string
	// Reason is a short reason code, for example the tracker kind ("ip").
	Reason string
	// CreatedAt is when the ban was issued.
	CreatedAt time.Time
	// ExpiresAt is when the ban expires. All bans must have an expiry.
	ExpiresAt time.Time
}

// Expired reports whether the ban has expired at now.
func (b Ban) Expired(now time.Time) bool {
	return !now.Before(b.ExpiresAt)
}
