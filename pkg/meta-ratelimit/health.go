package metaratelimit

import (
	"errors"
)

// BanStoreHealth describes the trustworthiness of the persistent ban store. It
// is the single source of truth for whether dashboard login is allowed.
type BanStoreHealth uint8

const (
	// BanStoreHealthy means the on-disk data is intact and verified, or the
	// store is freshly initialized.
	BanStoreHealthy BanStoreHealth = iota
	// BanStoreDegraded means persistence is temporarily unavailable (for
	// example a write or fsync failure), but the in-memory rejection state is
	// still valid. Dashboard login stays rejected until the store recovers.
	BanStoreDegraded
	// BanStoreRecoveryRequired means the persisted data cannot be trusted to
	// recover; an explicit local administrator recovery is required.
	BanStoreRecoveryRequired
)

func (h BanStoreHealth) String() string {
	switch h {
	case BanStoreHealthy:
		return "healthy"
	case BanStoreDegraded:
		return "degraded"
	case BanStoreRecoveryRequired:
		return "recovery_required"
	default:
		return "unknown"
	}
}

// Durability reports the outcome of a persistence write.
type Durability uint8

const (
	// DurabilityCommitted means the file was written, fsynced, renamed, and the
	// directory fsync succeeded (or is not applicable on the platform).
	DurabilityCommitted Durability = iota
	// DurabilityUnconfirmed means the rename completed but the directory fsync
	// failed, so the rename is not guaranteed durable across a power loss.
	DurabilityUnconfirmed
	// DurabilityFailed means the write did not complete; the original file was
	// not replaced.
	DurabilityFailed
)

var (
	errRecoveryRequired = errors.New("metaratelimit: ban store recovery required")
	errDegraded         = errors.New("metaratelimit: ban store degraded")
)
