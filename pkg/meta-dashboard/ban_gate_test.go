package metadashboard

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	metaratelimit "github.com/fatedier/frp/pkg/meta-ratelimit"
)

// TestLoginGateRecoveryRequired verifies that a dashboard whose persistent ban
// store is in recovery-required state rejects login with 503 rather than
// silently accepting it.
func TestLoginGateRecoveryRequired(t *testing.T) {
	dir := t.TempDir()

	// Build a valid store, then corrupt ban.dat so reopening yields
	// BanStoreRecoveryRequired.
	bs, err := metaratelimit.OpenBanStore(dir)
	if err != nil {
		t.Fatalf("OpenBanStore: %v", err)
	}
	now := time.Now()
	_ = bs.RecordBan(metaratelimit.Ban{
		RecordType: metaratelimit.RecordFailClosedBan,
		Source:     "192.0.2.1",
		Reason:     "ip",
		CreatedAt:  now,
		ExpiresAt:  now.Add(time.Hour),
	})
	if err := bs.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	data, err := os.ReadFile(filepath.Join(dir, "ban.dat"))
	if err != nil {
		t.Fatalf("read ban.dat: %v", err)
	}
	data[18] ^= 0xFF
	if err := os.WriteFile(filepath.Join(dir, "ban.dat"), data, 0o600); err != nil {
		t.Fatalf("corrupt write: %v", err)
	}

	cfg := webConfig()
	cfg.RateLimit.BanDir = dir
	d := newTestDashboard(t, cfg)
	defer d.Close()

	rec := doLogin(t, d, "admin", "correct-password")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 login gate for recovery-required store, got %d body=%s", rec.Code, rec.Body.String())
	}
}
