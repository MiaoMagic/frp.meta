package metadashboard

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func testAssets() fstest.MapFS {
	return fstest.MapFS{
		"login/index.html": &fstest.MapFile{Data: []byte("<!DOCTYPE html><html>__BASE_PATH__ __ASSETS__</html>")},
		"assets/login.js":  &fstest.MapFile{Data: []byte("// login")},
	}
}

func newTestDashboard(t *testing.T, cfg Config) *Dashboard {
	t.Helper()
	if cfg.Session.IdleTimeout == 0 {
		cfg.Session.IdleTimeout = 30 * time.Minute
	}
	if cfg.Session.AbsoluteTimeout == 0 {
		cfg.Session.AbsoluteTimeout = time.Hour
	}
	d, err := New(cfg, testAssets())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return d
}

func webConfig() Config {
	return Config{
		AuthMode: AuthModeWeb,
		Username: "admin",
		Password: "correct-password",
		BasePath: "/",
		Session: SessionConfig{
			IdleTimeout:     30 * time.Minute,
			AbsoluteTimeout: time.Hour,
		},
		RateLimit: RateLimitConfig{
			Thresholds: []Threshold{
				{Failures: 5, Lockout: 15 * time.Minute},
				{Failures: 10, Lockout: time.Hour},
			},
			Window: 10 * time.Minute,
		},
	}
}

func doLogin(t *testing.T, d *Dashboard, username, password string) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"username": username, "password": password})
	req := httptest.NewRequest(http.MethodPost, "/meta/api/login", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	d.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rec, req)
	return rec
}

func sessionCookie(rec *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == CookieName {
			return c
		}
	}
	return nil
}

func TestWebLoginRedirectAndFlow(t *testing.T) {
	d := newTestDashboard(t, webConfig())
	handler := d.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))

	// Anonymous HTML request redirects to login.
	req := httptest.NewRequest(http.MethodGet, "/static/", nil)
	req.Header.Set("Accept", "text/html")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("expected redirect, got %d", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/meta/login" {
		t.Fatalf("expected login redirect, got %q", loc)
	}

	// Anonymous API request returns 401 JSON.
	req = httptest.NewRequest(http.MethodGet, "/api/serverinfo", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "unauthorized") {
		t.Fatalf("expected JSON 401 body, got %q", rec.Body.String())
	}

	// Login page is public.
	req = httptest.NewRequest(http.MethodGet, "/meta/login", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected login page 200, got %d", rec.Code)
	}
	if got := rec.Header().Get("Content-Security-Policy"); got == "" {
		t.Fatal("expected CSP header on login page")
	}

	// Successful login sets a session cookie.
	rec = doLogin(t, d, "admin", "correct-password")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected login success, got %d body=%s", rec.Code, rec.Body.String())
	}
	cookie := sessionCookie(rec)
	if cookie == nil {
		t.Fatal("expected session cookie")
	}
	if !cookie.HttpOnly {
		t.Fatal("expected HttpOnly session cookie")
	}
	if cookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("expected SameSite=Lax, got %v", cookie.SameSite)
	}

	// Authenticated request reaches the protected handler.
	req = httptest.NewRequest(http.MethodGet, "/api/serverinfo", nil)
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "ok" {
		t.Fatalf("expected authenticated pass-through, got %d %q", rec.Code, rec.Body.String())
	}
}

func TestWebLoginWrongPasswordGeneric(t *testing.T) {
	d := newTestDashboard(t, webConfig())
	rec := doLogin(t, d, "admin", "wrong")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
	// Message must not reveal account existence.
	if strings.Contains(strings.ToLower(rec.Body.String()), "account") {
		t.Fatalf("error message leaks account existence: %q", rec.Body.String())
	}
}

func TestWebLoginLockout(t *testing.T) {
	d := newTestDashboard(t, webConfig())
	handler := d.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))

	var last *httptest.ResponseRecorder
	for i := 0; i < 6; i++ {
		last = doLogin(t, d, "admin", "wrong")
	}
	if last.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after repeated failures, got %d", last.Code)
	}
	// Correct password is also blocked while the IP is locked.
	rec := doLogin(t, d, "admin", "correct-password")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected lockout to block correct password, got %d", rec.Code)
	}
	_ = handler
}

func TestLogoutDestroysSession(t *testing.T) {
	d := newTestDashboard(t, webConfig())
	handler := d.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))

	rec := doLogin(t, d, "admin", "correct-password")
	cookie := sessionCookie(rec)

	req := httptest.NewRequest(http.MethodGet, "/meta/logout", nil)
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("expected logout redirect, got %d", rec.Code)
	}

	// The old session must no longer authenticate.
	req = httptest.NewRequest(http.MethodGet, "/api/serverinfo", nil)
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected session to be invalid after logout, got %d", rec.Code)
	}
}

func TestCSRFProtection(t *testing.T) {
	d := newTestDashboard(t, webConfig())
	handler := d.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	cookie := sessionCookie(doLogin(t, d, "admin", "correct-password"))

	// Mismatched Origin is rejected.
	req := httptest.NewRequest(http.MethodPost, "/api/v2/system/prune", nil)
	req.AddCookie(cookie)
	req.Header.Set("Origin", "http://evil.example.com")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected CSRF rejection, got %d", rec.Code)
	}

	// Matching Origin passes.
	req = httptest.NewRequest(http.MethodPost, "/api/v2/system/prune", nil)
	req.AddCookie(cookie)
	req.Header.Set("Origin", "http://example.com")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected same-origin POST to pass, got %d", rec.Code)
	}

	// GET requests are never CSRF-checked.
	req = httptest.NewRequest(http.MethodGet, "/api/serverinfo", nil)
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected GET to pass, got %d", rec.Code)
	}
}

func TestCaptchaRequired(t *testing.T) {
	cfg := webConfig()
	cfg.Challenge = ChallengeConfig{Type: ChallengeCaptcha, TTL: time.Minute}
	d := newTestDashboard(t, cfg)

	// Login without a challenge fails.
	rec := doLogin(t, d, "admin", "correct-password")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected challenge failure, got %d", rec.Code)
	}

	// Obtain a challenge and answer it correctly.
	handler := d.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	req := httptest.NewRequest(http.MethodGet, "/meta/api/challenge", nil)
	chRec := httptest.NewRecorder()
	handler.ServeHTTP(chRec, req)
	var ch challengeResponse
	if err := json.Unmarshal(chRec.Body.Bytes(), &ch); err != nil {
		t.Fatalf("challenge response: %v", err)
	}
	if ch.Type != "captcha" || ch.ChallengeID == "" || ch.Question == "" {
		t.Fatalf("unexpected challenge response: %+v", ch)
	}
	answer := solveTestQuestion(t, ch.Question)

	body, _ := json.Marshal(map[string]string{
		"username": "admin", "password": "correct-password",
		"challengeId": ch.ChallengeID, "challengeAnswer": answer,
	})
	req = httptest.NewRequest(http.MethodPost, "/meta/api/login", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected login with valid challenge to succeed, got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestWAFProtectBlocks(t *testing.T) {
	cfg := webConfig()
	cfg.WAF = WAFConfig{Mode: "protect", MaxBodyBytes: 0}
	d := newTestDashboard(t, cfg)
	handler := d.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/?q=1%27+OR+1%3D1--", nil)
	req.Header.Set("User-Agent", "curl/8.0")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected WAF block, got %d", rec.Code)
	}
}

func TestWAFProtectOversizedReturns413(t *testing.T) {
	cfg := webConfig()
	cfg.WAF = WAFConfig{Mode: "protect", MaxBodyBytes: 1024}
	d := newTestDashboard(t, cfg)

	var reached bool
	handler := d.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/api/proxies", strings.NewReader(strings.Repeat("a", 2048)))
	req.Header.Set("User-Agent", "curl/8.0")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized body, got %d", rec.Code)
	}
	if reached {
		t.Fatal("oversized request must not reach the original dashboard handler")
	}
}

func TestWAFMonitorOversizedDoesNotBlock(t *testing.T) {
	cfg := webConfig()
	cfg.WAF = WAFConfig{Mode: "monitor", MaxBodyBytes: 1024}
	d := newTestDashboard(t, cfg)

	cookie := sessionCookie(doLogin(t, d, "admin", "correct-password"))

	var reached bool
	handler := d.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		// Downstream must observe the complete, untruncated body.
		body, _ := io.ReadAll(r.Body)
		if len(body) != 2048 {
			t.Errorf("monitor mode truncated body: got %d bytes, want 2048", len(body))
		}
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/api/proxies", strings.NewReader(strings.Repeat("a", 2048)))
	req.AddCookie(cookie)
	req.Header.Set("User-Agent", "curl/8.0")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected monitor mode to pass oversized body, got %d", rec.Code)
	}
	if !reached {
		t.Fatal("monitor mode must reach the original dashboard handler")
	}
}

func TestWAFMonitorDoesNotBlock(t *testing.T) {
	cfg := webConfig()
	cfg.WAF = WAFConfig{Mode: "monitor", MaxBodyBytes: 0}
	d := newTestDashboard(t, cfg)
	handler := d.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	cookie := sessionCookie(doLogin(t, d, "admin", "correct-password"))
	req := httptest.NewRequest(http.MethodGet, "/?q=1%27+OR+1%3D1--", nil)
	req.AddCookie(cookie)
	req.Header.Set("User-Agent", "curl/8.0")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected monitor mode to pass, got %d", rec.Code)
	}
	if len(d.Events()) == 0 {
		t.Fatal("expected security events in monitor mode")
	}
}

func TestSecurityHeaders(t *testing.T) {
	d := newTestDashboard(t, webConfig())
	handler := d.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))

	req := httptest.NewRequest(http.MethodGet, "/meta/login", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	for _, h := range []string{"X-Content-Type-Options", "Referrer-Policy", "X-Frame-Options"} {
		if rec.Header().Get(h) == "" {
			t.Fatalf("expected %s header", h)
		}
	}
}

func TestBasicModePassesThrough(t *testing.T) {
	d := newTestDashboard(t, Config{AuthMode: AuthModeBasic})
	handler := d.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	req := httptest.NewRequest(http.MethodGet, "/api/serverinfo", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected pass-through in basic mode, got %d", rec.Code)
	}
}

func solveTestQuestion(t *testing.T, q string) string {
	t.Helper()
	fields := strings.Fields(q)
	if len(fields) < 5 {
		t.Fatalf("bad question: %q", q)
	}
	left := fields[2]
	right := strings.TrimSuffix(fields[4], "?")
	a, b := parseSmallInt(t, left), parseSmallInt(t, right)
	return itoaSmall(a + b)
}

func parseSmallInt(t *testing.T, s string) int {
	t.Helper()
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}

func itoaSmall(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
