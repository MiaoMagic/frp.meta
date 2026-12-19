package metacaptcha

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBuiltinChallengeLifecycle(t *testing.T) {
	p := NewBuiltinProvider(5 * time.Minute)

	id, question, err := p.NewChallenge()
	if err != nil {
		t.Fatalf("NewChallenge: %v", err)
	}
	if id == "" || question == "" {
		t.Fatalf("expected challenge id and question, got %q %q", id, question)
	}
	if strings.Contains(question, id) {
		t.Fatal("question must not contain the challenge id")
	}

	// Correct answer succeeds exactly once.
	answer := solveQuestion(t, question)
	if err := p.Verify(context.Background(), ChallengeRequest{Token: id, Answer: answer}); err != nil {
		t.Fatalf("expected verify to succeed, got %v", err)
	}
	// Replay is rejected (single use).
	if err := p.Verify(context.Background(), ChallengeRequest{Token: id, Answer: answer}); err == nil {
		t.Fatal("expected replay to be rejected")
	}
}

func TestBuiltinWrongAnswerDestroysChallenge(t *testing.T) {
	p := NewBuiltinProvider(5 * time.Minute)
	id, question, _ := p.NewChallenge()
	if err := p.Verify(context.Background(), ChallengeRequest{Token: id, Answer: "not-the-answer"}); err == nil {
		t.Fatal("expected wrong answer to fail")
	}
	// Even the correct answer must now fail because the challenge is consumed.
	if err := p.Verify(context.Background(), ChallengeRequest{Token: id, Answer: solveQuestion(t, question)}); err == nil {
		t.Fatal("expected challenge to be destroyed after failure")
	}
}

func TestBuiltinExpiry(t *testing.T) {
	p := NewBuiltinProvider(50 * time.Millisecond)
	id, question, _ := p.NewChallenge()
	time.Sleep(80 * time.Millisecond)
	if err := p.Verify(context.Background(), ChallengeRequest{Token: id, Answer: solveQuestion(t, question)}); err == nil {
		t.Fatal("expected expired challenge to be rejected")
	}
}

func TestBuiltinUnknownToken(t *testing.T) {
	p := NewBuiltinProvider(time.Minute)
	if err := p.Verify(context.Background(), ChallengeRequest{Token: "bogus", Answer: "1"}); err == nil {
		t.Fatal("expected unknown token to be rejected")
	}
}

func solveQuestion(t *testing.T, question string) string {
	t.Helper()
	// "What is <left> + <right>?"
	fields := strings.Fields(question) // ["What","is","3","+","7?"]
	if len(fields) < 5 {
		t.Fatalf("unexpected question format: %q", question)
	}
	left := atoi(t, fields[2])
	right := atoi(t, strings.TrimSuffix(fields[4], "?"))
	return itoa(left + right)
}

func atoi(t *testing.T, s string) int {
	t.Helper()
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			t.Fatalf("expected digits, got %q", s)
		}
		n = n*10 + int(c-'0')
	}
	return n
}

func itoa(n int) string {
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

func TestTurnstileVerifySuccessAndReplay(t *testing.T) {
	var seen []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		seen = append(seen, r.Form.Get("response"))
		_ = json.NewEncoder(w).Encode(turnstileResponse{Success: true, Hostname: "example.com", Action: "login"})
	}))
	defer server.Close()

	p := NewTurnstileProvider("secret", "example.com", "login", time.Second)
	p.siteverifyURL = server.URL

	req := ChallengeRequest{Token: "token-1", ClientIP: "1.2.3.4"}
	if err := p.Verify(context.Background(), req); err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if len(seen) != 1 || seen[0] != "token-1" {
		t.Fatalf("expected one siteverify call with token-1, got %v", seen)
	}
	// Replay fails locally without a second siteverify call.
	if err := p.Verify(context.Background(), req); err == nil {
		t.Fatal("expected replay to be rejected")
	}
	if len(seen) != 1 {
		t.Fatalf("expected no extra siteverify call on replay, got %d", len(seen))
	}
}

func TestTurnstileHostnameMismatch(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(turnstileResponse{Success: true, Hostname: "evil.example.com", Action: "login"})
	}))
	defer server.Close()

	p := NewTurnstileProvider("secret", "example.com", "login", time.Second)
	p.siteverifyURL = server.URL
	if err := p.Verify(context.Background(), ChallengeRequest{Token: "token"}); err == nil {
		t.Fatal("expected hostname mismatch to fail")
	}
}

func TestTurnstileFailClosed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	p := NewTurnstileProvider("secret", "", "", time.Second)
	p.siteverifyURL = server.URL
	if err := p.Verify(context.Background(), ChallengeRequest{Token: "token"}); err == nil {
		t.Fatal("expected verification service failure to fail closed")
	}
}

func TestTurnstileMissingToken(t *testing.T) {
	p := NewTurnstileProvider("secret", "", "", time.Second)
	if err := p.Verify(context.Background(), ChallengeRequest{}); err == nil {
		t.Fatal("expected missing token to be rejected")
	}
}
