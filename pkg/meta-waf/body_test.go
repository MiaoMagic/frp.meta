package metawaf

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func inspectBodyOnly(e *Engine, r *http.Request) ([]Finding, []byte, error) {
	findings := e.Inspect(r)
	data, err := io.ReadAll(r.Body)
	return findings, data, err
}

func TestBodySmallerThanLimitPreserved(t *testing.T) {
	e := New(ModeMonitor, 1024)
	original := []byte("hello world")
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(original))
	req.Header.Set("User-Agent", "Mozilla/5.0")

	_, got, err := inspectBodyOnly(e, req)
	if err != nil {
		t.Fatalf("downstream read error: %v", err)
	}
	if !bytes.Equal(got, original) {
		t.Fatalf("body mismatch: got %q want %q", got, original)
	}
}

func TestBodyEqualToLimitNotOversized(t *testing.T) {
	e := New(ModeMonitor, 10)
	original := []byte("0123456789") // exactly 10 bytes
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(original))
	req.Header.Set("User-Agent", "Mozilla/5.0")

	findings, got, err := inspectBodyOnly(e, req)
	if err != nil {
		t.Fatalf("downstream read error: %v", err)
	}
	if HasFinding(findings, RuleOversizedRequest) {
		t.Fatalf("body at exactly the limit must not be oversized: %v", findings)
	}
	if !bytes.Equal(got, original) {
		t.Fatalf("body mismatch: got %q want %q", got, original)
	}
}

func TestBodyOverLimitDetectedAndPreserved(t *testing.T) {
	e := New(ModeProtect, 10)
	original := []byte("0123456789XYZ") // 13 bytes, over limit of 10
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(original))
	req.Header.Set("User-Agent", "Mozilla/5.0")

	findings, got, err := inspectBodyOnly(e, req)
	if err != nil {
		t.Fatalf("downstream read error: %v", err)
	}
	if !HasFinding(findings, RuleOversizedRequest) {
		t.Fatalf("expected oversized_request finding, got %v", findings)
	}
	if !bytes.Equal(got, original) {
		t.Fatalf("oversized body must still be preserved byte-for-byte, got %q want %q", got, original)
	}
}

func TestMonitorDoesNotModifyContentLength(t *testing.T) {
	e := New(ModeMonitor, 1024)
	original := []byte(strings.Repeat("a", 4096))
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(original))
	req.Header.Set("User-Agent", "Mozilla/5.0")
	before := req.ContentLength

	_, got, err := inspectBodyOnly(e, req)
	if err != nil {
		t.Fatalf("downstream read error: %v", err)
	}
	if req.ContentLength != before {
		t.Fatalf("ContentLength must not change: before=%d after=%d", before, req.ContentLength)
	}
	if !bytes.Equal(got, original) {
		t.Fatal("monitor mode must preserve the full original body")
	}
}

func TestChunkedRequestPreserved(t *testing.T) {
	e := New(ModeMonitor, 10)
	original := []byte("0123456789ABCDEF") // 16 bytes
	// io.NopCloser wraps a type httptest does not recognize, so ContentLength
	// is left as -1 (chunked / unknown length).
	req := httptest.NewRequest(http.MethodPost, "/", io.NopCloser(strings.NewReader(string(original))))
	req.Header.Set("User-Agent", "Mozilla/5.0")
	if req.ContentLength != -1 {
		t.Fatalf("expected ContentLength -1, got %d", req.ContentLength)
	}

	findings, got, err := inspectBodyOnly(e, req)
	if err != nil {
		t.Fatalf("downstream read error: %v", err)
	}
	if !HasFinding(findings, RuleOversizedRequest) {
		t.Fatalf("expected oversized finding for chunked body, got %v", findings)
	}
	if !bytes.Equal(got, original) {
		t.Fatalf("chunked body must be preserved, got %q want %q", got, original)
	}
}

type failingReader struct {
	data []byte
	err  error
	read bool
}

func (r *failingReader) Read(p []byte) (int, error) {
	if r.read {
		return 0, r.err
	}
	r.read = true
	n := copy(p, r.data)
	return n, r.err
}

func TestBodyReadErrorPreserved(t *testing.T) {
	e := New(ModeMonitor, 1024)
	injected := errors.New("injected read failure")
	payload := []byte("partial-body-data")
	req := httptest.NewRequest(http.MethodPost, "/", &failingReader{data: payload, err: injected})
	req.Header.Set("User-Agent", "Mozilla/5.0")

	_, got, err := inspectBodyOnly(e, req)
	if !bytes.Equal(got, payload) {
		t.Fatalf("partial body must be preserved, got %q want %q", got, payload)
	}
	if !errors.Is(err, injected) {
		t.Fatalf("downstream must observe the original read error, got %v", err)
	}
}

// oneShotErrorReader returns data and a non-EOF error in a single Read, then
// returns EOF on all subsequent reads (it never repeats the error). This is the
// exact case F003 must preserve.
type oneShotErrorReader struct {
	data []byte
	err  error
	done bool
}

func (r *oneShotErrorReader) Read(p []byte) (int, error) {
	if r.done {
		return 0, io.EOF
	}
	r.done = true
	n := copy(p, r.data)
	return n, r.err
}

func TestOneShotErrorPreservedOnce(t *testing.T) {
	e := New(ModeMonitor, 1024)
	injected := errors.New("one-shot failure")
	payload := []byte("one-shot-data")
	req := httptest.NewRequest(http.MethodPost, "/", &oneShotErrorReader{data: payload, err: injected})
	req.Header.Set("User-Agent", "Mozilla/5.0")

	_, got, err := inspectBodyOnly(e, req)
	// The full data read before the error must be preserved.
	if !bytes.Equal(got, payload) {
		t.Fatalf("one-shot data must be preserved, got %q want %q", got, payload)
	}
	// The original error must be observable.
	if !errors.Is(err, injected) {
		t.Fatalf("downstream must observe the one-shot error, got %v", err)
	}
}

func TestOneShotErrorNotRepeated(t *testing.T) {
	e := New(ModeMonitor, 1024)
	injected := errors.New("one-shot failure")
	payload := []byte("one-shot-data")
	req := httptest.NewRequest(http.MethodPost, "/", &oneShotErrorReader{data: payload, err: injected})
	req.Header.Set("User-Agent", "Mozilla/5.0")

	_ = e.Inspect(req)

	// A downstream that keeps reading after the error must not observe the
	// same error a second time; it should reach EOF after the replayed error.
	buf := make([]byte, 64)
	seen := 0
	for {
		n, err := req.Body.Read(buf)
		if err != nil {
			if errors.Is(err, injected) {
				seen++
			}
			if err == io.EOF {
				break
			}
			if errors.Is(err, injected) && seen > 1 {
				t.Fatalf("one-shot error was repeated %d times", seen)
			}
		}
		if n == 0 {
			continue
		}
	}
	if seen != 1 {
		t.Fatalf("expected the one-shot error exactly once, got %d", seen)
	}
}

func TestEmptyBody(t *testing.T) {
	e := New(ModeMonitor, 1024)
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")

	findings, got, err := inspectBodyOnly(e, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected no findings for empty body, got %v", findings)
	}
	if len(got) != 0 {
		t.Fatalf("expected empty body, got %q", got)
	}
}

func TestDownstreamFullReadAfterInspection(t *testing.T) {
	e := New(ModeMonitor, 5)
	original := []byte("abcdefghijklmnopqrstuvwxyz") // 26 bytes, limit 5
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(original))
	req.Header.Set("User-Agent", "Mozilla/5.0")

	_, got, err := inspectBodyOnly(e, req)
	if err != nil {
		t.Fatalf("downstream read error: %v", err)
	}
	if !bytes.Equal(got, original) {
		t.Fatalf("downstream must read the complete original body, got %q want %q", got, original)
	}
}

func TestGetBodyRemainsFullOriginal(t *testing.T) {
	e := New(ModeMonitor, 5)
	original := []byte("abcdefghijklmnopqrstuvwxyz")
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(original))
	req.Header.Set("User-Agent", "Mozilla/5.0")
	// Manually install a GetBody so we can assert Inspect does not clobber it.
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(original)), nil
	}

	_ = e.Inspect(req)
	if req.GetBody == nil {
		t.Fatal("GetBody must remain available")
	}
	rc, err := req.GetBody()
	if err != nil {
		t.Fatalf("GetBody: %v", err)
	}
	defer rc.Close()
	got, _ := io.ReadAll(rc)
	if !bytes.Equal(got, original) {
		t.Fatalf("GetBody must return the full original body, got %q want %q", got, original)
	}
}
