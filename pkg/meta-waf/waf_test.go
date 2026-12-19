package metawaf

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDisabledModeReturnsNoFindings(t *testing.T) {
	e := New(ModeDisabled, 0)
	req := httptest.NewRequest(http.MethodGet, "/?q=union+select", nil)
	if got := e.Inspect(req); len(got) != 0 {
		t.Fatalf("expected no findings in disabled mode, got %v", got)
	}
}

func TestSQLInjectionDetection(t *testing.T) {
	e := New(ModeProtect, 0)
	req := httptest.NewRequest(http.MethodGet, "/?q=1'+OR+1=1--", nil)
	req.Header.Set("User-Agent", "curl/8.0")
	findings := e.Inspect(req)
	if !hasRule(findings, "sql_injection") {
		t.Fatalf("expected sql_injection finding, got %v", findings)
	}
}

func TestXSSDetection(t *testing.T) {
	e := New(ModeProtect, 0)
	req := httptest.NewRequest(http.MethodGet, "/?q=<script>alert(1)</script>", nil)
	req.Header.Set("User-Agent", "curl/8.0")
	if !hasRule(e.Inspect(req), "xss") {
		t.Fatal("expected xss finding")
	}
}

func TestPathTraversal(t *testing.T) {
	e := New(ModeProtect, 0)
	for _, path := range []string{"/../../etc/passwd", "/%2e%2e/%2e%2e/etc/passwd"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("User-Agent", "curl/8.0")
		if !hasRule(e.Inspect(req), "path_traversal") {
			t.Fatalf("expected path_traversal finding for %q", path)
		}
	}
}

func TestScannerUserAgent(t *testing.T) {
	e := New(ModeProtect, 0)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("User-Agent", "sqlmap/1.0")
	if !hasRule(e.Inspect(req), "scanner") {
		t.Fatal("expected scanner finding")
	}
}

func TestOversizedRequest(t *testing.T) {
	e := New(ModeProtect, 1024)
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(strings.Repeat("a", 2048)))
	req.Header.Set("User-Agent", "curl/8.0")
	if !hasRule(e.Inspect(req), "oversized_request") {
		t.Fatal("expected oversized_request finding")
	}
}

func TestCleanRequestNoFindings(t *testing.T) {
	e := New(ModeProtect, 0)
	req := httptest.NewRequest(http.MethodGet, "/static/index.html?tab=proxies", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	if findings := e.Inspect(req); len(findings) != 0 {
		t.Fatalf("expected no findings for clean request, got %v", findings)
	}
}

func hasRule(findings []Finding, rule string) bool {
	for _, f := range findings {
		if f.Rule == rule {
			return true
		}
	}
	return false
}
