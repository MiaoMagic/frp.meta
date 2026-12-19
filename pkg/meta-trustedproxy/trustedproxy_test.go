package metatrustedproxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func newRequest(remoteAddr string, headers map[string]string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = remoteAddr
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return req
}

func TestDisabledIgnoresForwardedHeaders(t *testing.T) {
	r, err := New(ModeDisabled, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := newRequest("198.51.100.1:1234", map[string]string{
		"X-Forwarded-For":  "1.2.3.4",
		"CF-Connecting-IP": "5.6.7.8",
	})
	if got := r.ClientIP(req); got != "198.51.100.1" {
		t.Fatalf("expected original remote addr, got %q", got)
	}
	if r.IsHTTPS(req) {
		t.Fatal("expected no HTTPS detection from headers in disabled mode")
	}
}

func TestStandardTrustedProxyResolvesClient(t *testing.T) {
	r, _ := New(ModeStandard, []string{"10.0.0.1"}, nil)
	req := newRequest("10.0.0.1:9000", map[string]string{"X-Forwarded-For": "1.2.3.4"})
	if got := r.ClientIP(req); got != "1.2.3.4" {
		t.Fatalf("expected client IP from trusted proxy, got %q", got)
	}
}

func TestStandardUntrustedPeerIgnoresHeaders(t *testing.T) {
	r, _ := New(ModeStandard, []string{"10.0.0.1"}, nil)
	req := newRequest("198.51.100.1:1234", map[string]string{"X-Forwarded-For": "1.2.3.4"})
	if got := r.ClientIP(req); got != "198.51.100.1" {
		t.Fatalf("expected spoofed header ignored, got %q", got)
	}
	if !r.TrustedPeer(newRequest("10.0.0.1:1", nil)) {
		t.Fatal("expected 10.0.0.1 to be trusted")
	}
	if r.TrustedPeer(newRequest("198.51.100.1:1", nil)) {
		t.Fatal("expected 198.51.100.1 to be untrusted")
	}
}

func TestStandardTrustedCIDR(t *testing.T) {
	r, _ := New(ModeStandard, nil, []string{"10.0.0.0/8"})
	req := newRequest("10.1.2.3:1234", map[string]string{"X-Forwarded-For": "1.2.3.4"})
	if got := r.ClientIP(req); got != "1.2.3.4" {
		t.Fatalf("expected trusted CIDR to resolve client, got %q", got)
	}
}

func TestMultiLevelProxyChain(t *testing.T) {
	// Client 1.2.3.4 -> trusted proxy A (10.0.0.2) -> trusted proxy B (10.0.0.1, our peer).
	r, _ := New(ModeStandard, []string{"10.0.0.1", "10.0.0.2"}, nil)
	req := newRequest("10.0.0.1:9000", map[string]string{"X-Forwarded-For": "1.2.3.4, 10.0.0.2"})
	if got := r.ClientIP(req); got != "1.2.3.4" {
		t.Fatalf("expected original client through chain, got %q", got)
	}
}

func TestCloudflareConnectingIP(t *testing.T) {
	r, _ := New(ModeCloudflare, nil, nil)
	// 173.245.48.1 is inside Cloudflare's 173.245.48.0/20 range.
	req := newRequest("173.245.48.1:443", map[string]string{"CF-Connecting-IP": "1.2.3.4"})
	if got := r.ClientIP(req); got != "1.2.3.4" {
		t.Fatalf("expected CF-Connecting-IP from cloudflare edge, got %q", got)
	}
}

func TestCloudflareSpoofedHeaderIgnored(t *testing.T) {
	r, _ := New(ModeCloudflare, nil, nil)
	req := newRequest("198.51.100.1:1234", map[string]string{"CF-Connecting-IP": "1.2.3.4"})
	if got := r.ClientIP(req); got != "198.51.100.1" {
		t.Fatalf("expected spoofed CF header ignored, got %q", got)
	}
}

func TestForwardedProtocolOnlyFromTrustedPeer(t *testing.T) {
	r, _ := New(ModeStandard, []string{"10.0.0.1"}, nil)
	trusted := newRequest("10.0.0.1:9000", map[string]string{"X-Forwarded-Proto": "https"})
	if !r.IsHTTPS(trusted) {
		t.Fatal("expected https detection from trusted proxy")
	}
	untrusted := newRequest("198.51.100.1:1", map[string]string{"X-Forwarded-Proto": "https"})
	if r.IsHTTPS(untrusted) {
		t.Fatal("expected spoofed proto ignored")
	}
}

func TestInvalidCIDRReturnsError(t *testing.T) {
	if _, err := New(ModeStandard, nil, []string{"not-a-cidr"}); err == nil {
		t.Fatal("expected invalid CIDR error")
	}
}
