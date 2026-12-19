// Package metawaf implements a small, bounded web-application-firewall rule
// engine for the frps dashboard. It is intentionally not a general-purpose WAF
// and does not claim comprehensive SQL injection or XSS defense on the basis of
// regular expressions alone; it complements strict routing, input validation,
// length limits, and output encoding with conservative, explicit rules.
package metawaf

import (
	"bytes"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// Mode selects WAF behavior.
type Mode string

const (
	ModeDisabled Mode = "disabled"
	ModeMonitor  Mode = "monitor"
	ModeProtect  Mode = "protect"
)

// Severity classifies a finding.
type Severity string

const (
	SeverityLow    Severity = "low"
	SeverityMedium Severity = "medium"
	SeverityHigh   Severity = "high"
)

// Finding is a single rule match.
type Finding struct {
	Rule     string
	Severity Severity
	Field    string
	Message  string
}

// DefaultMaxBodyBytes is the default request body inspection/forwarding limit.
const DefaultMaxBodyBytes = 1 << 20 // 1 MiB

// RuleOversizedRequest is the finding rule used when a request body exceeds the
// configured inspection limit. In protect mode it maps to HTTP 413, not 403.
const RuleOversizedRequest = "oversized_request"

// drainMaxBytes is the maximum number of body bytes drained when rejecting a
// request. It matches net/http's own post-handler drain bound so the connection
// can be reused for small remainders while oversized remainders are closed.
const drainMaxBytes int64 = 256 << 10

// HasFinding reports whether findings contains a finding with the given rule.
func HasFinding(findings []Finding, rule string) bool {
	for _, f := range findings {
		if f.Rule == rule {
			return true
		}
	}
	return false
}

// DrainBody discards up to drainMaxBytes of the remaining request body and then
// closes it. It is used when rejecting an oversized request so the connection
// can be reused without buffering the whole body. It never buffers more than a
// fixed amount: a larger remainder causes the body to be closed instead.
func DrainBody(r *http.Request) {
	if r.Body == nil {
		return
	}
	defer r.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, drainMaxBytes))
}

var (
	sqlInjectionPattern = regexp.MustCompile(`(?i)(union\s+select|sleep\s*\(|benchmark\s*\(|pg_sleep\s*\(|\bor\s+1=1\b|\band\s+1=1\b|--\s|\/\*|\bxp_cmdshell\b)`)
	xssPattern          = regexp.MustCompile(`(?i)(<script|javascript:|onerror\s*=|onload\s*=|onmouseover\s*=|</?svg\s+onload)`)
	ssrfPattern         = regexp.MustCompile(`(?i)(https?://(127\.0\.0\.1|localhost|0\.0\.0\.0|169\.254\.169\.254|\[::1\])|https?://[^/\s]*@)`)
	scannerPattern      = regexp.MustCompile(`(?i)(sqlmap|nikto|nessus|nmap|gobuster|dirbuster|wpscan|masscan|zgrab|acunetix|openvas|hydra|burpsuite)`)
)

// Engine inspects requests against a bounded set of rules.
type Engine struct {
	mode         Mode
	maxBodyBytes int64
}

// New returns a WAF engine. maxBodyBytes of 0 selects DefaultMaxBodyBytes.
func New(mode Mode, maxBodyBytes int64) *Engine {
	if mode == "" {
		mode = ModeDisabled
	}
	if maxBodyBytes <= 0 {
		maxBodyBytes = DefaultMaxBodyBytes
	}
	return &Engine{mode: mode, maxBodyBytes: maxBodyBytes}
}

// Mode returns the configured mode.
func (e *Engine) Mode() Mode {
	return e.mode
}

// Inspect runs all rules and returns the findings. It is non-invasive with
// respect to the request body: the body is read as a bounded prefix for rule
// matching and then restored byte-for-byte via io.MultiReader, preserving the
// original Content-Length and the original (untruncated) remainder for
// downstream handlers.
func (e *Engine) Inspect(r *http.Request) []Finding {
	var findings []Finding

	if e.mode == ModeDisabled {
		return findings
	}

	// Path traversal.
	if hasPathTraversal(r.URL.Path) {
		findings = append(findings, Finding{
			Rule:     "path_traversal",
			Severity: SeverityHigh,
			Field:    "path",
			Message:  "path traversal sequence detected",
		})
	}

	// Scanner user-agent. Known scanner signatures are high severity; a missing
	// user-agent is only informational (many API clients omit it).
	if ua := r.UserAgent(); ua == "" {
		findings = append(findings, Finding{
			Rule:     "missing_user_agent",
			Severity: SeverityLow,
			Field:    "user-agent",
			Message:  "missing user agent",
		})
	} else if scannerPattern.MatchString(ua) {
		findings = append(findings, Finding{
			Rule:     "scanner",
			Severity: SeverityHigh,
			Field:    "user-agent",
			Message:  "known scanner user agent",
		})
	}

	// Query and body content checks. Query values are decoded so that
	// percent-encoded attack payloads are inspected after decoding. The body is
	// read as a bounded prefix and always restored for downstream handlers.
	query := decodedQuery(r)
	body, oversized := e.inspectBody(r)
	if oversized {
		findings = append(findings, Finding{
			Rule:     RuleOversizedRequest,
			Severity: SeverityHigh,
			Field:    "body",
			Message:  "request body exceeds configured limit",
		})
	}
	payloads := []struct {
		name  string
		value string
	}{
		{"query", query},
		{"body", body},
	}
	for _, p := range payloads {
		if p.value == "" {
			continue
		}
		if sqlInjectionPattern.MatchString(p.value) {
			findings = append(findings, Finding{
				Rule:     "sql_injection",
				Severity: SeverityHigh,
				Field:    p.name,
				Message:  "SQL injection signature detected",
			})
		}
		if xssPattern.MatchString(p.value) {
			findings = append(findings, Finding{
				Rule:     "xss",
				Severity: SeverityHigh,
				Field:    p.name,
				Message:  "cross-site scripting signature detected",
			})
		}
		if ssrfPattern.MatchString(p.value) {
			findings = append(findings, Finding{
				Rule:     "ssrf",
				Severity: SeverityHigh,
				Field:    p.name,
				Message:  "server-side request forgery signature detected",
			})
		}
	}

	return findings
}

// decodedQuery returns the decoded query parameter values joined by spaces so
// rule patterns operate on the decoded payload.
func decodedQuery(r *http.Request) string {
	values := r.URL.Query()
	parts := make([]string, 0, len(values))
	for _, vs := range values {
		parts = append(parts, vs...)
	}
	return strings.Join(parts, " ")
}

// hasPathTraversal reports whether a URL path contains a traversal sequence,
// including percent-encoded forms.
func hasPathTraversal(path string) bool {
	if strings.Contains(path, `\`) {
		return true
	}
	decoded, err := url.PathUnescape(path)
	if err != nil {
		decoded = path
	}
	parts := strings.Split(decoded, "/")
	for _, part := range parts {
		if part == ".." {
			return true
		}
	}
	return false
}

// inspectBody reads at most maxBodyBytes+1 bytes of the request body to both
// inspect a bounded prefix and detect whether the body exceeds the limit. It
// restores the complete original byte stream (the consumed prefix followed by
// the untouched remainder) so downstream handlers observe the exact original
// body. Content-Length is never rewritten and GetBody is left untouched.
//
// The returned string is the bounded prefix used for rule matching; oversized
// reports whether the body actually exceeds maxBodyBytes (never inferred from
// Content-Length alone, which may be -1 for chunked requests or inaccurate).
func (e *Engine) inspectBody(r *http.Request) (body string, oversized bool) {
	if r.Body == nil {
		return "", false
	}

	limit := e.maxBodyBytes
	buf := make([]byte, int(limit)+1)
	n, readErr := readBoundedPrefix(r.Body, buf)

	// Restore the full byte stream before returning. The consumed prefix is
	// replayed first. A real read error (including one returned together with a
	// full buffer) is replayed exactly once so downstream observes it without
	// duplication; the untouched remainder follows for any data the reader
	// still provides.
	restored := []io.Reader{bytes.NewReader(buf[:n])}
	if readErr != nil && readErr != io.EOF && readErr != io.ErrUnexpectedEOF {
		restored = append(restored, &oneShotError{err: readErr})
	}
	restored = append(restored, r.Body)
	r.Body = io.NopCloser(io.MultiReader(restored...))

	if int64(n) > limit {
		return string(buf[:limit]), true
	}
	return string(buf[:n]), false
}

// readBoundedPrefix reads up to len(buf) bytes from r and preserves the
// terminal error even when the buffer is exactly filled. io.ReadFull would
// discard a same-call non-EOF error once n >= len(buf); this loop deliberately
// keeps it. It returns:
//
//	(n, nil)   — buffer filled with no error (possibly more body remains)
//	(n, io.EOF) — clean short body (EOF or the reader's own EOF)
//	(n, err)   — a real terminal error, even when n == len(buf)
func readBoundedPrefix(r io.Reader, buf []byte) (n int, err error) {
	for n < len(buf) {
		nn, e := r.Read(buf[n:])
		n += nn
		if e != nil {
			return n, e
		}
		if nn == 0 {
			// A Reader must not return (0, nil); avoid spinning forever.
			return n, io.ErrNoProgress
		}
	}
	return n, nil
}

// oneShotError yields a single error exactly once and then io.EOF. It is used
// to replay a read error that a Reader returned together with data (n>0, err),
// which per the io.Reader contract it will not necessarily return again.
type oneShotError struct {
	err  error
	done bool
}

func (r *oneShotError) Read([]byte) (int, error) {
	if r.done {
		return 0, io.EOF
	}
	r.done = true
	return 0, r.err
}
