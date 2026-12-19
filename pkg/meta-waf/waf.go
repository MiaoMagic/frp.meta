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

// Inspect runs all rules and returns the findings. It never mutates the request
// beyond consuming the body once into a bounded copy (the original Body is
// restored via GetBody semantics when possible). The caller decides whether to
// block based on mode.
func (e *Engine) Inspect(r *http.Request) []Finding {
	var findings []Finding

	if e.mode == ModeDisabled {
		return findings
	}

	// Oversized request.
	if r.ContentLength > e.maxBodyBytes {
		findings = append(findings, Finding{
			Rule:     "oversized_request",
			Severity: SeverityHigh,
			Field:    "content-length",
			Message:  "request body exceeds configured limit",
		})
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
	// percent-encoded attack payloads are inspected after decoding.
	query := decodedQuery(r)
	body := readBoundedBody(r, e.maxBodyBytes)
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

// readBoundedBody reads up to limit bytes from the request body and restores it
// so downstream handlers can still read the full (bounded) body.
func readBoundedBody(r *http.Request, limit int64) string {
	if r.Body == nil {
		return ""
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, limit))
	if err != nil {
		return ""
	}
	// Restore the body for downstream handlers (login API, dashboard API).
	r.Body = io.NopCloser(bytes.NewReader(data))
	r.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(data)), nil
	}
	r.ContentLength = int64(len(data))
	return string(data)
}
