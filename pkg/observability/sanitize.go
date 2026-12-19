// Copyright 2026 The frp.meta Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package observability

import "regexp"

// ErrorCode classifies an error without exposing raw error text. The concrete
// error string is kept out of events and snapshots by default; only the code is
// always safe to expose.
type ErrorCode string

const (
	ErrNone              ErrorCode = ""
	ErrAuthentication    ErrorCode = "authentication"
	ErrNetwork           ErrorCode = "network"
	ErrTimeout           ErrorCode = "timeout"
	ErrProxyRegistration ErrorCode = "proxy_registration"
	ErrLocalBackend      ErrorCode = "local_backend"
	ErrTLS               ErrorCode = "tls"
	ErrReconnect         ErrorCode = "reconnect"
	ErrRuntime           ErrorCode = "runtime"
	ErrUnknown           ErrorCode = "unknown"
)

// maxErrorLen bounds sanitized error text so a pathological error string cannot
// cause unbounded memory growth.
const maxErrorLen = 512

// secretPatterns match credential-bearing key/value substrings that must never
// appear in snapshots or events. Matching is conservative: only obvious
// key=value and key:value forms are redacted.
var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(token|secret|password|passwd|pwd|private_key|secret_key|sign_key|privilege_key)[=:]\s*[^\s,;]+`),
	regexp.MustCompile(`(?i)authorization[=:]\s*bearer\s+[^\s,;]+`),
}

// SanitizeError returns a bounded, redacted error string safe for exposure.
func SanitizeError(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	for _, re := range secretPatterns {
		s = re.ReplaceAllString(s, `${1}=[REDACTED]`)
	}
	if len(s) > maxErrorLen {
		s = s[:maxErrorLen] + "..."
	}
	return s
}

// ClassifyError maps an error to a stable, safe error code. Classification is
// heuristic and best-effort; callers that know the error category should pass
// an explicit code instead.
func ClassifyError(err error) ErrorCode {
	if err == nil {
		return ErrNone
	}
	return ErrUnknown
}
