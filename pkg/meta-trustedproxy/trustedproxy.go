// Package metatrustedproxy resolves the effective client IP and HTTPS status for
// the frps dashboard when it is deployed behind reverse proxies or Cloudflare.
// Forwarded headers are ignored unless the direct TCP peer is a trusted proxy;
// this prevents header spoofing from changing the resolved client identity.
package metatrustedproxy

import (
	"net"
	"net/http"
	"strings"
)

// Mode selects how forwarded headers are interpreted.
type Mode string

const (
	ModeDisabled   Mode = "disabled"
	ModeStandard   Mode = "standard"
	ModeCloudflare Mode = "cloudflare"
)

// Resolver resolves client identity from a request.
type Resolver struct {
	mode             Mode
	trustedIPs       map[string]struct{}
	trustedNets      []*net.IPNet
	cloudflareRanges []*net.IPNet
}

// New builds a Resolver. trustedIPs and trustedCIDRs are exact IPs and CIDR
// networks that are allowed to send forwarded headers. In cloudflare mode the
// published Cloudflare ranges are trusted automatically in addition to the
// explicitly configured proxies.
func New(mode Mode, trustedIPs, trustedCIDRs []string) (*Resolver, error) {
	r := &Resolver{
		mode:       mode,
		trustedIPs: make(map[string]struct{}),
	}
	for _, ip := range trustedIPs {
		parsed := net.ParseIP(strings.TrimSpace(ip))
		if parsed == nil {
			return nil, &net.ParseError{Type: "IP address", Text: ip}
		}
		r.trustedIPs[parsed.String()] = struct{}{}
	}
	for _, cidr := range trustedCIDRs {
		_, n, err := net.ParseCIDR(strings.TrimSpace(cidr))
		if err != nil {
			return nil, err
		}
		r.trustedNets = append(r.trustedNets, n)
	}
	if mode == ModeCloudflare {
		for _, cidr := range cloudflareCIDRs {
			_, n, err := net.ParseCIDR(cidr)
			if err != nil {
				return nil, err
			}
			r.cloudflareRanges = append(r.cloudflareRanges, n)
		}
	}
	return r, nil
}

// RemoteAddr returns the original network source of the connection. It is never
// replaced by forwarded headers.
func (r *Resolver) RemoteAddr(req *http.Request) string {
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		return req.RemoteAddr
	}
	return host
}

// TrustedPeer reports whether the request's direct TCP peer is a trusted proxy.
func (r *Resolver) TrustedPeer(req *http.Request) bool {
	return r.isTrusted(r.RemoteAddr(req))
}

// ClientIP resolves the effective client IP. Forwarded headers are only honored
// when the direct TCP peer is trusted.
func (r *Resolver) ClientIP(req *http.Request) string {
	remote := r.RemoteAddr(req)
	if r.mode == ModeDisabled {
		return remote
	}
	if !r.isTrusted(remote) {
		return remote
	}

	if r.mode == ModeCloudflare {
		if cf := firstValidIP(req.Header.Get("CF-Connecting-IP")); cf != "" {
			return cf
		}
	}

	if xff := req.Header.Get("X-Forwarded-For"); xff != "" {
		if ip := r.resolveForwardedChain(xff); ip != "" {
			return ip
		}
	}

	// Forwarded (RFC 7239) fallback: honor its "for=" parameter only when the
	// peer is trusted.
	if fwd := req.Header.Get("Forwarded"); fwd != "" {
		if ip := parseForwardedFor(fwd); ip != "" {
			return ip
		}
	}
	return remote
}

// IsHTTPS reports whether the original client request was HTTPS. Forwarded
// protocol headers are only trusted from a trusted peer; otherwise the local
// TLS state decides.
func (r *Resolver) IsHTTPS(req *http.Request) bool {
	if req.TLS != nil {
		return true
	}
	if !r.isTrusted(r.RemoteAddr(req)) {
		return false
	}
	proto := strings.TrimSpace(req.Header.Get("X-Forwarded-Proto"))
	if proto == "" {
		return false
	}
	// X-Forwarded-Proto may be a comma-separated list across proxies; only the
	// scheme added by the closest proxy is meaningful, but we require all
	// entries to be https to avoid ambiguity.
	for _, p := range strings.Split(proto, ",") {
		if strings.TrimSpace(p) != "https" {
			return false
		}
	}
	return true
}

// isTrusted reports whether ip is an explicitly trusted IP/CIDR or (in
// cloudflare mode) a Cloudflare edge address.
func (r *Resolver) isTrusted(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	if _, ok := r.trustedIPs[ip.String()]; ok {
		return true
	}
	for _, n := range r.trustedNets {
		if n.Contains(ip) {
			return true
		}
	}
	if r.mode == ModeCloudflare {
		for _, n := range r.cloudflareRanges {
			if n.Contains(ip) {
				return true
			}
		}
	}
	return false
}

// resolveForwardedChain walks an X-Forwarded-For list from the closest hop
// backwards, returning the first address that is not itself a trusted proxy.
// This handles multi-level proxy chains without letting an untrusted peer
// inject arbitrary client addresses.
func (r *Resolver) resolveForwardedChain(xff string) string {
	parts := splitForwardedList(xff)
	// Walk right-to-left: right-most entries were appended by proxies closest
	// to us and are the least spoofable from the client's perspective.
	for i := len(parts) - 1; i >= 0; i-- {
		ip := strings.TrimSpace(parts[i])
		if ip == "" {
			continue
		}
		if !r.isTrusted(ip) {
			return ip
		}
	}
	if len(parts) > 0 {
		if ip := strings.TrimSpace(parts[0]); ip != "" {
			return ip
		}
	}
	return ""
}

func splitForwardedList(s string) []string {
	if strings.Contains(s, ",") {
		parts := strings.Split(s, ",")
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		return parts
	}
	return []string{s}
}

func firstValidIP(s string) string {
	ip := strings.TrimSpace(s)
	if ip == "" {
		return ""
	}
	if net.ParseIP(ip) == nil {
		return ""
	}
	return ip
}

// parseForwardedFor extracts the first "for=" value from an RFC 7239 Forwarded
// header, stripping quotes and the optional port.
func parseForwardedFor(header string) string {
	for _, elem := range strings.Split(header, ",") {
		for _, pair := range strings.Split(elem, ";") {
			pair = strings.TrimSpace(pair)
			if !strings.HasPrefix(strings.ToLower(pair), "for=") {
				continue
			}
			val := strings.TrimSpace(pair[len("for="):])
			val = strings.Trim(val, `"`)
			if host, _, err := net.SplitHostPort(val); err == nil {
				val = host
			}
			if net.ParseIP(val) != nil {
				return val
			}
		}
	}
	return ""
}

// cloudflareCIDRs is a snapshot of Cloudflare's published edge ranges used to
// authenticate CF-Connecting-IP. Operators can add their own tunnel entry
// networks via trustedCIDRs.
var cloudflareCIDRs = []string{
	"173.245.48.0/20",
	"103.21.244.0/22",
	"103.22.200.0/22",
	"103.31.4.0/22",
	"141.101.64.0/18",
	"108.162.192.0/18",
	"190.93.240.0/20",
	"188.114.96.0/20",
	"197.234.240.0/22",
	"198.41.128.0/17",
	"162.158.0.0/15",
	"104.16.0.0/13",
	"104.24.0.0/14",
	"172.64.0.0/13",
	"131.0.72.0/22",
	"2400:cb00::/32",
	"2606:4700::/32",
	"2803:f800::/32",
	"2405:b500::/32",
	"2405:8100::/32",
	"2a06:98c0::/29",
	"2c0f:f248::/32",
}
