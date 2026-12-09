// Package intel loads a local threat-intelligence feed — a plain list of
// known-bad domains, IPs, and CIDR ranges — and matches observed indicators
// against it. It is deliberately offline and dependency-free: the feed is a
// file on disk, so the tool stays usable in an air-gapped DFIR environment.
package intel

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strings"
)

// Feed is an immutable set of known-bad indicators to match against. The zero
// value is a usable empty feed. It is a deep module: callers load it from files
// and ask two small questions (MatchDomain, MatchIP); all the normalisation and
// suffix/CIDR logic stays inside.
type Feed struct {
	domains map[string]struct{} // normalised, exact labels; matched by suffix
	ips     map[string]struct{} // normalised IP strings
	cidrs   []*net.IPNet
	sources []string
}

// Count reports how many distinct indicators the feed holds.
func (f *Feed) Count() int {
	if f == nil {
		return 0
	}
	return len(f.domains) + len(f.ips) + len(f.cidrs)
}

// Empty reports whether the feed has no indicators.
func (f *Feed) Empty() bool { return f.Count() == 0 }

// Sources lists the files the feed was loaded from.
func (f *Feed) Sources() []string {
	if f == nil {
		return nil
	}
	return f.sources
}

// Load reads one or more feed files and merges them into a single Feed. Each
// file is a line-oriented list: one indicator per line, "#" or ";" starts a
// comment, and the first whitespace/comma-separated field of a line is taken as
// the indicator (so "evil.com,malware,2026" works). Indicators are classified
// automatically as CIDR, IP, or domain. A URL is reduced to its host.
func Load(paths ...string) (*Feed, error) {
	f := &Feed{domains: map[string]struct{}{}, ips: map[string]struct{}{}}
	for _, p := range paths {
		if err := f.loadFile(p); err != nil {
			return nil, err
		}
		f.sources = append(f.sources, p)
	}
	return f, nil
}

func (f *Feed) loadFile(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("intel feed %s: %w", path, err)
	}
	defer file.Close()

	sc := bufio.NewScanner(file)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		f.add(sc.Text())
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("intel feed %s: %w", path, err)
	}
	return nil
}

// add classifies and stores one raw line's indicator (if any).
func (f *Feed) add(line string) {
	// Strip comments (# or ;) and take the first field.
	if i := strings.IndexAny(line, "#;"); i >= 0 {
		line = line[:i]
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return
	}
	tok := strings.FieldsFunc(line, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
	if len(tok) == 0 {
		return
	}
	raw := strings.TrimSpace(tok[0])
	if raw == "" {
		return
	}

	// CIDR range, e.g. 10.0.0.0/8 or 2001:db8::/32.
	if strings.Contains(raw, "/") {
		if _, netw, err := net.ParseCIDR(raw); err == nil {
			f.cidrs = append(f.cidrs, netw)
			return
		}
		// Not a CIDR: likely a URL — fall through to host extraction.
	}
	host := normalizeHost(raw)
	if host == "" {
		return
	}
	if ip := net.ParseIP(host); ip != nil {
		f.ips[ip.String()] = struct{}{}
		return
	}
	f.domains[host] = struct{}{}
}

// normalizeHost reduces a raw indicator to a bare lowercase host: it drops a
// scheme and path (so a URL becomes its host), a leading "*." wildcard, a
// trailing dot, and a :port suffix.
func normalizeHost(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimSuffix(s, ".")
	// Strip a :port, but not if this is a bare IPv6 literal.
	if strings.Count(s, ":") == 1 {
		if h, _, err := net.SplitHostPort(s); err == nil {
			s = h
		} else {
			s = strings.SplitN(s, ":", 2)[0]
		}
	}
	return strings.TrimSpace(s)
}

// MatchDomain reports whether host (or any parent domain of it) is in the feed,
// returning the feed entry that matched. So a feed entry "evil.com" matches an
// observed "api.evil.com".
func (f *Feed) MatchDomain(host string) (string, bool) {
	if f == nil || len(f.domains) == 0 {
		return "", false
	}
	h := normalizeHost(host)
	if h == "" {
		return "", false
	}
	for {
		if _, ok := f.domains[h]; ok {
			return h, true
		}
		dot := strings.IndexByte(h, '.')
		if dot < 0 {
			return "", false
		}
		h = h[dot+1:]
	}
}

// MatchIP reports whether ip is in the feed, by exact match or CIDR membership,
// returning the matching entry (the IP string or the CIDR).
func (f *Feed) MatchIP(ip net.IP) (string, bool) {
	if f == nil || ip == nil {
		return "", false
	}
	if _, ok := f.ips[ip.String()]; ok {
		return ip.String(), true
	}
	for _, c := range f.cidrs {
		if c.Contains(ip) {
			return c.String(), true
		}
	}
	return "", false
}
