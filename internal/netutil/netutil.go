// Package netutil holds small, pure helpers shared by the detectors:
// private-address classification, Shannon entropy, and domain parsing. Keeping
// them pure makes them trivially testable in isolation.
package netutil

import (
	"math"
	"net"
	"strings"
)

// IsPrivate reports whether ip is in a private / local / non-routable range
// (RFC1918, loopback, link-local, unique-local, CGNAT). Such hosts are treated
// as "internal" when reasoning about exfiltration direction.
func IsPrivate(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		switch {
		case ip4[0] == 10:
			return true
		case ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31:
			return true
		case ip4[0] == 192 && ip4[1] == 168:
			return true
		case ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127: // CGNAT 100.64/10
			return true
		}
		return false
	}
	// IPv6 unique local fc00::/7
	return len(ip) == net.IPv6len && (ip[0]&0xfe) == 0xfc
}

// Entropy returns the Shannon entropy (bits per symbol) of s. High entropy in a
// DNS label or domain is a signal for tunneling or DGA-generated names.
func Entropy(s string) float64 {
	if s == "" {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	var h float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

// RegisteredDomain returns the last two labels of a dotted name
// (e.g. "a.b.example.com" -> "example.com"). Good enough for grouping; it does
// not consult the public suffix list.
func RegisteredDomain(name string) string {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	parts := strings.Split(name, ".")
	if len(parts) <= 2 {
		return name
	}
	return strings.Join(parts[len(parts)-2:], ".")
}

// LongestLabel returns the length of the longest dot-separated label in name.
func LongestLabel(name string) int {
	longest := 0
	for _, p := range strings.Split(name, ".") {
		if len(p) > longest {
			longest = len(p)
		}
	}
	return longest
}
