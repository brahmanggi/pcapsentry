package detect

import (
	"fmt"
	"net"
	"sort"
	"strings"

	"pcapsentry/internal/capture"
	"pcapsentry/internal/netutil"
)

type classicDetector struct{ cfg Config }

func (classicDetector) Name() string { return "classic" }

var authPorts = map[uint16]string{
	21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 110: "POP3", 143: "IMAP",
	389: "LDAP", 445: "SMB", 1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5432: "Postgres", 5900: "VNC",
}

func (d *classicDetector) Detect(c *capture.Capture) []Finding {
	var out []Finding
	out = append(out, d.portScans(c)...)
	out = append(out, d.synFloods(c)...)
	out = append(out, d.bruteForce(c)...)
	out = append(out, d.arpSpoof(c)...)
	out = append(out, d.dnsTunnel(c)...)
	out = append(out, d.exfil(c)...)
	return out
}

// portScans: one source reaching an unusually large set of distinct ports.
func (d *classicDetector) portScans(c *capture.Capture) []Finding {
	type agg struct {
		ports map[uint16]struct{}
		hosts map[string]struct{}
	}
	bySrc := map[string]*agg{}
	for _, f := range c.Flows {
		src := f.AIP.String()
		a := bySrc[src]
		if a == nil {
			a = &agg{ports: map[uint16]struct{}{}, hosts: map[string]struct{}{}}
			bySrc[src] = a
		}
		a.ports[f.BPort] = struct{}{}
		a.hosts[f.BIP.String()] = struct{}{}
	}
	var out []Finding
	for src, a := range bySrc {
		if len(a.ports) < d.cfg.PortScanDistinctPorts {
			continue
		}
		kind := "vertical (many ports, one host)"
		if len(a.hosts) > 1 {
			kind = fmt.Sprintf("horizontal/mixed (%d hosts)", len(a.hosts))
		}
		f := finding(d.Name(), CatClassic, High,
			"Port scan",
			fmt.Sprintf("%s contacted %d distinct destination ports — consistent with a %s port scan.", src, len(a.ports), kind))
		f.Src = src
		f.Evidence = []string{
			fmt.Sprintf("distinct ports: %d", len(a.ports)),
			fmt.Sprintf("distinct hosts: %d", len(a.hosts)),
			"sample ports: " + samplePorts(a.ports, 12),
		}
		f.Recommendation = "Confirm whether this host is an authorized scanner; otherwise block it and review exposed services."
		out = append(out, f)
	}
	return out
}

// synFloods: a target receiving many SYNs with few SYN-ACKs (half-open flood).
func (d *classicDetector) synFloods(c *capture.Capture) []Finding {
	type agg struct {
		syn, synack int
		srcs        map[string]struct{}
	}
	byTarget := map[string]*agg{}
	for _, f := range c.Flows {
		if f.Proto != "TCP" || f.SynCount == 0 {
			continue
		}
		key := fmt.Sprintf("%s:%d", f.BIP, f.BPort)
		a := byTarget[key]
		if a == nil {
			a = &agg{srcs: map[string]struct{}{}}
			byTarget[key] = a
		}
		a.syn += f.SynCount
		a.synack += f.SynAckCount
		a.srcs[f.AIP.String()] = struct{}{}
	}
	var out []Finding
	for target, a := range byTarget {
		if a.syn < d.cfg.SynFloodMinSyns {
			continue
		}
		if float64(a.synack) >= float64(a.syn)*0.3 {
			continue // most SYNs got answered: looks like legitimate load
		}
		sev := High
		if len(a.srcs) > 20 {
			sev = Critical // distributed
		}
		f := finding(d.Name(), CatClassic, sev,
			"SYN flood / TCP DoS",
			fmt.Sprintf("%s received %d SYNs but only %d SYN-ACKs across %d source(s) — a half-open flood pattern.", target, a.syn, a.synack, len(a.srcs)))
		f.Dst = target
		f.Evidence = []string{
			fmt.Sprintf("SYN packets: %d", a.syn),
			fmt.Sprintf("SYN-ACK packets: %d", a.synack),
			fmt.Sprintf("distinct sources: %d", len(a.srcs)),
		}
		f.Recommendation = "Enable SYN cookies / rate limiting at the target or upstream firewall; if distributed, engage DDoS mitigation."
		out = append(out, f)
	}
	return out
}

// bruteForce: repeated connections from one source to one authentication service.
func (d *classicDetector) bruteForce(c *capture.Capture) []Finding {
	type key struct {
		src, dst string
		port     uint16
	}
	attempts := map[key]int{}
	for _, f := range c.Flows {
		if f.Proto != "TCP" {
			continue
		}
		if _, ok := authPorts[f.BPort]; !ok {
			continue
		}
		// Count connection attempts (SYNs) as login attempts.
		n := f.SynCount
		if n == 0 {
			n = 1
		}
		attempts[key{f.AIP.String(), f.BIP.String(), f.BPort}] += n
	}
	var out []Finding
	for k, n := range attempts {
		if n < d.cfg.BruteForceMinAttempts {
			continue
		}
		svc := authPorts[k.port]
		f := finding(d.Name(), CatClassic, High,
			"Brute-force attempt",
			fmt.Sprintf("%s made %d connection attempts to %s %s (port %d) — consistent with credential brute forcing.", k.src, n, svc, k.dst, k.port))
		f.Src, f.Dst = k.src, fmt.Sprintf("%s:%d", k.dst, k.port)
		f.Evidence = []string{
			fmt.Sprintf("service: %s", svc),
			fmt.Sprintf("connection attempts: %d", n),
		}
		f.Recommendation = "Rate-limit or lock the account/service, enforce MFA, and review auth logs on the target for successful logins."
		out = append(out, f)
	}
	return out
}

// arpSpoof: one IP advertised with multiple MAC addresses (cache poisoning).
func (d *classicDetector) arpSpoof(c *capture.Capture) []Finding {
	ipToMacs := map[string]map[string]int{}
	for _, r := range c.ARP {
		if r.SenderIP == nil || r.SenderMAC == nil {
			continue
		}
		ip := r.SenderIP.String()
		if ip == "0.0.0.0" || ip == "<nil>" {
			continue
		}
		if ipToMacs[ip] == nil {
			ipToMacs[ip] = map[string]int{}
		}
		ipToMacs[ip][r.SenderMAC.String()]++
	}
	var out []Finding
	for ip, macs := range ipToMacs {
		if len(macs) < 2 {
			continue
		}
		var ev []string
		for mac, n := range macs {
			ev = append(ev, fmt.Sprintf("%s (%d replies)", mac, n))
		}
		sort.Strings(ev)
		f := finding(d.Name(), CatClassic, High,
			"ARP spoofing / cache poisoning",
			fmt.Sprintf("IP %s was claimed by %d different MAC addresses — a sign of ARP spoofing / man-in-the-middle.", ip, len(macs)))
		f.Src = ip
		f.Evidence = ev
		f.Recommendation = "Verify the legitimate MAC for this IP, enable dynamic ARP inspection / port security on switches, and isolate the rogue host."
		out = append(out, f)
	}
	return out
}

// dnsTunnel: a domain receiving many queries with long/high-entropy subdomains.
func (d *classicDetector) dnsTunnel(c *capture.Capture) []Finding {
	type agg struct {
		count      int
		sumLongest int
		sumEntropy float64
		txtOrNull  int
		sample     string
	}
	byDomain := map[string]*agg{}
	for _, q := range c.DNS {
		if q.IsResponse || q.Name == "" {
			continue
		}
		dom := netutil.RegisteredDomain(q.Name)
		a := byDomain[dom]
		if a == nil {
			a = &agg{}
			byDomain[dom] = a
		}
		a.count++
		a.sumLongest += netutil.LongestLabel(q.Name)
		a.sumEntropy += netutil.Entropy(strings.Split(q.Name, ".")[0])
		if q.QType == "TXT" || q.QType == "NULL" {
			a.txtOrNull++
		}
		if a.sample == "" {
			a.sample = q.Name
		}
	}
	var out []Finding
	for dom, a := range byDomain {
		if a.count < d.cfg.DNSTunnelMinQueries {
			continue
		}
		avgLongest := float64(a.sumLongest) / float64(a.count)
		avgEntropy := a.sumEntropy / float64(a.count)
		txtRatio := float64(a.txtOrNull) / float64(a.count)
		// Tunnels encode data in long, random subdomains and/or TXT records.
		if avgLongest < 20 && avgEntropy < 3.5 && txtRatio < 0.5 {
			continue
		}
		f := finding(d.Name(), CatClassic, High,
			"DNS tunneling",
			fmt.Sprintf("Domain %s received %d queries with long, high-entropy subdomains — consistent with DNS tunneling / covert exfiltration.", dom, a.count))
		f.Dst = dom
		f.Evidence = []string{
			fmt.Sprintf("queries: %d", a.count),
			fmt.Sprintf("avg longest label: %.0f chars", avgLongest),
			fmt.Sprintf("avg subdomain entropy: %.2f bits", avgEntropy),
			fmt.Sprintf("TXT/NULL ratio: %.0f%%", txtRatio*100),
			"sample: " + truncate(a.sample, 80),
		}
		f.Recommendation = "Block the domain, inspect the client for malware, and restrict outbound DNS to approved resolvers with monitoring."
		out = append(out, f)
	}
	return out
}

// exfil: large outbound transfer from an internal host to an external host.
func (d *classicDetector) exfil(c *capture.Capture) []Finding {
	type agg struct {
		out   int64
		in    int64
		flows int
	}
	byPair := map[string]*agg{}
	dstIP := map[string]net.IP{}
	for _, f := range c.Flows {
		// Determine internal initiator -> external responder.
		var internal, external net.IP
		var outBytes, inBytes int64
		if netutil.IsPrivate(f.AIP) && !netutil.IsPrivate(f.BIP) {
			internal, external = f.AIP, f.BIP
			outBytes, inBytes = f.BytesAtoB, f.BytesBtoA
		} else if netutil.IsPrivate(f.BIP) && !netutil.IsPrivate(f.AIP) {
			internal, external = f.BIP, f.AIP
			outBytes, inBytes = f.BytesBtoA, f.BytesAtoB
		} else {
			continue
		}
		key := internal.String() + " -> " + external.String()
		a := byPair[key]
		if a == nil {
			a = &agg{}
			byPair[key] = a
			dstIP[key] = external
		}
		a.out += outBytes
		a.in += inBytes
		a.flows++
	}
	var out []Finding
	for key, a := range byPair {
		if a.out < d.cfg.ExfilMinBytes {
			continue
		}
		// Upload-dominant transfers are more suspicious than downloads.
		ratio := float64(a.out) / float64(a.in+1)
		sev := Medium
		if ratio > 3 {
			sev = High
		}
		f := finding(d.Name(), CatClassic, sev,
			"Possible data exfiltration",
			fmt.Sprintf("%s sent %s outbound to external host %s (received %s back).",
				strings.Split(key, " -> ")[0], humanBytes(a.out), dstIP[key], humanBytes(a.in)))
		parts := strings.Split(key, " -> ")
		f.Src, f.Dst = parts[0], parts[1]
		f.Evidence = []string{
			fmt.Sprintf("outbound: %s", humanBytes(a.out)),
			fmt.Sprintf("inbound: %s", humanBytes(a.in)),
			fmt.Sprintf("upload/download ratio: %.1fx", ratio),
			fmt.Sprintf("flows: %d", a.flows),
		}
		f.Recommendation = "Verify the destination and the data transferred; if unexpected, isolate the host and inspect for exfiltration tooling."
		out = append(out, f)
	}
	return out
}

// --- small shared helpers ---

func samplePorts(set map[uint16]struct{}, n int) string {
	ports := make([]int, 0, len(set))
	for p := range set {
		ports = append(ports, int(p))
	}
	sort.Ints(ports)
	if len(ports) > n {
		ports = ports[:n]
	}
	strs := make([]string, len(ports))
	for i, p := range ports {
		strs[i] = fmt.Sprintf("%d", p)
	}
	return strings.Join(strs, ", ")
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func humanBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}
