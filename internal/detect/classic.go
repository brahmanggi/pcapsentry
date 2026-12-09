package detect

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"pcapsentry/internal/netutil"
	"pcapsentry/internal/traffic"
)

type classicDetector struct{ cfg Config }

func (classicDetector) Name() string { return "classic" }

var authPorts = map[uint16]string{
	21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 110: "POP3", 143: "IMAP",
	389: "LDAP", 445: "SMB", 1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5432: "Postgres", 5900: "VNC",
}

func (d *classicDetector) Detect(c *traffic.Model) []Finding {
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
func (d *classicDetector) portScans(c *traffic.Model) []Finding {
	type agg struct {
		ports       map[uint16]struct{}
		hosts       map[string]struct{}
		first, last time.Time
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
		a.first, a.last = fold(a.first, a.last, f.Start, f.End)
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
		f.Technique = techScan
		f.Src = src
		f.FirstSeen, f.LastSeen = a.first, a.last
		f.Evidence = []string{
			fmt.Sprintf("distinct ports: %d", len(a.ports)),
			fmt.Sprintf("distinct hosts: %d", len(a.hosts)),
			"sample ports: " + samplePorts(a.ports, 12),
		}
		f.WiresharkFilter = fmt.Sprintf("ip.src==%s && tcp.flags.syn==1 && tcp.flags.ack==0", src)
		f.Indicators = []Indicator{{Type: "ip", Value: src}}
		f.Recommendation = "Confirm whether this host is an authorized scanner; otherwise block it and review exposed services."
		out = append(out, f)
	}
	return out
}

// synFloods: a target receiving many SYNs with few SYN-ACKs (half-open flood).
func (d *classicDetector) synFloods(c *traffic.Model) []Finding {
	type agg struct {
		syn, synack int
		srcs        map[string]struct{}
		ip          string
		port        uint16
		first, last time.Time
	}
	byTarget := map[string]*agg{}
	for _, f := range c.Flows {
		if f.Proto != "TCP" || f.SynCount == 0 {
			continue
		}
		key := fmt.Sprintf("%s:%d", f.BIP, f.BPort)
		a := byTarget[key]
		if a == nil {
			a = &agg{srcs: map[string]struct{}{}, ip: f.BIP.String(), port: f.BPort}
			byTarget[key] = a
		}
		a.syn += f.SynCount
		a.synack += f.SynAckCount
		a.srcs[f.AIP.String()] = struct{}{}
		a.first, a.last = fold(a.first, a.last, f.Start, f.End)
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
		f.Technique = techDoS
		f.Dst = target
		f.FirstSeen, f.LastSeen = a.first, a.last
		f.Evidence = []string{
			fmt.Sprintf("SYN packets: %d", a.syn),
			fmt.Sprintf("SYN-ACK packets: %d", a.synack),
			fmt.Sprintf("distinct sources: %d", len(a.srcs)),
		}
		f.WiresharkFilter = fmt.Sprintf("tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==%s && tcp.dstport==%d", a.ip, a.port)
		f.Indicators = []Indicator{{Type: "ip", Value: a.ip}}
		f.Recommendation = "Enable SYN cookies / rate limiting at the target or upstream firewall; if distributed, engage DDoS mitigation."
		out = append(out, f)
	}
	return out
}

// bruteForce: repeated connections from one source to one authentication service.
func (d *classicDetector) bruteForce(c *traffic.Model) []Finding {
	type key struct {
		src, dst string
		port     uint16
	}
	type agg struct {
		n           int
		first, last time.Time
	}
	attempts := map[key]*agg{}
	for _, f := range c.Flows {
		if f.Proto != "TCP" {
			continue
		}
		if _, ok := authPorts[f.BPort]; !ok {
			continue
		}
		n := f.SynCount // count connection attempts (SYNs) as login attempts
		if n == 0 {
			n = 1
		}
		k := key{f.AIP.String(), f.BIP.String(), f.BPort}
		a := attempts[k]
		if a == nil {
			a = &agg{}
			attempts[k] = a
		}
		a.n += n
		a.first, a.last = fold(a.first, a.last, f.Start, f.End)
	}
	var out []Finding
	for k, a := range attempts {
		if a.n < d.cfg.BruteForceMinAttempts {
			continue
		}
		svc := authPorts[k.port]
		f := finding(d.Name(), CatClassic, High,
			"Brute-force attempt",
			fmt.Sprintf("%s made %d connection attempts to %s %s (port %d) — consistent with credential brute forcing.", k.src, a.n, svc, k.dst, k.port))
		f.Technique = techBrute
		f.Src, f.Dst = k.src, fmt.Sprintf("%s:%d", k.dst, k.port)
		f.FirstSeen, f.LastSeen = a.first, a.last
		f.Evidence = []string{
			fmt.Sprintf("service: %s", svc),
			fmt.Sprintf("connection attempts: %d", a.n),
		}
		f.WiresharkFilter = fmt.Sprintf("ip.src==%s && ip.dst==%s && tcp.dstport==%d", k.src, k.dst, k.port)
		f.Indicators = []Indicator{{Type: "ip", Value: k.src}}
		f.Recommendation = "Rate-limit or lock the account/service, enforce MFA, and review auth logs on the target for successful logins."
		out = append(out, f)
	}
	return out
}

// arpSpoof: one IP advertised with multiple MAC addresses (cache poisoning).
func (d *classicDetector) arpSpoof(c *traffic.Model) []Finding {
	type agg struct {
		macs        map[string]int
		first, last time.Time
	}
	byIP := map[string]*agg{}
	for _, r := range c.ARP {
		if r.SenderIP == nil || r.SenderMAC == nil {
			continue
		}
		ip := r.SenderIP.String()
		if ip == "0.0.0.0" || ip == "<nil>" {
			continue
		}
		a := byIP[ip]
		if a == nil {
			a = &agg{macs: map[string]int{}}
			byIP[ip] = a
		}
		a.macs[r.SenderMAC.String()]++
		a.first, a.last = fold(a.first, a.last, r.Time, r.Time)
	}
	var out []Finding
	for ip, a := range byIP {
		if len(a.macs) < 2 {
			continue
		}
		var ev []string
		for mac, n := range a.macs {
			ev = append(ev, fmt.Sprintf("%s (%d replies)", mac, n))
		}
		sort.Strings(ev)
		f := finding(d.Name(), CatClassic, High,
			"ARP spoofing / cache poisoning",
			fmt.Sprintf("IP %s was claimed by %d different MAC addresses — a sign of ARP spoofing / man-in-the-middle.", ip, len(a.macs)))
		f.Technique = techARP
		f.Src = ip
		f.FirstSeen, f.LastSeen = a.first, a.last
		f.Evidence = ev
		f.WiresharkFilter = fmt.Sprintf("arp && arp.src.proto_ipv4==%s", ip)
		f.Indicators = []Indicator{{Type: "ip", Value: ip}}
		f.Recommendation = "Verify the legitimate MAC for this IP, enable dynamic ARP inspection / port security on switches, and isolate the rogue host."
		out = append(out, f)
	}
	return out
}

// dnsTunnel: a domain receiving many queries with long/high-entropy subdomains.
func (d *classicDetector) dnsTunnel(c *traffic.Model) []Finding {
	type agg struct {
		count       int
		sumLongest  int
		sumEntropy  float64
		txtOrNull   int
		sample      string
		first, last time.Time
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
		a.first, a.last = fold(a.first, a.last, q.Time, q.Time)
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
		f.Technique = techDNSC2
		f.Dst = dom
		f.FirstSeen, f.LastSeen = a.first, a.last
		f.Evidence = []string{
			fmt.Sprintf("queries: %d", a.count),
			fmt.Sprintf("avg longest label: %.0f chars", avgLongest),
			fmt.Sprintf("avg subdomain entropy: %.2f bits", avgEntropy),
			fmt.Sprintf("TXT/NULL ratio: %.0f%%", txtRatio*100),
			"sample: " + truncate(a.sample, 80),
		}
		f.WiresharkFilter = fmt.Sprintf("dns.qry.name contains %q", dom)
		f.Indicators = []Indicator{{Type: "domain", Value: dom}}
		f.Recommendation = "Block the domain, inspect the client for malware, and restrict outbound DNS to approved resolvers with monitoring."
		out = append(out, f)
	}
	return out
}

// exfil: large outbound transfer from an internal host to an external host.
func (d *classicDetector) exfil(c *traffic.Model) []Finding {
	type agg struct {
		out, in     int64
		flows       int
		internal    string
		external    string
		first, last time.Time
	}
	byPair := map[string]*agg{}
	for _, f := range c.Flows {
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
			a = &agg{internal: internal.String(), external: external.String()}
			byPair[key] = a
		}
		a.out += outBytes
		a.in += inBytes
		a.flows++
		a.first, a.last = fold(a.first, a.last, f.Start, f.End)
	}
	var out []Finding
	for _, a := range byPair {
		if a.out < d.cfg.ExfilMinBytes {
			continue
		}
		ratio := float64(a.out) / float64(a.in+1) // upload-dominant is more suspicious
		sev := Medium
		if ratio > 3 {
			sev = High
		}
		f := finding(d.Name(), CatClassic, sev,
			"Possible data exfiltration",
			fmt.Sprintf("%s sent %s outbound to external host %s (received %s back).",
				a.internal, humanBytes(a.out), a.external, humanBytes(a.in)))
		f.Technique = techExfil
		f.Src, f.Dst = a.internal, a.external
		f.FirstSeen, f.LastSeen = a.first, a.last
		f.Evidence = []string{
			fmt.Sprintf("outbound: %s", humanBytes(a.out)),
			fmt.Sprintf("inbound: %s", humanBytes(a.in)),
			fmt.Sprintf("upload/download ratio: %.1fx", ratio),
			fmt.Sprintf("flows: %d", a.flows),
		}
		f.WiresharkFilter = fmt.Sprintf("ip.addr==%s && ip.addr==%s", a.internal, a.external)
		f.Indicators = []Indicator{{Type: "ip", Value: a.external}}
		f.Recommendation = "Verify the destination and the data transferred; if unexpected, isolate the host and inspect for exfiltration tooling."
		out = append(out, f)
	}
	return out
}

// --- small shared helpers ---

// fold widens a [first,last] span to include the start/end of another record.
func fold(first, last, start, end time.Time) (time.Time, time.Time) {
	f, l := spanOf(first, last, start, end)
	return f, l
}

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
