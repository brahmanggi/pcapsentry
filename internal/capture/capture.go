// Package capture is a deep module: Load reads an entire pcap/pcapng file
// (pure Go, no libpcap) and returns a rich, read-only model of what happened on
// the wire. All parsing complexity — link/network/transport decoding, flow
// aggregation, DNS, TLS SNI and cleartext HTTP extraction — lives behind that
// single entry point. Detectors consume the model; they never touch raw bytes.
package capture

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"os"
	"sort"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

// Capture is the parsed read-model of a single pcap file.
type Capture struct {
	Path     string
	Start    time.Time
	End      time.Time
	Packets  int
	Bytes    int64
	Flows    []*Flow
	DNS      []DNSQuery
	TLS      []TLSHello
	HTTP     []HTTPRequest
	ARP      []ARPRecord
	flowByID map[string]*Flow
}

// Duration is the wall-clock span of the capture.
func (c *Capture) Duration() time.Duration {
	if c.End.Before(c.Start) {
		return 0
	}
	return c.End.Sub(c.Start)
}

// TCPFlags is the subset of TCP control flags the detectors care about.
type TCPFlags struct {
	SYN, ACK, FIN, RST, PSH, URG bool
}

// Flow is a bidirectional conversation keyed by its 5-tuple. "A" is the side
// that sent the first packet we saw (the apparent initiator).
type Flow struct {
	Proto   string // "TCP", "UDP"
	AIP     net.IP
	BIP     net.IP
	APort   uint16
	BPort   uint16
	Packets int
	Bytes   int64

	BytesAtoB int64 // initiator -> responder (outbound for the initiator)
	BytesBtoA int64

	SynCount    int
	SynAckCount int
	RstCount    int

	Start time.Time
	End   time.Time
}

// Initiator / Responder give the apparent client and server endpoints.
func (f *Flow) InitiatorIP() net.IP { return f.AIP }
func (f *Flow) ResponderIP() net.IP { return f.BIP }
func (f *Flow) ResponderPort() uint16 { return f.BPort }

// DNSQuery is one DNS question or answer record.
type DNSQuery struct {
	Time       time.Time
	SrcIP      net.IP
	DstIP      net.IP
	Name       string
	QType      string
	IsResponse bool
	Answers    []string
}

// TLSHello is a TLS ClientHello with its extracted SNI server name.
type TLSHello struct {
	Time    time.Time
	SrcIP   net.IP
	DstIP   net.IP
	DstPort uint16
	SNI     string
}

// HTTPRequest is a cleartext (unencrypted) HTTP request line + a body snippet.
type HTTPRequest struct {
	Time      time.Time
	SrcIP     net.IP
	DstIP     net.IP
	DstPort   uint16
	Method    string
	Host      string
	Path      string
	UserAgent string
	Body      string // decoded request payload snippet (may be empty)
}

// ARPRecord captures the sender IP->MAC binding advertised by an ARP packet.
type ARPRecord struct {
	Time      time.Time
	Operation uint16 // 1 request, 2 reply
	SenderIP  net.IP
	SenderMAC net.HardwareAddr
}

// Load parses the file at path into a Capture. It auto-detects legacy pcap vs
// pcapng by magic number and decodes with the link type declared in the file.
func Load(path string) (*Capture, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	br := bufio.NewReader(f)
	magic, err := br.Peek(4)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}

	var source *gopacket.PacketSource
	// pcapng section-header-block magic is 0x0A0D0D0A.
	if bytes.Equal(magic, []byte{0x0A, 0x0D, 0x0D, 0x0A}) {
		ng, err := pcapgo.NewNgReader(br, pcapgo.DefaultNgReaderOptions)
		if err != nil {
			return nil, fmt.Errorf("pcapng %s: %w", path, err)
		}
		source = gopacket.NewPacketSource(ng, ng.LinkType())
	} else {
		r, err := pcapgo.NewReader(br)
		if err != nil {
			return nil, fmt.Errorf("pcap %s: %w", path, err)
		}
		source = gopacket.NewPacketSource(r, r.LinkType())
	}
	source.Lazy = true
	source.NoCopy = true

	c := &Capture{Path: path, flowByID: make(map[string]*Flow)}
	for pkt := range source.Packets() {
		c.ingest(pkt)
	}
	sort.Slice(c.Flows, func(i, j int) bool { return c.Flows[i].Bytes > c.Flows[j].Bytes })
	return c, nil
}

func (c *Capture) ingest(pkt gopacket.Packet) {
	meta := pkt.Metadata()
	ts := meta.Timestamp
	length := meta.Length
	if length == 0 {
		length = meta.CaptureLength
	}

	c.Packets++
	c.Bytes += int64(length)
	if c.Start.IsZero() || ts.Before(c.Start) {
		c.Start = ts
	}
	if ts.After(c.End) {
		c.End = ts
	}

	// ARP (link layer, no IP).
	if arpLayer := pkt.Layer(layers.LayerTypeARP); arpLayer != nil {
		arp := arpLayer.(*layers.ARP)
		c.ARP = append(c.ARP, ARPRecord{
			Time:      ts,
			Operation: arp.Operation,
			SenderIP:  net.IP(append([]byte(nil), arp.SourceProtAddress...)),
			SenderMAC: net.HardwareAddr(append([]byte(nil), arp.SourceHwAddress...)),
		})
		return
	}

	var srcIP, dstIP net.IP
	switch {
	case pkt.Layer(layers.LayerTypeIPv4) != nil:
		ip := pkt.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
		srcIP, dstIP = ip.SrcIP, ip.DstIP
	case pkt.Layer(layers.LayerTypeIPv6) != nil:
		ip := pkt.Layer(layers.LayerTypeIPv6).(*layers.IPv6)
		srcIP, dstIP = ip.SrcIP, ip.DstIP
	default:
		return // non-IP packet we don't model
	}

	var proto string
	var sPort, dPort uint16
	var flags TCPFlags

	if tl := pkt.Layer(layers.LayerTypeTCP); tl != nil {
		tcp := tl.(*layers.TCP)
		proto = "TCP"
		sPort, dPort = uint16(tcp.SrcPort), uint16(tcp.DstPort)
		flags = TCPFlags{SYN: tcp.SYN, ACK: tcp.ACK, FIN: tcp.FIN, RST: tcp.RST, PSH: tcp.PSH, URG: tcp.URG}
	} else if ul := pkt.Layer(layers.LayerTypeUDP); ul != nil {
		udp := ul.(*layers.UDP)
		proto = "UDP"
		sPort, dPort = uint16(udp.SrcPort), uint16(udp.DstPort)
	} else {
		return // ICMP and friends: counted in totals, not flow-tracked
	}

	c.recordFlow(proto, srcIP, dstIP, sPort, dPort, int64(length), flags, ts)

	// Application-layer extraction.
	if dnsLayer := pkt.Layer(layers.LayerTypeDNS); dnsLayer != nil {
		c.recordDNS(dnsLayer.(*layers.DNS), srcIP, dstIP, ts)
		return
	}
	if proto == "TCP" {
		payload := transportPayload(pkt)
		if len(payload) == 0 {
			return
		}
		if sni, ok := parseClientHelloSNI(payload); ok {
			c.TLS = append(c.TLS, TLSHello{Time: ts, SrcIP: srcIP, DstIP: dstIP, DstPort: dPort, SNI: sni})
			return
		}
		if req, ok := parseHTTPRequest(payload); ok {
			req.Time, req.SrcIP, req.DstIP, req.DstPort = ts, srcIP, dstIP, dPort
			c.HTTP = append(c.HTTP, req)
		}
	}
}

func transportPayload(pkt gopacket.Packet) []byte {
	if app := pkt.ApplicationLayer(); app != nil {
		return app.Payload()
	}
	if t := pkt.TransportLayer(); t != nil {
		return t.LayerPayload()
	}
	return nil
}

func flowID(proto string, aIP, bIP net.IP, aPort, bPort uint16) (string, bool) {
	ae := fmt.Sprintf("%s:%d", aIP.String(), aPort)
	be := fmt.Sprintf("%s:%d", bIP.String(), bPort)
	// Canonical, direction-independent key; second return reports whether the
	// given (a) endpoint sorts first, so callers know original direction.
	if ae <= be {
		return proto + "|" + ae + "|" + be, true
	}
	return proto + "|" + be + "|" + ae, false
}

func (c *Capture) recordFlow(proto string, srcIP, dstIP net.IP, sPort, dPort uint16, length int64, flags TCPFlags, ts time.Time) {
	id, _ := flowID(proto, srcIP, dstIP, sPort, dPort)
	f := c.flowByID[id]
	if f == nil {
		// First packet defines the A (initiator) side.
		f = &Flow{
			Proto: proto,
			AIP:   append(net.IP(nil), srcIP...), APort: sPort,
			BIP: append(net.IP(nil), dstIP...), BPort: dPort,
			Start: ts, End: ts,
		}
		c.flowByID[id] = f
		c.Flows = append(c.Flows, f)
	}
	f.Packets++
	f.Bytes += length
	if ts.Before(f.Start) {
		f.Start = ts
	}
	if ts.After(f.End) {
		f.End = ts
	}
	// Direction relative to the recorded initiator (A).
	if srcIP.Equal(f.AIP) && sPort == f.APort {
		f.BytesAtoB += length
	} else {
		f.BytesBtoA += length
	}
	if proto == "TCP" {
		switch {
		case flags.SYN && flags.ACK:
			f.SynAckCount++
		case flags.SYN:
			f.SynCount++
		}
		if flags.RST {
			f.RstCount++
		}
	}
}

func (c *Capture) recordDNS(dns *layers.DNS, srcIP, dstIP net.IP, ts time.Time) {
	if dns.QR {
		// Response: record the question name with its answers.
		var name string
		if len(dns.Questions) > 0 {
			name = string(dns.Questions[0].Name)
		}
		var answers []string
		for _, a := range dns.Answers {
			if a.IP != nil {
				answers = append(answers, a.IP.String())
			} else if len(a.CNAME) > 0 {
				answers = append(answers, string(a.CNAME))
			} else if len(a.TXT) > 0 {
				answers = append(answers, string(a.TXT))
			}
		}
		c.DNS = append(c.DNS, DNSQuery{Time: ts, SrcIP: srcIP, DstIP: dstIP, Name: name, IsResponse: true, Answers: answers})
		return
	}
	for _, q := range dns.Questions {
		c.DNS = append(c.DNS, DNSQuery{
			Time: ts, SrcIP: srcIP, DstIP: dstIP,
			Name: string(q.Name), QType: q.Type.String(),
		})
	}
}

// ReadDirCheck is a trivial guard so callers can validate a path is a regular
// file before loading (keeps error messages friendly in the CLI).
func ReadDirCheck(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if fi.IsDir() {
		return fmt.Errorf("%s is a directory, expected a .pcap/.pcapng file", path)
	}
	return nil
}
