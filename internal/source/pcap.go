package source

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

	"pcapsentry/internal/traffic"
)

// pcapSource reads a legacy-pcap or pcapng file in pure Go (no libpcap).
type pcapSource struct {
	path     string
	flowByID map[string]*traffic.Flow
}

func (s *pcapSource) Load() (*traffic.Model, error) {
	f, err := os.Open(s.path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	br := bufio.NewReader(f)
	magic, err := br.Peek(4)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", s.path, err)
	}

	var packets *gopacket.PacketSource
	if bytes.Equal(magic, []byte{0x0A, 0x0D, 0x0D, 0x0A}) { // pcapng SHB magic
		ng, err := pcapgo.NewNgReader(br, pcapgo.DefaultNgReaderOptions)
		if err != nil {
			return nil, fmt.Errorf("pcapng %s: %w", s.path, err)
		}
		packets = gopacket.NewPacketSource(ng, ng.LinkType())
	} else {
		r, err := pcapgo.NewReader(br)
		if err != nil {
			return nil, fmt.Errorf("pcap %s: %w", s.path, err)
		}
		packets = gopacket.NewPacketSource(r, r.LinkType())
	}
	packets.Lazy = true
	packets.NoCopy = true

	m := &traffic.Model{Path: s.path, Source: "pcap", Decrypted: false}
	s.flowByID = make(map[string]*traffic.Flow)
	for pkt := range packets.Packets() {
		s.ingest(m, pkt)
	}
	sort.Slice(m.Flows, func(i, j int) bool { return m.Flows[i].Bytes > m.Flows[j].Bytes })
	return m, nil
}

func (s *pcapSource) ingest(m *traffic.Model, pkt gopacket.Packet) {
	meta := pkt.Metadata()
	ts := meta.Timestamp
	length := meta.Length
	if length == 0 {
		length = meta.CaptureLength
	}

	m.Packets++
	m.Bytes += int64(length)
	m.Observe(ts)

	if arpLayer := pkt.Layer(layers.LayerTypeARP); arpLayer != nil {
		arp := arpLayer.(*layers.ARP)
		m.ARP = append(m.ARP, traffic.ARPRecord{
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
		return
	}

	var proto string
	var sPort, dPort uint16
	var flags traffic.TCPFlags

	if tl := pkt.Layer(layers.LayerTypeTCP); tl != nil {
		tcp := tl.(*layers.TCP)
		proto = "TCP"
		sPort, dPort = uint16(tcp.SrcPort), uint16(tcp.DstPort)
		flags = traffic.TCPFlags{SYN: tcp.SYN, ACK: tcp.ACK, FIN: tcp.FIN, RST: tcp.RST, PSH: tcp.PSH, URG: tcp.URG}
	} else if ul := pkt.Layer(layers.LayerTypeUDP); ul != nil {
		udp := ul.(*layers.UDP)
		proto = "UDP"
		sPort, dPort = uint16(udp.SrcPort), uint16(udp.DstPort)
	} else {
		return
	}

	s.recordFlow(m, proto, srcIP, dstIP, sPort, dPort, int64(length), flags, ts)

	if dnsLayer := pkt.Layer(layers.LayerTypeDNS); dnsLayer != nil {
		recordDNS(m, dnsLayer.(*layers.DNS), srcIP, dstIP, ts)
		return
	}
	if proto == "TCP" {
		payload := transportPayload(pkt)
		if len(payload) == 0 {
			return
		}
		if sni, ok := parseClientHelloSNI(payload); ok {
			m.TLS = append(m.TLS, traffic.TLSHello{Time: ts, SrcIP: srcIP, DstIP: dstIP, DstPort: dPort, SNI: sni})
			return
		}
		if ex, ok := parseHTTPRequest(payload); ok {
			ex.Time, ex.Client, ex.Server, ex.ServerPort = ts, srcIP, dstIP, dPort
			m.Exchanges = append(m.Exchanges, ex)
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

func flowID(proto string, aIP, bIP net.IP, aPort, bPort uint16) string {
	ae := fmt.Sprintf("%s:%d", aIP.String(), aPort)
	be := fmt.Sprintf("%s:%d", bIP.String(), bPort)
	if ae <= be {
		return proto + "|" + ae + "|" + be
	}
	return proto + "|" + be + "|" + ae
}

func (s *pcapSource) recordFlow(m *traffic.Model, proto string, srcIP, dstIP net.IP, sPort, dPort uint16, length int64, flags traffic.TCPFlags, ts time.Time) {
	id := flowID(proto, srcIP, dstIP, sPort, dPort)
	f := s.flowByID[id]
	if f == nil {
		f = &traffic.Flow{
			Proto: proto,
			AIP:   append(net.IP(nil), srcIP...), APort: sPort,
			BIP: append(net.IP(nil), dstIP...), BPort: dPort,
			Start: ts, End: ts,
		}
		s.flowByID[id] = f
		m.Flows = append(m.Flows, f)
	}
	f.Packets++
	f.Bytes += length
	if ts.Before(f.Start) {
		f.Start = ts
	}
	if ts.After(f.End) {
		f.End = ts
	}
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

func recordDNS(m *traffic.Model, dns *layers.DNS, srcIP, dstIP net.IP, ts time.Time) {
	if dns.QR {
		var name string
		if len(dns.Questions) > 0 {
			name = string(dns.Questions[0].Name)
		}
		var answers []string
		for _, a := range dns.Answers {
			switch {
			case a.IP != nil:
				answers = append(answers, a.IP.String())
			case len(a.CNAME) > 0:
				answers = append(answers, string(a.CNAME))
			case len(a.TXT) > 0:
				answers = append(answers, string(a.TXT))
			}
		}
		m.DNS = append(m.DNS, traffic.DNSQuery{Time: ts, SrcIP: srcIP, DstIP: dstIP, Name: name, IsResponse: true, Answers: answers})
		return
	}
	for _, q := range dns.Questions {
		m.DNS = append(m.DNS, traffic.DNSQuery{Time: ts, SrcIP: srcIP, DstIP: dstIP, Name: string(q.Name), QType: q.Type.String()})
	}
}
