// Package source is the input seam: each adapter turns one input format into a
// traffic.Model. pcap gives flows + packet metadata; HAR and proxy-JSONL give
// decrypted HTTP exchanges (full request and response bodies) that let the
// content-aware detectors actually see what was sent to and from AI services.
package source

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"

	"pcapsentry/internal/traffic"
)

// Source produces a traffic.Model from one input.
type Source interface {
	Load() (*traffic.Model, error)
}

// Format names an input format. Auto detects from the file.
type Format string

const (
	Auto      Format = "auto"
	Pcap      Format = "pcap"
	HAR       Format = "har"
	ProxyJSON Format = "jsonl"
)

// ParseFormat maps a CLI string to a Format.
func ParseFormat(s string) (Format, bool) {
	switch Format(strings.ToLower(s)) {
	case Auto:
		return Auto, true
	case Pcap:
		return Pcap, true
	case HAR:
		return HAR, true
	case ProxyJSON, "json", "proxy":
		return ProxyJSON, true
	}
	return Auto, false
}

// Load opens path, resolves the format (detecting it when f == Auto), and
// returns the parsed model.
func Load(path string, f Format) (*traffic.Model, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.IsDir() {
		return nil, fmt.Errorf("%s is a directory, expected a capture or log file", path)
	}
	if f == Auto {
		f, err = detectFormat(path)
		if err != nil {
			return nil, err
		}
	}
	var m *traffic.Model
	switch f {
	case Pcap:
		m, err = (&pcapSource{path: path}).Load()
	case HAR:
		m, err = (&harSource{path: path}).Load()
	case ProxyJSON:
		m, err = (&jsonlSource{path: path}).Load()
	default:
		return nil, fmt.Errorf("unsupported format %q", f)
	}
	if err != nil {
		return nil, err
	}
	// Record the input's SHA-256 for evidence integrity / chain of custody.
	if sum, herr := hashFile(path); herr == nil {
		m.SHA256 = sum
	}
	return m, nil
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// detectFormat sniffs the first bytes: pcap/pcapng magic numbers, a HAR JSON
// object ("log" key near the top), or newline-delimited JSON objects.
func detectFormat(path string) (Format, error) {
	f, err := os.Open(path)
	if err != nil {
		return Auto, err
	}
	defer f.Close()
	br := bufio.NewReader(f)
	head, _ := br.Peek(512)
	if len(head) < 2 {
		return Auto, fmt.Errorf("%s is too small to analyze", path)
	}

	// pcap magics: a1b2c3d4 / d4c3b2a1 / a1b23c4d (ns), pcapng: 0a0d0d0a.
	switch {
	case bytes.HasPrefix(head, []byte{0xA1, 0xB2, 0xC3, 0xD4}),
		bytes.HasPrefix(head, []byte{0xD4, 0xC3, 0xB2, 0xA1}),
		bytes.HasPrefix(head, []byte{0xA1, 0xB2, 0x3C, 0x4D}),
		bytes.HasPrefix(head, []byte{0x4D, 0x3C, 0xB2, 0xA1}),
		bytes.HasPrefix(head, []byte{0x0A, 0x0D, 0x0D, 0x0A}):
		return Pcap, nil
	}

	trimmed := strings.TrimLeft(string(head), " \t\r\n")
	if strings.HasPrefix(trimmed, "{") {
		if strings.Contains(trimmed, "\"log\"") {
			return HAR, nil
		}
		// A JSON object that isn't a HAR envelope: treat as proxy JSONL (one
		// object per line). A single pretty-printed object is still valid JSONL
		// of length one for our reader.
		return ProxyJSON, nil
	}
	return Auto, fmt.Errorf("could not detect format of %s; pass --format pcap|har|jsonl", path)
}
