package source

import (
	"strings"

	"pcapsentry/internal/traffic"
)

// parseClientHelloSNI extracts the SNI from a TLS ClientHello in a TCP payload.
// It is bounds-checked throughout: malformed or truncated records yield no SNI.
func parseClientHelloSNI(b []byte) (string, bool) {
	if len(b) < 43 || b[0] != 0x16 { // handshake record
		return "", false
	}
	rec := b[5:]
	if len(rec) < 4 || rec[0] != 0x01 { // ClientHello
		return "", false
	}
	hs := rec[4:]
	pos := 0
	if len(hs) < pos+34 { // client_version(2) + random(32)
		return "", false
	}
	pos += 34
	if len(hs) < pos+1 {
		return "", false
	}
	pos += 1 + int(hs[pos]) // session id
	if len(hs) < pos+2 {
		return "", false
	}
	pos += 2 + (int(hs[pos])<<8 | int(hs[pos+1])) // cipher suites
	if len(hs) < pos+1 {
		return "", false
	}
	pos += 1 + int(hs[pos]) // compression methods
	if len(hs) < pos+2 {
		return "", false
	}
	extTotal := int(hs[pos])<<8 | int(hs[pos+1])
	pos += 2
	end := pos + extTotal
	if end > len(hs) {
		end = len(hs)
	}
	for pos+4 <= end {
		extType := int(hs[pos])<<8 | int(hs[pos+1])
		extLen := int(hs[pos+2])<<8 | int(hs[pos+3])
		pos += 4
		if pos+extLen > end {
			return "", false
		}
		if extType == 0x0000 { // server_name
			ext := hs[pos : pos+extLen]
			if len(ext) < 5 {
				return "", false
			}
			nameLen := int(ext[3])<<8 | int(ext[4])
			if 5+nameLen > len(ext) {
				return "", false
			}
			return string(ext[5 : 5+nameLen]), true
		}
		pos += extLen
	}
	return "", false
}

var httpMethods = []string{"GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE "}

// parseHTTPRequest recognises a cleartext HTTP/1.x request at the start of a TCP
// payload and returns it as a request-only HTTPExchange (Decrypted=false).
func parseHTTPRequest(b []byte) (traffic.HTTPExchange, bool) {
	s := string(b)
	isHTTP := false
	for _, mth := range httpMethods {
		if strings.HasPrefix(s, mth) {
			isHTTP = true
			break
		}
	}
	if !isHTTP {
		return traffic.HTTPExchange{}, false
	}

	headerPart := s
	body := ""
	if idx := strings.Index(s, "\r\n\r\n"); idx >= 0 {
		headerPart = s[:idx]
		body = s[idx+4:]
	}
	lines := strings.Split(headerPart, "\r\n")
	if len(lines) == 0 {
		return traffic.HTTPExchange{}, false
	}
	reqLine := strings.Fields(lines[0])
	if len(reqLine) < 2 {
		return traffic.HTTPExchange{}, false
	}
	ex := traffic.HTTPExchange{Method: reqLine[0], Path: reqLine[1], ReqHeaders: map[string]string{}}
	for _, line := range lines[1:] {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		ex.ReqHeaders[canonHeader(k)] = v
		if strings.EqualFold(k, "host") {
			ex.Host = v
		}
	}
	if len(body) > 2048 {
		body = body[:2048]
	}
	ex.ReqBody = body
	return ex, true
}

func canonHeader(k string) string {
	parts := strings.Split(strings.ToLower(k), "-")
	for i, p := range parts {
		if p != "" {
			parts[i] = strings.ToUpper(p[:1]) + p[1:]
		}
	}
	return strings.Join(parts, "-")
}
