package capture

import (
	"strings"
)

// parseClientHelloSNI extracts the Server Name Indication from a TLS
// ClientHello carried in a TCP payload. It returns ("", false) for anything
// that isn't a ClientHello with an SNI extension. The parser is bounds-checked
// throughout: malformed or truncated records simply yield no SNI.
func parseClientHelloSNI(b []byte) (string, bool) {
	// TLS record header: type(1)=22 handshake, version(2), length(2).
	if len(b) < 43 || b[0] != 0x16 {
		return "", false
	}
	// Handshake header: type(1)=1 ClientHello, length(3).
	rec := b[5:]
	if len(rec) < 4 || rec[0] != 0x01 {
		return "", false
	}
	hs := rec[4:]
	pos := 0
	// client version(2) + random(32)
	if len(hs) < pos+34 {
		return "", false
	}
	pos += 34
	// session id
	if len(hs) < pos+1 {
		return "", false
	}
	sidLen := int(hs[pos])
	pos += 1 + sidLen
	// cipher suites
	if len(hs) < pos+2 {
		return "", false
	}
	csLen := int(hs[pos])<<8 | int(hs[pos+1])
	pos += 2 + csLen
	// compression methods
	if len(hs) < pos+1 {
		return "", false
	}
	cmLen := int(hs[pos])
	pos += 1 + cmLen
	// extensions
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
			// server_name_list length(2), name_type(1)=0 host_name, name length(2)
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
// payload and extracts the request line, Host, User-Agent, and a body snippet.
func parseHTTPRequest(b []byte) (HTTPRequest, bool) {
	s := string(b)
	isHTTP := false
	for _, m := range httpMethods {
		if strings.HasPrefix(s, m) {
			isHTTP = true
			break
		}
	}
	if !isHTTP {
		return HTTPRequest{}, false
	}

	headerPart := s
	body := ""
	if idx := strings.Index(s, "\r\n\r\n"); idx >= 0 {
		headerPart = s[:idx]
		body = s[idx+4:]
	}
	lines := strings.Split(headerPart, "\r\n")
	if len(lines) == 0 {
		return HTTPRequest{}, false
	}
	reqLine := strings.Fields(lines[0])
	if len(reqLine) < 2 {
		return HTTPRequest{}, false
	}
	req := HTTPRequest{Method: reqLine[0], Path: reqLine[1]}
	for _, line := range lines[1:] {
		lower := strings.ToLower(line)
		switch {
		case strings.HasPrefix(lower, "host:"):
			req.Host = strings.TrimSpace(line[len("host:"):])
		case strings.HasPrefix(lower, "user-agent:"):
			req.UserAgent = strings.TrimSpace(line[len("user-agent:"):])
		}
	}
	if len(body) > 512 {
		body = body[:512]
	}
	req.Body = body
	return req, true
}
