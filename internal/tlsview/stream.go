package tlsview

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/net/http2/hpack"
)

// stream decodes what a program sends on one connection. It keeps no more than
// it needs to find the next request.
type stream struct {
	// request is called with each request. The path has no query.
	request func(method, host, path string)

	state state
	// buf is an incomplete request, line or frame.
	buf []byte
	// left is how much of a body, chunk or frame is still to come.
	left int64

	// For HTTP/2.
	headers *hpack.Decoder
	fields  fields
	block   []byte // the headers so far, while more of them follow
	inBlock bool
}

type state int

const (
	atStart      state = iota
	inRequest          // reading the headers of an HTTP/1 request
	inBody             // left bytes of a body remain
	atChunk            // reading the length of a chunk
	inChunk            // left bytes of a chunk remain, with the end of its line
	inTrailer          // reading what follows the last chunk
	outOfStep          // until a request begins at the start of a write
	atFrame            // reading the header of an HTTP/2 frame
	inHeaders          // reading an HTTP/2 frame with headers
	inFrame            // left bytes of another HTTP/2 frame remain
	notHTTP            // for good
	unreadable         // for good: HTTP/2 can't be read without its start
	maxRequest   = 64 << 10
	maxHeaders   = 1 << 20
	maxChunkLine = 4 << 10
)

const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// fields are the parts of a request's headers that are kept.
type fields struct{ method, authority, host, path string }

// write decodes one write. data is its first part, and total its length.
func (s *stream) write(data []byte, total int64) {
	// A connection can take the place of an earlier one in memory.
	if s.state != atStart && s.state != inBody && bytes.HasPrefix(data, []byte(preface)) {
		*s = stream{request: s.request}
	}
	if s.state == outOfStep && beginsRequest(data) {
		s.state = inRequest
	}
	missing := total - int64(len(data))
	for len(data) > 0 {
		n := s.read(data)
		if n < 0 {
			break
		}
		data = data[n:]
	}
	if missing > 0 {
		s.miss(missing)
	}
}

// lose is called when something may have been missed.
func (s *stream) lose() { s.miss(1 << 62) }

// miss skips bytes that weren't seen.
func (s *stream) miss(n int64) {
	switch s.state {
	case inBody, inChunk, inFrame:
		if n <= s.left {
			s.advance(n)
			return
		}
	case inRequest:
		// The request may still have what is needed.
		if i := bytes.LastIndex(s.buf, []byte("\r\n")); i >= 0 {
			s.parse(append(s.buf[:i:i], "\r\n\r\n"...))
		}
	case notHTTP, unreadable:
		return
	}
	switch s.state {
	case atFrame, inHeaders, inFrame:
		s.become(unreadable)
	default:
		s.become(outOfStep)
	}
}

func (s *stream) become(next state) {
	s.state, s.left, s.buf = next, 0, nil
	if next == unreadable || next == notHTTP {
		s.headers, s.block = nil, nil
	}
}

// advance skips part of a body, chunk or frame.
func (s *stream) advance(n int64) {
	if s.left -= n; s.left > 0 {
		return
	}
	switch s.state {
	case inBody:
		s.state = inRequest
	case inChunk:
		s.state = atChunk
	case inFrame:
		s.state = atFrame
	}
}

// read decodes the start of data and returns how much that was, or -1 to ignore
// all of it.
func (s *stream) read(data []byte) int {
	switch s.state {
	case atStart:
		n := 0
		for n < len(data) && len(s.buf) < len(preface) && data[n] == preface[len(s.buf)] {
			s.buf = append(s.buf, data[n])
			n++
		}
		switch {
		case len(s.buf) == len(preface):
			s.state, s.buf = atFrame, nil
			s.headers = hpack.NewDecoder(4096, s.field)
			// The server says how large the table can be, which isn't seen.
			s.headers.SetAllowedMaxDynamicTableSize(maxHeaders)
		case n == len(data):
		case mayBeRequest(slices.Concat(s.buf, data[n:])):
			s.state = inRequest
		default:
			s.become(notHTTP)
			return -1
		}
		return n
	case inRequest:
		before := len(s.buf)
		s.buf = append(s.buf, data...)
		end := bytes.Index(s.buf, []byte("\r\n\r\n"))
		if end < 0 {
			if len(s.buf) > maxRequest || !mayBeRequest(s.buf) {
				s.become(outOfStep)
				return -1
			}
			return len(data)
		}
		head := s.buf[:end+4]
		s.buf = nil
		s.parse(head)
		return len(head) - before
	case atChunk:
		line, n := s.line(data)
		if line == nil {
			return n
		}
		size, _, _ := strings.Cut(string(line), ";")
		length, err := strconv.ParseUint(strings.TrimSpace(size), 16, 62)
		switch {
		case err != nil:
			s.become(outOfStep)
			return -1
		case length == 0:
			s.state = inTrailer
		default:
			s.state, s.left = inChunk, int64(length)+2
		}
		return n
	case inTrailer:
		line, n := s.line(data)
		if line != nil && len(line) == 0 {
			s.state = inRequest
		}
		return n
	case inBody, inChunk, inFrame:
		n := min(int64(len(data)), s.left)
		s.advance(n)
		return int(n)
	case atFrame:
		n := s.fill(data, 9)
		if len(s.buf) < 9 {
			return n
		}
		length := int64(binary.BigEndian.Uint32(s.buf) >> 8)
		kind := s.buf[3]
		isHeaders := kind == 1 || kind == 9
		if s.inBlock != (kind == 9) || (isHeaders && length+int64(len(s.block)) > maxHeaders) {
			s.become(unreadable)
			return -1
		}
		if isHeaders {
			// The frame's header stays in buf.
			s.state, s.left = inHeaders, length+9
			if length == 0 {
				s.frame()
			}
			return n
		}
		s.buf = nil
		if length > 0 {
			s.state, s.left = inFrame, length
		}
		return n
	case inHeaders:
		n := s.fill(data, int(s.left))
		if int64(len(s.buf)) == s.left {
			s.frame()
		}
		return n
	}
	return -1
}

// fill adds to buf until it has a length.
func (s *stream) fill(data []byte, length int) int {
	n := min(len(data), length-len(s.buf))
	s.buf = append(s.buf, data[:n]...)
	return n
}

// line returns the next line without its end, or nil if that hasn't come yet.
func (s *stream) line(data []byte) (line []byte, n int) {
	before := len(s.buf)
	s.buf = append(s.buf, data...)
	i := bytes.Index(s.buf, []byte("\r\n"))
	if i < 0 {
		if len(s.buf) > maxChunkLine {
			s.become(outOfStep)
			return nil, -1
		}
		return nil, len(data)
	}
	line = s.buf[:i:i]
	s.buf = nil
	return line, i + 2 - before
}

// parse reads the headers of an HTTP/1 request.
func (s *stream) parse(head []byte) {
	r, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(head)))
	if err != nil {
		s.become(outOfStep)
		return
	}
	s.report(r.Method, r.Host, r.RequestURI)
	s.buf = nil
	switch {
	case r.Method == http.MethodConnect || r.Header.Get("Upgrade") != "":
		// Something else may follow.
		s.become(outOfStep)
	case r.ContentLength < 0:
		s.state = atChunk
	case r.ContentLength > 0:
		s.state, s.left = inBody, r.ContentLength
	default:
		s.state = inRequest
	}
}

// frame reads an HTTP/2 frame with headers, which is in buf.
func (s *stream) frame() {
	kind, flags, data := s.buf[3], s.buf[4], s.buf[9:]
	s.state, s.left, s.buf = atFrame, 0, nil
	if kind == 1 {
		padding := 0
		if flags&0x8 != 0 && len(data) > 0 {
			padding, data = int(data[0]), data[1:]
		}
		if flags&0x20 != 0 { // a priority
			data = data[min(5, len(data)):]
		}
		if padding > len(data) {
			s.become(unreadable)
			return
		}
		data = data[:len(data)-padding]
	}
	s.block = append(s.block, data...)
	if s.inBlock = flags&0x4 == 0; s.inBlock {
		return
	}
	s.fields = fields{}
	_, err := s.headers.Write(s.block)
	if err == nil {
		err = s.headers.Close()
	}
	s.block = nil
	if err != nil {
		s.become(unreadable)
		return
	}
	f := s.fields
	s.fields = fields{}
	if f.method == "" {
		return // it follows a body
	}
	if f.authority == "" {
		f.authority = f.host
	}
	s.report(f.method, f.authority, f.path)
}

func (s *stream) field(f hpack.HeaderField) {
	switch f.Name {
	case ":method":
		s.fields.method = f.Value
	case ":authority":
		s.fields.authority = f.Value
	case ":path":
		s.fields.path = f.Value
	case "host":
		s.fields.host = f.Value
	}
}

func (s *stream) report(method, host, target string) {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	// Only the path is kept, written as the gateway writes it.
	path := ""
	if i := strings.IndexAny(target, "?#"); i >= 0 {
		target = target[:i]
	}
	if u, err := url.ParseRequestURI(target); err == nil && u.Opaque == "" && method != http.MethodConnect {
		path = u.EscapedPath()
	}
	s.request(method, strings.ToLower(strings.Trim(host, "[]")), path)
}

// mayBeRequest reports whether an HTTP/1 request can begin with b.
func mayBeRequest(b []byte) bool {
	line, _, whole := bytes.Cut(b, []byte("\r\n"))
	method, rest, found := bytes.Cut(line, []byte(" "))
	if len(method) == 0 || len(method) > 32 {
		return false
	}
	for _, c := range method {
		if (c < 'A' || c > 'Z') && c != '-' && c != '_' {
			return false
		}
	}
	if !found {
		return !whole
	}
	for _, c := range rest {
		if c < ' ' || c == 0x7f {
			return c == '\r' && !whole
		}
	}
	return !whole || bytes.HasSuffix(rest, []byte(" HTTP/1.1")) || bytes.HasSuffix(rest, []byte(" HTTP/1.0"))
}

// beginsRequest reports whether b begins with the first line of a request.
func beginsRequest(b []byte) bool {
	return bytes.Contains(b, []byte("\r\n")) && mayBeRequest(b)
}
