package tlsview

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// decode returns the requests in a list of writes, and how the stream ended.
func decode(writes ...[]byte) ([]string, state) {
	var got []string
	s := &stream{request: func(method, host, path string) { got = append(got, method+" "+host+path) }}
	for _, w := range writes {
		s.write(w[:min(len(w), 16384)], int64(len(w)))
	}
	return got, s.state
}

func bytesOf(s ...string) [][]byte {
	var out [][]byte
	for _, w := range s {
		out = append(out, []byte(w))
	}
	return out
}

func TestHTTP1(t *testing.T) {
	large := strings.Repeat("x", 50000)
	for name, tc := range map[string]struct {
		writes []string
		want   []string
	}{
		"simple":        {[]string{"GET /a?token=x HTTP/1.1\r\nHost: API.example.com:8443\r\n\r\n"}, []string{"GET api.example.com/a"}},
		"no host":       {[]string{"GET /a HTTP/1.0\r\n\r\n"}, []string{"GET /a"}},
		"IPv6":          {[]string{"GET /a HTTP/1.1\r\nHost: [2001:db8::1]:443\r\n\r\n"}, []string{"GET 2001:db8::1/a"}},
		"any path":      {[]string{"OPTIONS * HTTP/1.1\r\nHost: h\r\n\r\n"}, []string{"OPTIONS h*"}},
		"full URL":      {[]string{"GET https://a.example/p?q HTTP/1.1\r\nHost: b.example\r\n\r\n"}, []string{"GET a.example/p"}},
		"pieces":        {[]string{"PO", "ST /a HT", "TP/1.1\r\nHost: h\r", "\nContent-Length: 5\r\n\r\nab", "cdeGET /b HTTP/1.1\r\nHost: h\r\n\r\n"}, []string{"POST h/a", "GET h/b"}},
		"together":      {[]string{"GET /a HTTP/1.1\r\nHost: h\r\n\r\nGET /b HTTP/1.1\r\nHost: h\r\n\r\n"}, []string{"GET h/a", "GET h/b"}},
		"body":          {[]string{"PUT /a HTTP/1.1\r\nHost: h\r\nContent-Length: 50000\r\n\r\n", large, "GET /b HTTP/1.1\r\nHost: h\r\n\r\n"}, []string{"PUT h/a", "GET h/b"}},
		"body as well":  {[]string{"PUT /a HTTP/1.1\r\nHost: h\r\nContent-Length: 50000\r\n\r\n" + large, "GET /b HTTP/1.1\r\nHost: h\r\n\r\n"}, []string{"PUT h/a", "GET h/b"}},
		"fake request":  {[]string{"PUT /a HTTP/1.1\r\nHost: h\r\nContent-Length: 30\r\n\r\n", "GET /secret HTTP/1.1\r\nA: b\r\n\r\n", "GET /b HTTP/1.1\r\nHost: h\r\n\r\n"}, []string{"PUT h/a", "GET h/b"}},
		"chunks":        {[]string{"PUT /a HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n", "5\r\nhello\r\n", "a;x=y\r\n", "GET /c HTT", "\r\n0\r\nTrailer: 1\r\n\r\n", "GET /b HTTP/1.1\r\nHost: h\r\n\r\n"}, []string{"PUT h/a", "GET h/b"}},
		"large chunk":   {[]string{"PUT /a HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n", "c350\r\n" + large + "\r\n", "0\r\n\r\n", "GET /b HTTP/1.1\r\nHost: h\r\n\r\n"}, []string{"PUT h/a", "GET h/b"}},
		"lost in chunk": {[]string{"PUT /a HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n", "c350\r\n" + large + "\r\n0\r\n\r\n", "GET /b HTTP/1.1\r\nHost: h\r\n\r\n"}, []string{"PUT h/a", "GET h/b"}},
		"large headers": {[]string{"GET /a HTTP/1.1\r\nHost: h\r\nCookie: " + large + "\r\n\r\n", "GET /b HTTP/1.1\r\nHost: h\r\n\r\n"}, []string{"GET h/a", "GET h/b"}},
		"tunnel":        {[]string{"CONNECT in.example:443 HTTP/1.1\r\nHost: in.example:443\r\n\r\n", "\x16\x03\x01\x02", "GET /b HTTP/1.1\r\nHost: h\r\n\r\n"}, []string{"CONNECT in.example", "GET h/b"}},
		"websocket":     {[]string{"GET /ws HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", "\x81\x85abcd"}, []string{"GET h/ws"}},
		"midway":        {[]string{"PUT /a HTTP/1.1\r\nHost: h\r\nContent-Length: x\r\n\r\n", "the rest of a body", "GET /b HTTP/1.1\r\nHost: h\r\n\r\n"}, []string{"GET h/b"}},
		"other":         {[]string{"\x10\x16\x00\x04MQTT", "GET /b HTTP/1.1\r\nHost: h\r\n\r\n"}, nil},
		"mail":          {[]string{"EHLO example.com\r\n", "AUTH PLAIN c2VjcmV0\r\n"}, nil},
		"binary":        {[]string{"GET \x00\x01 HTTP/1.1\r\n\r\n"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			if got, _ := decode(bytesOf(tc.writes...)...); !slices.Equal(got, tc.want) {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// h2 writes HTTP/2 as a client does.
type h2 struct {
	bytes.Buffer
	*http2.Framer
	enc   *hpack.Encoder
	block bytes.Buffer
}

func newH2() *h2 {
	c := new(h2)
	c.WriteString(preface)
	c.Framer = http2.NewFramer(&c.Buffer, nil)
	c.enc = hpack.NewEncoder(&c.block)
	return c
}

func (c *h2) headers(fields ...string) []byte {
	c.block.Reset()
	for i := 0; i < len(fields); i += 2 {
		c.enc.WriteField(hpack.HeaderField{Name: fields[i], Value: fields[i+1], Sensitive: fields[i] == "authorization"})
	}
	return bytes.Clone(c.block.Bytes())
}

// take returns what was written since the last time.
func (c *h2) take() []byte {
	b := bytes.Clone(c.Bytes())
	c.Reset()
	return b
}

func (c *h2) get(stream uint32, path string, end bool) {
	c.WriteHeaders(http2.HeadersFrameParam{StreamID: stream, EndHeaders: true, EndStream: end, BlockFragment: c.headers(
		":method", "GET", ":scheme", "https", ":authority", "api.example.com", ":path", path, "authorization", "Bearer secret", "x-build", "same-every-time")})
}

func TestHTTP2(t *testing.T) {
	c := newH2()
	c.WriteSettings()
	c.get(1, "/a?token=x", true)
	c.get(3, "/a", false)
	first := c.take()
	c.WriteData(3, false, make([]byte, 40000))
	data := c.take()
	c.WriteHeaders(http2.HeadersFrameParam{StreamID: 3, EndHeaders: true, EndStream: true, BlockFragment: c.headers("x-checksum", "1")})
	c.WritePing(false, [8]byte{})
	// Padding, a priority, and headers in several frames.
	block := c.headers(":method", "POST", ":authority", "b.example:8443", ":path", "/b#x", "cookie", strings.Repeat("y", 3000))
	c.WriteHeaders(http2.HeadersFrameParam{StreamID: 5, BlockFragment: block[:7], PadLength: 9, Priority: http2.PriorityParam{StreamDep: 3, Weight: 4}})
	c.WriteContinuation(5, false, block[7:20])
	c.WriteContinuation(5, true, block[20:])
	c.enc.SetMaxDynamicTableSizeLimit(65536)
	c.enc.SetMaxDynamicTableSize(65536)
	c.get(7, "/c", true)
	rest := c.take()
	want := []string{"GET api.example.com/a", "GET api.example.com/a", "POST b.example/b", "GET api.example.com/c"}

	if got, end := decode(first, data, rest); !slices.Equal(got, want) || end != atFrame {
		t.Errorf("got %q (%v), want %q", got, end, want)
	}
	// The result is the same however it is cut.
	all := slices.Concat(first, data, rest)
	for range 200 {
		var writes [][]byte
		for b := all; len(b) > 0; {
			n := min(len(b), 1+rand.IntN(1+rand.IntN(16384)))
			writes, b = append(writes, b[:n]), b[n:]
		}
		if got, _ := decode(writes...); !slices.Equal(got, want) {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
	// Without its start, HTTP/2 can't be read.
	if got, end := decode(rest, first); len(got) != 2 || end != atFrame {
		t.Errorf("a new connection in the same place: %q (%v)", got, end)
	}
	// More than a frame's data is missing here.
	if got, end := decode(first, data, make([]byte, 20000), rest); len(got) != 2 || end != unreadable {
		t.Errorf("after a loss: %q (%v)", got, end)
	}
}

func TestLoss(t *testing.T) {
	var got []string
	s := &stream{request: func(method, host, path string) { got = append(got, path) }}
	send := func(b string) { s.write([]byte(b), int64(len(b))) }
	send("PUT /a HTTP/1.1\r\nHost: h\r\nContent-Length: 100\r\n\r\n")
	s.lose()
	send("some of a body")
	send("GET /b HTTP/1.1\r\nHost: h\r\n\r\n")
	if !slices.Equal(got, []string{"/a", "/b"}) {
		t.Errorf("got %q", got)
	}
}

// recorder is a connection that keeps what is written to it.
type recorder struct {
	net.Conn
	writes *[][]byte
}

func (r recorder) Write(b []byte) (int, error) {
	*r.writes = append(*r.writes, bytes.Clone(b))
	return r.Conn.Write(b)
}

// Go's own client sends real requests, and its server says what they are.
func TestRealClient(t *testing.T) {
	for _, protocol := range []string{"http/1.1", "h2"} {
		var want []string
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			host, _, _ := net.SplitHostPort(r.Host)
			want = append(want, r.Method+" "+host+r.URL.EscapedPath())
		}))
		server.EnableHTTP2 = protocol == "h2"
		server.StartTLS()
		defer server.Close()

		var writes [][]byte
		config := server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		config.NextProtos = []string{protocol}
		client := &http.Client{Transport: &http.Transport{
			ForceAttemptHTTP2: protocol == "h2",
			DialTLS: func(network, addr string) (net.Conn, error) {
				c, err := tls.Dial(network, addr, config)
				return struct{ tlsConn }{tlsConn{c, &writes}}, err
			},
		}}
		if protocol == "h2" {
			tr := &http2.Transport{}
			tr.DialTLS = func(network, addr string, _ *tls.Config) (net.Conn, error) {
				c, err := tls.Dial(network, addr, config)
				return recorder{c, &writes}, err
			}
			client.Transport = tr
		}
		for i, body := range []io.Reader{nil, strings.NewReader("short"), strings.NewReader(strings.Repeat("long", 100000)), io.MultiReader(strings.NewReader("chunks"), strings.NewReader("more")), nil} {
			method := http.MethodGet
			if body != nil {
				method = http.MethodPut
			}
			q, _ := http.NewRequest(method, fmt.Sprintf("%s/%s/%d%%2F?token=secret", server.URL, protocol, i), body)
			q.Header.Set("Authorization", "Bearer secret")
			r, err := client.Do(q)
			if err != nil {
				t.Fatal(err)
			}
			io.Copy(io.Discard, r.Body)
			r.Body.Close()
		}
		if got, _ := decode(writes...); len(want) != 5 || !slices.Equal(got, want) {
			t.Errorf("%s: got %q, want %q", protocol, got, want)
		}
	}
}

type tlsConn struct {
	*tls.Conn
	writes *[][]byte
}

func (c tlsConn) Write(b []byte) (int, error) { return recorder{c.Conn, c.writes}.Write(b) }

func FuzzStream(f *testing.F) {
	c := newH2()
	c.WriteSettings()
	c.get(1, "/a?token=x", true)
	c.WriteData(1, true, make([]byte, 300))
	c.get(3, "/b", true)
	f.Add(c.take(), uint16(50), uint16(0))
	f.Add([]byte("PUT /a HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\nGET /b?token=x HTTP/1.1\r\nHost: h\r\n\r\n"), uint16(9), uint16(0))
	f.Add([]byte("PUT /a HTTP/1.1\r\nHost: h\r\nContent-Length: 90000\r\n\r\nxxx"), uint16(60), uint16(9))
	f.Fuzz(func(t *testing.T, data []byte, size, missing uint16) {
		run := func(size, missing int) (got []string) {
			s := &stream{request: func(method, host, path string) {
				if strings.ContainsAny(path, "?#") {
					t.Fatalf("the path %q has more than a path", path)
				}
				got = append(got, method+" "+host+path)
			}}
			for b := data; len(b) > 0; {
				n := min(len(b), size)
				s.write(b[:n], int64(n+missing))
				b = b[n:]
				if len(s.buf) > maxHeaders+9 || len(s.block) > maxHeaders {
					t.Fatal("it keeps too much")
				}
			}
			return got
		}
		run(int(size)+1, int(missing))
	})
}
