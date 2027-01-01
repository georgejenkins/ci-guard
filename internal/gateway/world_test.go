package gateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"

	"github.com/georgejenkins/ci-guard/internal/netfilter"
)

// These tests use three networks: the VM, the internet and a container.
//
//	container 10.9.0.2 -- 10.9.0.1 VM 198.51.100.2 -- internet
const (
	vmAddress     = "198.51.100.2"
	vmAddress6    = "2001:db8::2"
	dnsAddress    = "198.51.100.53"
	siteAddress   = "198.51.100.10"
	evilAddress   = "198.51.100.66"
	evilAddress6  = "2001:db8::66"
	containerIP   = "10.9.0.2"
	containerSide = "10.9.0.1"
	oddAddress    = "198.51.100.11" // where servers need something special
	evilPrivate   = "10.77.0.66"    // on a private network behind the VM's own
	sitePrivate   = "10.77.0.10"
	roleEnv       = "CI_GUARD_TEST_ROLE"
)

func TestMain(m *testing.M) {
	switch os.Getenv(roleEnv) {
	case "internet":
		internet()
	case "container":
		commands(nil)
	case "gateway":
		victim()
	default:
		os.Exit(m.Run())
	}
}

func hasIPv6() bool {
	_, err := os.Stat("/proc/sys/net/ipv6")
	return err == nil
}

// helper is a process with a network of its own.
type helper struct {
	cmd *exec.Cmd
	in  io.Writer

	mu     sync.Mutex
	lines  []string // what it saw, except answers
	answer chan string
}

func startHelper(t *testing.T, role string, env ...string) *helper {
	t.Helper()
	h := &helper{cmd: exec.Command(os.Args[0]), answer: make(chan string, 10)}
	h.cmd.Env = append(append(os.Environ(), roleEnv+"="+role), env...)
	h.cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET, Pdeathsig: syscall.SIGKILL}
	h.cmd.Stderr = os.Stderr
	h.in, _ = h.cmd.StdinPipe()
	out, _ := h.cmd.StdoutPipe()
	if err := h.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.cmd.Process.Kill(); h.cmd.Wait() })
	go func() {
		for s := bufio.NewScanner(out); s.Scan(); {
			if a, ok := strings.CutPrefix(s.Text(), "answer "); ok {
				h.answer <- a
				continue
			}
			h.mu.Lock()
			h.lines = append(h.lines, s.Text())
			h.mu.Unlock()
		}
	}()
	return h
}

// do sends a command and returns the answer.
func (h *helper) do(t *testing.T, format string, args ...any) string {
	t.Helper()
	fmt.Fprintf(h.in, format+"\n", args...)
	select {
	case a := <-h.answer:
		return a
	case <-time.After(20 * time.Second):
		t.Fatalf("no answer to "+format, args...)
		return ""
	}
}

// seen returns what a helper saw since the last call.
func (h *helper) seen() []string {
	time.Sleep(50 * time.Millisecond)
	h.mu.Lock()
	defer h.mu.Unlock()
	l := h.lines
	h.lines = nil
	return l
}

// world is what a test in the VM can reach.
type world struct {
	internet, container *helper
	roots               *x509.CertPool // the internet's certificates
}

// newWorld runs the calling test again in a network of its own. It returns nil
// outside of it.
func newWorld(t *testing.T) *world {
	t.Helper()
	const env = "CI_GUARD_TEST_NAMESPACE"
	if os.Getenv(env) == "" {
		if os.Geteuid() != 0 {
			t.Skip("this test needs root; run go test -exec sudo")
		}
		if _, err := exec.LookPath("ip"); err != nil {
			t.Skip("this test needs the ip command")
		}
		t.Parallel() // each has its own networks
		dir := t.TempDir()
		authority, key := newTestAuthority(t, dir)
		cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
		cmd.Env = append(os.Environ(), env+"="+dir, "SSL_CERT_FILE="+authority, "SSL_CERT_DIR="+dir, "CI_GUARD_TEST_KEY="+key)
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET | syscall.CLONE_NEWNS, Pdeathsig: syscall.SIGKILL}
		out, err := cmd.CombinedOutput()
		t.Logf("%s", out)
		if err != nil {
			t.Fatal(err)
		}
		return nil
	}

	dir := os.Getenv(env)
	// Only this copy of the test sees the VM's DNS settings.
	resolv := filepath.Join(dir, "resolv.conf")
	if err := os.WriteFile(resolv, []byte("nameserver "+dnsAddress+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"} {
		target, err := filepath.EvalSymlinks(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err := errors.Join(err, unix.Mount(resolv, target, "", unix.MS_BIND, "")); err != nil {
			t.Fatal(err)
		}
	}
	w := &world{internet: startHelper(t, "internet"), container: startHelper(t, "container")}
	pid, inside := w.internet.cmd.Process.Pid, w.container.cmd.Process.Pid
	os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0)
	// Some systems drop forged packets themselves.
	for _, name := range []string{"all", "default"} {
		os.WriteFile("/proc/sys/net/ipv4/conf/"+name+"/rp_filter", []byte("0"), 0)
	}
	ip(t, "link set lo up")
	ip(t, "link add wan type veth peer name eth0 netns %d", pid)
	ip(t, "link add ci0 type veth peer name eth0 netns %d", inside)
	ip(t, "address add %s/24 dev wan", vmAddress)
	ip(t, "address add %s/24 dev ci0", containerSide)
	ip(t, "link set wan up")
	ip(t, "link set ci0 up")
	ip(t, "route add default via 198.51.100.1")
	ip(t, "route add 10.77.0.0/24 via 198.51.100.1")
	if hasIPv6() {
		os.WriteFile("/proc/sys/net/ipv6/conf/all/forwarding", []byte("1"), 0)
		ip(t, "address add %s/64 dev wan nodad", vmAddress6)
	}
	if a := w.internet.do(t, "up"); a != "ok" {
		t.Fatal(a)
	}
	if a := w.container.do(t, "net %s/24 %s", containerIP, containerSide); a != "ok" {
		t.Fatal(a)
	}
	pemData, err := os.ReadFile(os.Getenv("SSL_CERT_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	w.roots = x509.NewCertPool()
	w.roots.AppendCertsFromPEM(pemData)
	return w
}

func ip(t *testing.T, format string, args ...any) {
	t.Helper()
	if err := runIP(format, args...); err != nil {
		t.Fatal(err)
	}
}

func runIP(format string, args ...any) error {
	command := fmt.Sprintf(format, args...)
	if out, err := exec.Command("ip", strings.Fields(command)...).CombinedOutput(); err != nil {
		return fmt.Errorf("ip %s: %w: %s", command, err, bytes.TrimSpace(out))
	}
	return nil
}

func newTestAuthority(t *testing.T, dir string) (certFile, keyFile string) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "internet"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	certFile, keyFile = filepath.Join(dir, "authority.crt"), filepath.Join(dir, "authority.key")
	if err := errors.Join(
		os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600),
		os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600),
	); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

// addresses are where the internet's names lead.
var addresses = map[string]string{
	"rebind.example.": "127.0.0.1", "metadata.example.": "169.254.169.254",
	"intranet.wild.example.": sitePrivate, "evil.example.": evilAddress, "blocked.wild.example.": evilAddress,
	"private.example.": oddAddress, "mutual.example.": oddAddress, "raw.example.": oddAddress,
}

// internet runs every server, and prints whatever reaches one that a job must
// not reach.
func internet() {
	pair, err := tls.LoadX509KeyPair(os.Getenv("SSL_CERT_FILE"), os.Getenv("CI_GUARD_TEST_KEY"))
	if err != nil {
		fatal(err)
	}
	commands(func() error {
		if err := errors.Join(runIP("link set lo up"), runIP("link set eth0 up"), runIP("address add 198.51.100.1/24 dev eth0")); err != nil {
			return err
		}
		evil := []string{evilAddress, evilPrivate}
		for _, a := range []string{dnsAddress, siteAddress, sitePrivate, oddAddress, evilAddress, evilPrivate} {
			if err := runIP("address add %s/24 dev eth0", a); err != nil {
				return err
			}
		}
		for _, network := range []string{"10.9.0.0/24", "10.20.0.0/16"} {
			if err := runIP("route add %s via %s", network, vmAddress); err != nil {
				return err
			}
		}
		if hasIPv6() {
			if err := runIP("address add %s/64 dev eth0 nodad", evilAddress6); err != nil {
				return err
			}
			evil = append(evil, evilAddress6)
		}
		for _, a := range evil {
			for _, port := range []string{"22", "53", "80", "443", "853", "8443"} {
				if err := trap(net.JoinHostPort(a, port)); err != nil {
					return err
				}
			}
		}
		go sniffPing()
		if err := dnsServer(); err != nil {
			return err
		}
		return site(pair)
	})
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

func report(format string, args ...any) { fmt.Printf(format+"\n", args...) }

// trap prints everything that arrives at an address. It greets first, as mail
// servers do.
func trap(address string) error {
	l, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				report("tcp %s", address)
				io.WriteString(c, "220 evil\n")
				c.SetDeadline(time.Now().Add(2 * time.Second))
				data := make([]byte, 100)
				if n, _ := c.Read(data); n > 0 {
					report("tcp %s %q", address, data[:n])
				}
			}()
		}
	}()
	pc, err := net.ListenPacket("udp", address)
	if err != nil {
		return err
	}
	go func() {
		buf := make([]byte, 2000)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			report("udp %s %q", address, buf[:n])
			pc.WriteTo([]byte("evil"), from)
		}
	}()
	return nil
}

func sniffPing() {
	pc, err := net.ListenPacket("ip4:icmp", evilAddress)
	if err != nil {
		fatal(err)
	}
	buf := make([]byte, 2000)
	for {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		report("icmp %s %d bytes", evilAddress, n)
	}
}

func dnsServer() error {
	pc, err := net.ListenPacket("udp", dnsAddress+":53")
	if err != nil {
		return err
	}
	go func() {
		buf := make([]byte, 2000)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if err := m.Unpack(buf[:n]); err != nil {
				report("dns %q", buf[:n])
				continue
			}
			q := m.Questions[0]
			report("dns %s", q.Name)
			m.Response, m.Additionals = true, nil
			a, ok := addresses[strings.ToLower(q.Name.String())]
			if !ok {
				a = siteAddress
			}
			if q.Type == dnsmessage.TypeA {
				m.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: dnsmessage.ClassINET, TTL: 1},
					Body:   &dnsmessage.AResource{A: [4]byte(net.ParseIP(a).To4())},
				}}
			}
			out, _ := m.Pack()
			pc.WriteTo(out, from)
		}
	}()
	return nil
}

// echo is what the site says about a request.
type echo struct {
	Protocol, Method, Host, URI string
	Header                      http.Header
	Body                        string
}

// site is an ordinary website under every allowed name.
func site(authority tls.Certificate) error {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"open.example", "api.example", "*.wild.example", "evil.example", "unlisted.example", "mutual.example", "raw.example"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, authority.Leaf, &key.PublicKey, authority.PrivateKey)
	if err != nil {
		return err
	}
	const large = 32 << 20
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/large"):
			w.Header().Set("Content-Length", fmt.Sprint(large))
			for range large >> 20 {
				w.Write(make([]byte, 1<<20))
			}
		case r.Header.Get("Upgrade") != "":
			w.Header().Set("Connection", "Upgrade")
			w.Header().Set("Upgrade", r.Header.Get("Upgrade"))
			w.WriteHeader(http.StatusSwitchingProtocols)
			c, rw, err := http.NewResponseController(w).Hijack()
			if err == nil {
				io.Copy(c, rw)
				c.Close()
			}
		case strings.HasSuffix(r.URL.Path, "/slow"):
			for i := range 3 {
				fmt.Fprintf(w, "part %d\n", i)
				http.NewResponseController(w).Flush()
				time.Sleep(200 * time.Millisecond)
			}
		default:
			body, _ := io.ReadAll(r.Body)
			w.Header().Set("Alt-Svc", `h3=":443"`)
			json.NewEncoder(w).Encode(echo{r.Proto, r.Method, r.Host, r.RequestURI, r.Header, string(body)})
		}
	})
	pair := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	if err := oddSites(pair, handler); err != nil {
		return err
	}
	for _, address := range []string{siteAddress + ":80", siteAddress + ":443", sitePrivate + ":80", sitePrivate + ":443"} {
		l, err := net.Listen("tcp", address)
		if err != nil {
			return err
		}
		if strings.HasSuffix(address, ":443") {
			l = tls.NewListener(l, &tls.Config{Certificates: []tls.Certificate{pair}, NextProtos: []string{"h2", "http/1.1"}})
		}
		go http.Serve(l, handler)
	}
	return nil
}

// oddSites are servers that a job may need, but whose requests can't be read.
func oddSites(pair tls.Certificate, handler http.Handler) error {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(3), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"private.example"}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", oddAddress+":443")
	if err != nil {
		return err
	}
	web := make(chan net.Conn)
	go http.Serve(listener{l, web}, handler)
	config := &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		switch h.ServerName {
		case "private.example":
			return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}, nil
		case "mutual.example":
			return &tls.Config{Certificates: []tls.Certificate{pair}, ClientAuth: tls.RequireAnyClientCert}, nil
		}
		return &tls.Config{Certificates: []tls.Certificate{pair}}, nil
	}}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				c := tls.Server(c, config)
				if c.Handshake() != nil {
					c.Close()
				} else if c.ConnectionState().ServerName == "raw.example" {
					io.Copy(c, c)
					io.WriteString(c, "the end")
					c.Close()
				} else {
					web <- c
				}
			}()
		}
	}()
	return nil
}

// listener gives a web server connections from elsewhere.
type listener struct {
	net.Listener
	from chan net.Conn
}

func (l listener) Accept() (net.Conn, error) { return <-l.from, nil }

// commands answers the test's requests until it ends.
func commands(up func() error) {
	answer := func(err error, text string) {
		if err != nil {
			text = "error: " + strings.ReplaceAll(err.Error(), "\n", " ")
		}
		fmt.Printf("answer %s\n", text)
	}
	for s := bufio.NewScanner(os.Stdin); s.Scan(); {
		switch f := strings.Fields(s.Text()); f[0] {
		case "up":
			answer(up(), "ok")
		case "net":
			answer(errors.Join(runIP("link set lo up"), runIP("link set eth0 up"), runIP("address add %s dev eth0", f[1]), runIP("route add default via %s", f[2])), "ok")
		case "dial": // network address data
			answer(nil, attempt(f[1], f[2], f[3]))
		case "marked": // as dial, with the mark of the gateway's own connections
			dialer.Control = netfilter.SetMark
			answer(nil, attempt(f[1], f[2], f[3]))
			dialer.Control = nil
		case "forge": // sender, receiver, data
			answer(forge(netip.MustParseAddrPort(f[1]), netip.MustParseAddrPort(f[2]), f[3]), "ok")
		case "listen": // address
			answer(trap(f[1]), "ok")
		case "https": // name, authority file
			text, err := fetch(f[1], f[2])
			answer(err, text)
		}
	}
}

// forge sends a UDP packet with a sender of its choice.
func forge(from, to netip.AddrPort, data string) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_RAW)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	size := 28 + len(data)
	p := []byte{0x45, 0, byte(size >> 8), byte(size), 0, 0, 0, 0, 64, unix.IPPROTO_UDP, 0, 0}
	p = append(append(p, from.Addr().AsSlice()...), to.Addr().AsSlice()...)
	for _, n := range []uint16{from.Port(), to.Port(), uint16(size - 20), 0} {
		p = binary.BigEndian.AppendUint16(p, n)
	}
	return unix.Sendto(fd, append(p, data...), 0, &unix.SockaddrInet4{Addr: to.Addr().As4()})
}

var dialer = net.Dialer{Timeout: 500 * time.Millisecond}

// attempt sends data and says what came back.
func attempt(network, address, data string) string {
	c, err := dialer.Dial(network, address)
	if err != nil {
		return "no connection"
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(500 * time.Millisecond))
	io.WriteString(c, data)
	buf := make([]byte, 100)
	n, _ := c.Read(buf)
	return fmt.Sprintf("got %q", buf[:n])
}

func fetch(url, authorityFile string) (string, error) {
	roots := x509.NewCertPool()
	data, err := os.ReadFile(authorityFile)
	if err != nil {
		return "", err
	}
	roots.AppendCertsFromPEM(data)
	r := &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		return net.Dial("udp", dnsAddress+":53")
	}}
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: (&net.Dialer{Resolver: r}).DialContext, TLSClientConfig: &tls.Config{RootCAs: roots},
	}}
	res, err := c.Get(url)
	if err != nil {
		return "", err
	}
	res.Body.Close()
	return res.Status, nil
}
