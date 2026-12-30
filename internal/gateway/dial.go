package gateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// errAddress means that an allowed name has an address where no website is.
var errAddress = errors.New("the host's address isn't allowed")

var platform = netip.MustParseAddr("168.63.129.16")

// reachable reports whether an allowed name may have this address. Addresses
// that only make sense on the VM itself or in its cloud can't be a website.
func reachable(a netip.Addr) bool {
	a = a.Unmap()
	return !a.IsLoopback() && !a.IsUnspecified() && !a.IsLinkLocalUnicast() && !a.IsMulticast() && a != platform
}

// dial connects to an allowed host at an address that the proxy looks up.
func (x *proxy) dial(ctx context.Context, host, port string) (net.Conn, error) {
	// The last dot stops the lookup from adding the VM's own domain.
	return x.dialer.DialContext(ctx, "tcp", net.JoinHostPort(host+".", port))
}

// failure describes an error without the details that only confuse.
func failure(err error) string {
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	switch {
	case errors.Is(err, errAddress):
		return errAddress.Error()
	case errors.As(err, &dns) && dns.IsNotFound:
		return "the host doesn't exist"
	case errors.As(err, &dns):
		return "the host can't be looked up"
	case errors.As(err, &cert), errors.As(err, &unknown):
		return "the host's certificate isn't valid"
	}
	return "the host can't be reached"
}

func newTransport(x *proxy) *http.Transport {
	return &http.Transport{
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			return x.dial(ctx, host, port)
		},
		ForceAttemptHTTP2: true,
		// The program decides about compression.
		DisableCompression:    true,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
}

// hostOnly returns the hostname in a Host header, which may have a port.
func hostOnly(s string) string {
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	return cleanHost(s)
}

func cleanHost(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }

func addrPort(a net.Addr) netip.AddrPort {
	if t, ok := a.(*net.TCPAddr); ok {
		p := t.AddrPort()
		return netip.AddrPortFrom(p.Addr().Unmap(), p.Port())
	}
	return netip.AddrPort{}
}
