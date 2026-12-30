package gateway

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"
)

// checkServer is an address that exists only in documentation. Connecting to
// it as any program would shows that the rules lead to the proxy.
var checkServer = netip.MustParseAddrPort("192.0.2.255:443")

// Check makes a connection and waits for it to arrive at the proxy.
func (x *proxy) Check(ctx context.Context) error {
	arrived := make(chan struct{})
	x.check.Store(&arrived)
	for {
		d := net.Dialer{Timeout: 2 * time.Second}
		if c, err := d.DialContext(ctx, "tcp", checkServer.String()); err == nil {
			c.Close()
		}
		select {
		case <-arrived:
			return nil
		case <-ctx.Done():
			return errors.New("a test connection did not arrive at the proxy")
		case <-time.After(500 * time.Millisecond):
		}
	}
}
