package netfilter

import (
	"io"
	"net"
	"time"
)

// Relay copies data both ways until both sides have stopped sending.
func Relay(a, b net.Conn) {
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		_, err := io.Copy(dst, src)
		if c, ok := dst.(interface{ CloseWrite() error }); ok && err == nil {
			c.CloseWrite()
		} else {
			dst.Close()
		}
		done <- struct{}{}
	}
	a.SetDeadline(time.Time{})
	go pipe(a, b)
	go pipe(b, a)
	<-done
	<-done
}
