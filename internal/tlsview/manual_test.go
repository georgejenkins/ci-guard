package tlsview

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"testing"
)

// TestManual prints what the programs on this machine send, until it is
// interrupted. It needs root:
//
//	go test -c -o /tmp/tlsview ./internal/tlsview
//	sudo TLSVIEW=1 /tmp/tlsview -test.run TestManual -test.v
func TestManual(t *testing.T) {
	if os.Getenv("TLSVIEW") == "" {
		t.Skip("TLSVIEW isn't set")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	v, err := Start(ctx, Options{
		Request: func(r Request) { fmt.Println("request", r.PID, r.Method, r.Host, r.Path) },
		Unread:  func(pid int, reason string) { fmt.Println("unread", pid, reason) },
		Gap:     func(reason string) { fmt.Println("gap", reason) },
	})
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println("started")
	<-ctx.Done()
	<-v.done
}
