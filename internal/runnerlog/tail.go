package runnerlog

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
	"time"
)

const (
	pollInterval = 100 * time.Millisecond
	maxLine      = 64 << 10

	// Delay is how long it can take until a line of the runner is known.
	Delay = 2 * pollInterval
)

// Tail reads a growing log file into l until ctx ends, then reads what is left.
// The time when a line is read tells when a step began, so it reads each line at
// once. If the kernel can't say that the file has changed, it looks regularly.
func Tail(ctx context.Context, f *os.File, l *Log) error {
	r := &reader{f: f, l: l}
	changed, stop := watch(f)
	defer stop()
	tick := time.NewTicker(pollInterval)
	defer tick.Stop()
	for {
		if err := r.read(); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return r.read()
		case <-changed:
		case <-tick.C:
		}
	}
}

// watch returns a channel that gets something whenever the file has grown. It
// is nil if that isn't possible.
func watch(f *os.File) (changed <-chan struct{}, stop func()) {
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil {
		return nil, func() {}
	}
	events := os.NewFile(uintptr(fd), "inotify")
	if _, err := syscall.InotifyAddWatch(fd, fmt.Sprintf("/proc/self/fd/%d", f.Fd()), syscall.IN_MODIFY); err != nil {
		events.Close()
		return nil, func() {}
	}
	c := make(chan struct{}, 1)
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, err := events.Read(buf); err != nil {
				return
			}
			select {
			case c <- struct{}{}:
			default: // the next read gets this too
			}
		}
	}()
	return c, func() { events.Close() }
}

type reader struct {
	f    *os.File
	l    *Log
	rest []byte
	skip bool // inside a line that is too long to keep
}

func (r *reader) read() error {
	buf := make([]byte, 64<<10)
	for {
		n, err := r.f.Read(buf)
		now := time.Now()
		data := buf[:n]
		for {
			line, after, ok := bytes.Cut(data, []byte{'\n'})
			if !ok {
				break
			}
			if !r.skip {
				r.l.Line(string(append(r.rest, line...)), now)
			}
			r.rest, r.skip, data = nil, false, after
		}
		if !r.skip {
			r.rest = append(r.rest, data...)
			if len(r.rest) > maxLine {
				r.rest, r.skip = nil, true
			}
		}
		if errors.Is(err, io.EOF) || (n == 0 && err == nil) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
