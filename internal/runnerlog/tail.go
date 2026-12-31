package runnerlog

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"time"
)

const (
	pollInterval = 100 * time.Millisecond
	maxLine      = 64 << 10

	// Delay is how long it can take until a line of the runner is known.
	Delay = 2 * pollInterval
)

// Tail reads a growing log file into l until ctx ends, then reads what is left.
func Tail(ctx context.Context, f *os.File, l *Log) error {
	r := &reader{f: f, l: l}
	tick := time.NewTicker(pollInterval)
	defer tick.Stop()
	for {
		if err := r.read(); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return r.read()
		case <-tick.C:
		}
	}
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
