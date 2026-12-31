// Package tlsview reads the HTTP requests that programs send over TLS, before
// they are encrypted. It attaches small eBPF programs to the TLS libraries
// that a job's programs use, and keeps only each request's method, host and
// path. It is for visibility, and can miss requests.
package tlsview

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	"github.com/georgejenkins/ci-guard/internal/redact"
)

//go:embed bpf/probe.o
var probe []byte

// Request is an HTTP request that a program sent.
type Request struct {
	Time time.Time
	PID  int
	// Method, Host and Path are redacted. The path has no query.
	Method, Host, Path string
}

// Why a program's requests can't be read, or not all of them.
const (
	ReasonLibrary = "It has no TLS library that can be read."
	ReasonEnded   = "It ended before it could be read."
	ReasonNotHTTP = "It sent something other than HTTP, or HTTP that began before it could be read."
	ReasonMissed  = "Some of what it sent was missed."
)

// Options say what to do with what is seen. The functions are called from
// several goroutines.
type Options struct {
	// Ignore are processes that are never read.
	Ignore []int
	// Request is called with each request.
	Request func(Request)
	// Unread is called when some of a process's requests can't be read.
	Unread func(pid int, reason string)
	// Gap is called with a reason why requests may be missing.
	Gap func(reason string)
}

// View reads what programs send.
type View struct {
	Options
	maps   *ebpf.Collection
	reader *ringbuf.Reader
	links  []link.Link
	finder *finder
	done   chan struct{}

	streams map[streamKey]*stream
	probes  map[int]uint16 // the one that counts for each Go program
	lost    uint32
}

// streamKey identifies a connection by the library's object for it.
type streamKey struct {
	pid  int
	conn uint64
}

const maxStreams = 20000

// Kinds of events, as in probe.c.
const (
	kindExec = iota + 1
	kindExit
	kindConnect
	kindData
	kindClose
	kindMissed
)

// event is struct event in probe.c.
type event struct {
	Time, Conn, Total uint64
	PID, Size, Lost   uint32
	Kind, Probe       uint16
}

const eventSize = 40

// Supported returns an error if the kernel can't do this.
func Supported() error {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return err
	}
	release := unix.ByteSliceToString(u.Release[:])
	var major, minor int
	if _, err := fmt.Sscanf(release, "%d.%d", &major, &minor); err != nil {
		return fmt.Errorf("the kernel's version is %q: %w", release, err)
	}
	version := major*1000 + minor
	switch {
	case runtime.GOARCH != "amd64":
		return errors.New("only x64 is supported")
	case version < 6000:
		return fmt.Errorf("the kernel is %s, and at least 6.0 is needed", release)
	case version >= 6011 && version < 6014:
		// Attaching to a function's return makes the program use a system call
		// that Docker's filter didn't know, which ends the program.
		return fmt.Errorf("the kernel is %s, and versions 6.11 to 6.13 can stop programs in containers", release)
	}
	return nil
}

// Start begins to read what programs send, until ctx ends. When it returns,
// the libraries of the system and of all running programs are covered.
func Start(ctx context.Context, o Options) (*View, error) {
	if err := Supported(); err != nil {
		return nil, err
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(probe))
	if err != nil {
		return nil, err
	}
	v := &View{Options: o, done: make(chan struct{}), streams: make(map[streamKey]*stream), probes: make(map[int]uint16)}
	if v.maps, err = ebpf.NewCollection(spec); err != nil {
		return nil, fmt.Errorf("loading the probes: %w", err)
	}
	stop := func(err error) (*View, error) {
		v.close()
		return nil, err
	}
	for _, pid := range append(o.Ignore, os.Getpid()) {
		if err := v.maps.Maps["ignored"].Put(uint32(pid), uint8(1)); err != nil {
			return stop(err)
		}
	}
	if v.reader, err = ringbuf.NewReader(v.maps.Maps["events"]); err != nil {
		return stop(err)
	}
	for name, program := range map[string]string{
		"sched_process_exec": "on_exec", "sched_process_exit": "on_exit", "inet_sock_set_state": "on_connect",
	} {
		l, err := link.AttachRawTracepoint(link.RawTracepointOptions{Name: name, Program: v.maps.Programs[program]})
		if err != nil {
			return stop(fmt.Errorf("following %s: %w", name, err))
		}
		v.links = append(v.links, l)
	}
	if v.finder, err = newFinder(v.maps.Programs, o); err != nil {
		return stop(err)
	}
	go v.read()
	go func() {
		<-ctx.Done()
		v.reader.Close()
		<-v.done
		v.finder.close()
		v.close()
	}()
	if err := v.finder.system(); err != nil {
		return nil, err
	}
	return v, nil
}

func (v *View) close() {
	for _, l := range v.links {
		l.Close()
	}
	if v.reader != nil {
		v.reader.Close()
	}
	v.maps.Close()
}

// read handles events until the reader is closed.
func (v *View) read() {
	defer close(v.done)
	var r ringbuf.Record
	for {
		if err := v.reader.ReadInto(&r); err != nil {
			if !errors.Is(err, ringbuf.ErrClosed) {
				v.Gap("Reading TLS requests failed, so later ones are missing.")
			}
			return
		}
		if len(r.RawSample) < eventSize {
			continue
		}
		var e event
		if _, err := binary.Decode(r.RawSample, binary.NativeEndian, &e); err != nil {
			continue
		}
		v.handle(&e, r.RawSample[eventSize:])
	}
}

func (v *View) handle(e *event, data []byte) {
	pid := int(e.PID)
	if e.Lost != v.lost {
		// It isn't known whose data that was.
		v.lost = e.Lost
		v.Gap("Some TLS requests were missed, because there were too many at once.")
		for _, s := range v.streams {
			s.lose()
		}
	}
	switch e.Kind {
	case kindExec, kindExit:
		delete(v.probes, pid)
		for k := range v.streams {
			if k.pid == pid {
				delete(v.streams, k)
			}
		}
		v.finder.send(e.Kind, pid)
	case kindConnect:
		v.finder.send(e.Kind, pid)
	case kindClose:
		delete(v.streams, streamKey{pid, e.Conn})
	case kindMissed:
		if s := v.streams[streamKey{pid, e.Conn}]; s != nil {
			s.lose()
			v.Unread(pid, ReasonMissed)
		}
	case kindData:
		v.data(e, data)
	}
}

func (v *View) data(e *event, data []byte) {
	k := streamKey{int(e.PID), e.Conn}
	if e.Probe&goProbe != 0 {
		// A file that is reached in several ways, such as from two containers,
		// can have more than one probe. The kernel's part only notices that for
		// C libraries.
		if used, ok := v.probes[k.pid]; ok && used != e.Probe {
			return
		}
		v.probes[k.pid] = e.Probe
	}
	s := v.streams[k]
	if s == nil {
		if len(v.streams) >= maxStreams {
			v.Gap("Some TLS requests were missed, because there were too many connections.")
			return
		}
		s = new(stream)
		v.streams[k] = s
	}
	at := bootTime(e.Time)
	s.request = func(method, host, path string) {
		v.Request(Request{Time: at, PID: k.pid, Method: redact.Text(method), Host: redact.Hostname(host), Path: redact.Text(path)})
	}
	before := s.state
	s.write(data[:min(len(data), int(e.Size))], int64(e.Total))
	if s.state != before {
		switch s.state {
		case notHTTP:
			v.Unread(k.pid, ReasonNotHTTP)
		case unreadable:
			v.Unread(k.pid, ReasonMissed)
		}
	}
}

// bootTime converts the kernel's time since the VM started.
func bootTime(ns uint64) time.Time {
	var ts unix.Timespec
	now := time.Now()
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return now
	}
	return now.Add(time.Duration(int64(ns) - ts.Nano()))
}
