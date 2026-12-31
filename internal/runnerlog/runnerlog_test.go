package runnerlog

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func at(s string) time.Time {
	t, err := time.Parse("15:04:05.000", s)
	if err != nil {
		panic(err)
	}
	return time.Date(2026, 1, 2, t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), time.UTC)
}

func feed(l *Log, lines string) {
	for _, line := range strings.Split(strings.TrimSpace(lines), "\n") {
		l.Line(line, time.Time{})
	}
}

const sample = `
[2026-01-02 10:00:00Z INFO HostContext] Well known directory 'Bin': '/home/runner/bin'
[2026-01-02 10:00:01Z INFO ProcessInvokerWrapper] Process started with process id 90, waiting for process exit.
[2026-01-02 10:00:05Z INFO StepsRunner] Processing step: DisplayName='Run npm ci'
[2026-01-02 10:00:05Z INFO StepsRunner] Starting the step.
[2026-01-02 10:00:05Z INFO ProcessInvokerWrapper] Starting process:
[2026-01-02 10:00:05Z INFO ProcessInvokerWrapper]   File name: '/usr/bin/bash'
[2026-01-02 10:00:05Z INFO ProcessInvokerWrapper] Process started with process id 100, waiting for process exit.
[2026-01-02 10:00:09Z INFO ProcessInvokerWrapper] Finished process 100 with exit code 0, and elapsed time 00:00:04.
[2026-01-02 10:00:09Z INFO StepsRunner] Step result: Succeeded
[2026-01-02 10:00:10Z INFO StepsRunner] Processing step: DisplayName='It's "quoted"'
[2026-01-02 10:00:10Z INFO ProcessInvokerWrapper] Process started with process id 101, waiting for process exit.
`

func TestSteps(t *testing.T) {
	l := New()
	feed(l, sample)
	var names []string
	for _, s := range l.Steps() {
		names = append(names, s.Name)
	}
	if want := []string{SetupStep, "Run npm ci", `It's "quoted"`}; !slices.Equal(names, want) {
		t.Errorf("steps %q, want %q", names, want)
	}
	for _, tt := range []struct {
		pid  int
		time string
		step int
		ok   bool
	}{
		{90, "10:00:00.900", 0, true},
		{100, "10:00:04.950", 1, true},
		{101, "10:00:10.500", 2, true},
		{102, "10:00:10.500", 0, false},
		{100, "10:30:00.000", 0, false}, // the ID was reused by another process
	} {
		p, ok := l.Process(tt.pid, at(tt.time))
		if ok != tt.ok || (ok && !slices.Equal(p.Steps, []int{tt.step})) {
			t.Errorf("Process(%d, %s) = %v, %v", tt.pid, tt.time, p, ok)
		}
	}
	for time, want := range map[string][]int{"09:00:00.000": nil, "10:00:02.000": {0}, "10:00:07.000": {1}, "10:20:00.000": {2}} {
		if got := l.At(at(time)); !slices.Equal(got, want) {
			t.Errorf("At(%s) = %v, want %v", time, got, want)
		}
	}
}

func TestBackgroundSteps(t *testing.T) {
	l := New()
	feed(l, `
[2026-01-02 10:00:00Z INFO StepsRunner] Processing step: DisplayName='Server'
[2026-01-02 10:00:00Z INFO BackgroundStepCoordinator] Background step 'server' queued (slot will be acquired asynchronously).
[2026-01-02 10:00:01Z INFO StepsRunner] Processing step: DisplayName='Test'
[2026-01-02 10:00:01Z INFO ProcessInvokerWrapper] Process started with process id 100, waiting for process exit.
[2026-01-02 10:00:05Z INFO BackgroundStepCoordinator] Background step 'server' completed with result: Succeeded
[2026-01-02 10:00:06Z INFO ProcessInvokerWrapper] Process started with process id 101, waiting for process exit.
`)
	if p, _ := l.Process(100, at("10:00:01.000")); !slices.Equal(p.Steps, []int{1, 2}) {
		t.Errorf("a process started during a background step could be either, got %v", p.Steps)
	}
	if p, _ := l.Process(101, at("10:00:06.000")); !slices.Equal(p.Steps, []int{2}) {
		t.Errorf("after the background step ended, got %v", p.Steps)
	}
	if got := l.At(at("10:00:03.000")); !slices.Equal(got, []int{1, 2}) {
		t.Errorf("At = %v", got)
	}
}

func TestArrivalTimeGivesFraction(t *testing.T) {
	l := New()
	line := "[2026-01-02 10:00:00Z INFO StepsRunner] Processing step: DisplayName='A'"
	l.Line(line, at("10:00:00.700"))
	l.Line(line, at("10:05:00.000")) // read much later, so of no use
	s := l.Steps()
	if !s[1].Start.Equal(at("10:00:00.700")) || !s[2].Start.Equal(at("10:00:00.000")) {
		t.Errorf("starts: %v, %v", s[1].Start, s[2].Start)
	}
}

func TestIgnoresOtherLines(t *testing.T) {
	l := New()
	feed(l, `
Process started with process id 5, waiting for process exit.
[2026-01-02 10:00:00Z INFO JobRunner] Processing step: DisplayName='from another source'
[not a date INFO StepsRunner] Processing step: DisplayName='x'
`)
	if s := l.Steps(); len(s) != 1 {
		t.Errorf("got %v", s)
	}
}

// A step that fails at once must not be taken for the one before it.
func TestTailReadsAtOnce(t *testing.T) {
	w, err := os.CreateTemp(t.TempDir(), "Worker")
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	r, err := os.Open(w.Name())
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	l := New()
	go Tail(t.Context(), r, l)
	late := 0
	for i := range 20 {
		time.Sleep(13 * time.Millisecond)
		// Near the end of a second, the line can arrive in the next one.
		if ms := time.Now().UnixMilli() % 1000; ms > 900 {
			time.Sleep(time.Duration(1010-ms) * time.Millisecond)
		}
		now := time.Now()
		fmt.Fprintf(w, "[%s INFO StepsRunner] Processing step: DisplayName='%d'\n", now.UTC().Format("2006-01-02 15:04:05Z"), i)
		time.Sleep(20 * time.Millisecond)
		if steps := l.At(now.Add(20 * time.Millisecond)); len(steps) != 1 || steps[0] != i+1 {
			late++
		}
	}
	if late > 3 {
		t.Errorf("%d of 20 steps were late", late)
	}
}

func TestTail(t *testing.T) {
	name := filepath.Join(t.TempDir(), "Worker_x.log")
	w, err := os.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	r, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	l := New()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- Tail(ctx, r, l) }()

	w.WriteString("[2026-01-02 10:00:00Z INFO StepsRunner] Processing step: Disp")
	time.Sleep(2 * pollInterval) // the line arrives in two parts
	w.WriteString("layName='A'\n" + strings.Repeat("x", 2*maxLine) + "\n")
	w.WriteString("[2026-01-02 10:00:01Z INFO StepsRunner] Processing step: DisplayName='B'\n")
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if s := l.Steps(); len(s) != 3 || s[1].Name != "A" || s[2].Name != "B" {
		t.Errorf("got %+v", s)
	}
}
