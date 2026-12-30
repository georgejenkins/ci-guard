package tetragon

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/tetragon/api/v1/tetragon"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// metricsAddress serves counters only, and is how lost events are noticed.
const metricsAddress = "127.0.0.1:21127"

// Tetragon is a running Tetragon process.
type Tetragon struct {
	cmd    *exec.Cmd
	conn   *grpc.ClientConn
	client tetragon.FineGuidanceSensorsClient
	exited chan struct{}
}

// Start runs Tetragon from dir, with its socket in runDir, and waits until it
// answers. Its log goes to log.
func Start(ctx context.Context, dir, runDir string, log io.Writer) (*Tetragon, error) {
	socket := filepath.Join(runDir, "tetragon.sock")
	empty := filepath.Join(runDir, "no-policies")
	if err := os.MkdirAll(empty, 0o700); err != nil {
		return nil, err
	}
	cmd := exec.Command(filepath.Join(dir, "tetragon"),
		"--bpf-lib", filepath.Join(dir, "bpf"),
		"--server-address", "unix://"+socket,
		"--config-dir", empty,
		"--tracing-policy-dir", empty,
		"--enable-ancestors", "base", "--enable-ancestors", "kprobe",
		"--rb-size-total", "16M", // the default loses events in busy builds
		"--metrics-server", metricsAddress,
		"--health-server-address", "", // would listen on every interface
		"--export-filename", "", // no events on disk
	)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.Stdout, cmd.Stderr = log, log
	// Tetragon must not outlive the agent, which would leave it unwatched.
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
	t := &Tetragon{cmd: cmd, exited: make(chan struct{})}
	started := make(chan error)
	go func() {
		// The signal comes when the thread that started Tetragon ends, so keep
		// that thread.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		err := cmd.Start()
		started <- err
		if err == nil {
			cmd.Wait()
			close(t.exited)
		}
	}()
	if err := <-started; err != nil {
		return nil, err
	}

	conn, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Stop()
		return nil, err
	}
	t.conn, t.client = conn, tetragon.NewFineGuidanceSensorsClient(conn)
	for {
		callCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		_, err := t.client.GetVersion(callCtx, &tetragon.GetVersionRequest{})
		cancel()
		if err == nil {
			return t, nil
		}
		select {
		case <-t.exited:
			t.Stop()
			return nil, fmt.Errorf("Tetragon stopped during startup: %s", cmd.ProcessState)
		case <-ctx.Done():
			t.Stop()
			return nil, fmt.Errorf("Tetragon didn't answer in time: %w", err)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// PID is Tetragon's process ID.
func (t *Tetragon) PID() int { return t.cmd.Process.Pid }

// Exited is closed when Tetragon stops.
func (t *Tetragon) Exited() <-chan struct{} { return t.exited }

// Stop ends Tetragon and waits for it.
func (t *Tetragon) Stop() {
	if t.conn != nil {
		t.conn.Close()
	}
	t.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-t.exited:
	case <-time.After(5 * time.Second):
		t.cmd.Process.Kill()
		<-t.exited
	}
}

// Subscribe returns a stream of the events that the agent uses.
func (t *Tetragon) Subscribe(ctx context.Context) (tetragon.FineGuidanceSensors_GetEventsClient, error) {
	return t.client.GetEvents(ctx, &tetragon.GetEventsRequest{
		AllowList: []*tetragon.Filter{{EventSet: []tetragon.EventType{
			tetragon.EventType_PROCESS_KPROBE,
			tetragon.EventType_PROCESS_EXIT,
		}}},
	})
}

// LoadPolicies loads every policy and checks that all of them are active.
func (t *Tetragon) LoadPolicies(ctx context.Context, runnerRoot string) error {
	want, err := policies(runnerRoot)
	if err != nil {
		return err
	}
	for name, yaml := range want {
		if _, err := t.client.AddTracingPolicy(ctx, &tetragon.AddTracingPolicyRequest{Yaml: yaml}); err != nil {
			return fmt.Errorf("loading policy %s: %w", name, err)
		}
	}
	return t.CheckPolicies(ctx)
}

// CheckPolicies returns an error unless every policy is loaded and enabled.
func (t *Tetragon) CheckPolicies(ctx context.Context) error {
	res, err := t.client.ListTracingPolicies(ctx, &tetragon.ListTracingPoliciesRequest{})
	if err != nil {
		return err
	}
	enabled := make(map[string]bool)
	for _, p := range res.GetPolicies() {
		if p.GetState() == tetragon.TracingPolicyState_TP_STATE_ENABLED {
			enabled[p.GetName()] = true
		} else {
			err = errors.Join(err, fmt.Errorf("policy %s is %s: %s", p.GetName(), p.GetState(), p.GetError()))
		}
	}
	for _, name := range []string{connectionsPolicy, dnsPolicy, secretsPolicy, attributionPolicy} {
		if !enabled[name] {
			err = errors.Join(err, fmt.Errorf("policy %s is not enabled", name))
		}
	}
	return err
}

// lostMetrics count events that never reached the agent.
var lostMetrics = []string{
	"tetragon_bpf_missed_events_total",
	"tetragon_observer_ringbuf_events_lost_total",
	"tetragon_observer_ringbuf_queue_events_lost_total",
	"tetragon_missed_prog_probes_total",
	"tetragon_missed_link_probes_total",
}

// Lost returns how many events Tetragon has lost.
func (t *Tetragon) Lost(ctx context.Context) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+metricsAddress+"/metrics", nil)
	if err != nil {
		return 0, err
	}
	// Go through no proxy: this is a local address.
	res, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	return parseLost(io.LimitReader(res.Body, 16<<20))
}

func parseLost(r io.Reader) (int, error) {
	total, seen := 0.0, false
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		line := sc.Text()
		for _, name := range lostMetrics {
			rest, ok := strings.CutPrefix(line, name)
			if !ok || rest == "" || (rest[0] != '{' && rest[0] != ' ') {
				continue
			}
			v, err := strconv.ParseFloat(line[strings.LastIndexByte(line, ' ')+1:], 64)
			if err != nil {
				return 0, fmt.Errorf("reading %s: %w", name, err)
			}
			total += v
			seen = true
		}
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	if !seen {
		return 0, errors.New("Tetragon doesn't report lost events")
	}
	return int(total), nil
}
