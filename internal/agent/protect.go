package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/georgejenkins/ci-guard/internal/api"
	"github.com/georgejenkins/ci-guard/internal/builder"
	"github.com/georgejenkins/ci-guard/internal/gateway"
	"github.com/georgejenkins/ci-guard/internal/netfilter"
	"github.com/georgejenkins/ci-guard/internal/policy"
	"github.com/georgejenkins/ci-guard/internal/tetragon"
)

// protect loads the Tetragon policies that can block. They do so if the job's
// policy lists them and is in enforce mode. workspace is the folder that the job
// builds in.
func (a *agent) protect(ctx context.Context, c *gateway.Config, workspace string) error {
	p := &tetragon.Protection{
		Runner: []string{a.runner.exe}, RunnerRoot: a.runner.root, RunnerPIDs: a.runner.pids,
		Guard: []int{os.Getpid(), a.tetragon.PID()},
	}
	if a.events != nil {
		out, err := exec.CommandContext(ctx, "systemctl", "show", "--property=MainPID", "--value", gatewayUnit).Output()
		if pid, numErr := strconv.Atoi(strings.TrimSpace(string(out))); err == nil && numErr == nil && pid > 0 {
			p.Guard = append(p.Guard, pid)
		}
	}
	a.guard = p.Guard
	if a.settings != nil {
		p.Temp, p.SettingOpened = a.settings.temp, a.settings.opened
	}
	if tetragon.IsRunner(a.runner.parent) {
		p.Runner = append(p.Runner, a.runner.parent)
	}
	if a.isEnforced() {
		p.Secrets = slices.Contains(c.Policy.Tetragon, policy.SecretsPolicy)
		p.Egress = slices.Contains(c.Policy.Tetragon, policy.EgressPolicy)
		p.Hidden = slices.Contains(c.Policy.Tetragon, policy.HiddenPolicy)
		if (p.Secrets || p.Hidden || c.Policy.Restricts()) && len(p.Runner) == 1 {
			return fmt.Errorf("the runner was started by an unknown program %q, so Tetragon can't tell which processes are the job's", a.runner.parent)
		}
		var err error
		if p.Addresses, err = openAddresses(c.Containers, c.Policy.BuildProxy); err != nil {
			return err
		}
	}
	p.Credentials = policy.CredentialFiles(c.Policy)
	if c.Policy != nil {
		var err error
		if p.Programs, err = a.runner.realPrograms(c.Policy.Programs); err != nil {
			return fmt.Errorf("finding the runner's programs: %w", err)
		}
		p.NoNamespaces, p.NoRareFeatures, p.Restrict = c.Policy.NoUserNamespaces, c.Policy.NoRareFeatures, a.isEnforced()
	}
	block := a.isEnforced() && slices.Contains(c.Policy.Tetragon, policy.ActionsPolicy)
	files, err := a.runnerFiles(workspace)
	if err != nil && block {
		return fmt.Errorf("finding the runner's files: %w", err)
	} else if err != nil {
		a.problem("Changes to the downloaded actions and to the runner's log are not reported.")
		fmt.Fprintln(a.log, "finding the runner's files:", err)
	} else {
		p.Files = files.rules(block)
	}
	a.handler.Protect(p)
	if err := a.tetragon.Protect(ctx, p); err != nil || !block {
		return err
	}
	return checkRunnerFiles(a.runner)
}

func (a *agent) runnerFiles(workspace string) (*runnerFiles, error) {
	if !filepath.IsAbs(workspace) {
		return nil, errors.New("the action didn't say where the job's workspace is")
	}
	mounts, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	// The workspace is work/repository/repository.
	f, err := findRunnerFiles(a.monitor, a.runner, filepath.Join(workspace, "../../_actions"), string(mounts))
	if err == nil {
		fmt.Fprintf(a.log, "protecting %d of the runner's files and folders\n", len(f.inodes))
	}
	return f, err
}

// afterInstall waits for the end of the process that installed the agent. From
// then on, each program is recorded. If root is set, those that a step runs as
// root raise an alert.
func (a *agent) afterInstall(ctx context.Context, installer int, root bool) {
	for installer > 0 && !errors.Is(syscall.Kill(installer, 0), syscall.ESRCH) {
		select {
		case <-ctx.Done():
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
	a.monitor.Installed(time.Now())
	if root {
		a.monitor.WatchRoot(time.Now())
	}
}

// openAddresses returns where programs may connect without the gateway. The
// firewall has the last word about each.
func openAddresses(containers, buildProxy bool) ([]netip.Prefix, error) {
	// Connecting to no address at all means this VM.
	list := []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("0.0.0.0/32"), netip.MustParsePrefix("::/128"),
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				ip = ip.Unmap()
				list = append(list, netip.PrefixFrom(ip, ip.BitLen()))
			}
		}
	}
	list = append(list, netfilter.Platform...)
	if containers {
		// A job can make more networks for them at any time.
		list = append(list, netfilter.Private...)
	} else if buildProxy {
		list = append(list, netip.MustParsePrefix(builder.ProxyNetwork))
	}
	return list, nil
}

// reportHealth tells the policy server every few seconds that the job is still
// watched. The job goes on if the server is down.
func (a *agent) reportHealth(ctx context.Context, b *binder) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var sent *api.HealthReport // the last one that arrived
	var at time.Time           // when one was last sent
	var n int64
	last := ""
	for {
		if r := a.healthReport(); time.Since(at) >= api.HealthInterval || (sent != nil && isNews(sent, r)) {
			n++
			r.Job, r.Number = b.job, n
			at = time.Now()
			err := b.report(ctx, r)
			if ctx.Err() != nil {
				return
			}
			if text := fmt.Sprint(err); text != last {
				fmt.Fprintln(a.log, "health report:", text)
				last = text
			}
			// Without a server, the next attempt waits its turn.
			if sent = r; err != nil {
				sent = nil
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (a *agent) healthReport() *api.HealthReport {
	a.mu.Lock()
	r := &api.HealthReport{Working: !a.stopped.Load() && a.health.State != StateFailed, Stopped: a.health.Stopped}
	m := a.monitor
	a.mu.Unlock()
	if m != nil {
		r.Alerts = m.AlertCounts()
	}
	return r
}

// isNews reports whether r has to be sent at once. The step that caused an
// alert may be about to stop the agent.
func isNews(sent, r *api.HealthReport) bool {
	for name := range r.Alerts {
		if sent.Alerts[name] == 0 {
			return true
		}
	}
	return sent.Working != r.Working || sent.Stopped != r.Stopped
}

func (b *binder) report(ctx context.Context, r *api.HealthReport) error {
	return b.post(ctx, api.HealthPath, api.PurposeHealth, r, nil)
}

func (b *binder) events(ctx context.Context, r *api.EventsReport) (*api.EventsResponse, error) {
	r.Job = b.job
	res := new(api.EventsResponse)
	return res, b.post(ctx, api.EventsPath, api.PurposeEvents, r, res)
}

// post sends a signed report to the policy server. answer may be nil.
func (b *binder) post(ctx context.Context, path string, purpose api.Purpose, report, answer any) error {
	u, err := url.Parse(b.setup.Server)
	if err != nil {
		return err
	}
	body, err := json.Marshal(report)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, api.HealthInterval)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.JoinPath(path).String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(api.SignatureHeader, api.Sign(b.key, purpose, body))
	res, err := b.client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, maxResponse))
	if res.StatusCode/100 != 2 {
		return fmt.Errorf("the policy server returned %s", res.Status)
	}
	if err == nil && answer != nil {
		err = json.Unmarshal(data, answer)
	}
	return err
}
