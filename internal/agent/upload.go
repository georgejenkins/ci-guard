package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/georgejenkins/ci-guard/internal/api"
	"github.com/georgejenkins/ci-guard/internal/monitor"
	"github.com/georgejenkins/ci-guard/internal/policy"
	"github.com/georgejenkins/ci-guard/internal/runnerlog"
)

const (
	uploadInterval = api.HealthInterval
	// settle is how long traffic may take to get its name and program.
	settle = 10 * time.Second
	// maxUpload is when to begin another request, in bytes.
	maxUpload = api.MaxEvents / 2
	// flushLimit is how long the end of a job may take to send the rest.
	flushLimit = 20 * time.Second
)

// uploader sends what the agent saw to the policy server. The monitor keeps
// everything until the end of the job, so what doesn't arrive is sent again
// later. Nothing has to be queued.
type uploader struct {
	post func(ctx context.Context, r *api.EventsReport) (*api.EventsResponse, error)
	// found is called with each destination or program that is new to the
	// workflow. last means that the job's steps are done.
	found   func(alert, detail string, last bool)
	monitor *monitor.Monitor

	mu           sync.Mutex
	number       int64
	sent         map[string]version
	destinations map[string]bool
	programs     map[string]bool
	batch        *batch // sent, but not confirmed
	full         bool
	last         bool // the server knows that the job's steps are done
	fresh        map[[2]string]bool
}

// version is what the server has of an event.
type version struct {
	count int
	rest  [32]byte
}

type batch struct {
	report   *api.EventsReport
	versions map[string]version
}

func newUploader(m *monitor.Monitor, post func(context.Context, *api.EventsReport) (*api.EventsResponse, error), found func(string, string, bool)) *uploader {
	return &uploader{monitor: m, post: post, found: found, sent: make(map[string]version),
		destinations: make(map[string]bool), programs: make(map[string]bool), fresh: make(map[[2]string]bool)}
}

// next returns what has to be sent, or nil if there is nothing. An entry whose
// count went up is sent again when that has doubled, and at the end of the job.
func (u *uploader) next(r *monitor.Report, until time.Time, last bool) *batch {
	b := &batch{&api.EventsReport{Events: []monitor.Event{}, Last: last}, make(map[string]version)}
	size := 0
	for _, e := range r.Events(until) {
		if u.full && e.Alert == nil {
			continue
		}
		count, rest := e.Version()
		old, ok := u.sent[e.ID]
		if ok && old.rest == rest && (count == old.count || (!last && count < 2*old.count)) {
			continue
		}
		if size > maxUpload {
			b.report.Last = false // more has to follow
			break
		}
		data, _ := json.Marshal(e)
		size += len(data)
		b.report.Events = append(b.report.Events, e)
		b.versions[e.ID] = version{count, rest}
	}
	names := func(list []string, sent map[string]bool) (out []string) {
		for _, d := range list {
			if sent[d] {
				continue
			}
			if len(out) == api.MaxNames {
				b.report.Last = false
				break
			}
			out = append(out, d)
		}
		return out
	}
	b.report.Destinations = names(r.Destinations(until), u.destinations)
	b.report.Programs = names(r.StartedPrograms(until), u.programs)
	if len(b.report.Events) == 0 && len(b.report.Destinations) == 0 && len(b.report.Programs) == 0 && (!last || u.last) {
		return nil
	}
	return b
}

// send sends everything that the server doesn't have yet.
func (u *uploader) send(ctx context.Context, r *monitor.Report, until time.Time, last bool) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	for {
		if u.batch == nil {
			if u.batch = u.next(r, until, last); u.batch == nil {
				return nil
			}
			u.number++
			u.batch.report.Number = u.number
		}
		res, err := u.post(ctx, u.batch.report)
		if err != nil {
			// It may have arrived. The server ignores what it has already.
			return err
		}
		for id, v := range u.batch.versions {
			u.sent[id] = v
		}
		for _, d := range u.batch.report.Destinations {
			u.destinations[d] = true
		}
		for _, p := range u.batch.report.Programs {
			u.programs[p] = true
		}
		u.last = u.last || u.batch.report.Last
		u.batch = nil
		if res.Full && !u.full {
			u.full = true
			u.monitor.Gap("This job has more events than the policy server keeps for one.")
		}
		if res.Baseline != nil {
			u.monitor.SetBaseline(res.Baseline)
			for alert, list := range map[string][]string{policy.AlertNewDestination: res.Baseline.New, policy.AlertNewProgram: res.Baseline.NewPrograms} {
				for _, d := range list {
					if k := [2]string{alert, d}; !u.fresh[k] {
						u.fresh[k] = true
						u.found(alert, d, last)
					}
				}
			}
		}
	}
}

// missing counts the events that the server doesn't have in any version.
func (u *uploader) missing(r *monitor.Report) (n int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, e := range r.Events(r.Finished) {
		if _, ok := u.sent[e.ID]; !ok {
			n++
		}
	}
	return n
}

// upload sends events every few seconds until ctx ends.
func (a *agent) upload(ctx context.Context) {
	tick := time.NewTicker(uploadInterval)
	defer tick.Stop()
	last := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		now := time.Now()
		sendCtx, cancel := context.WithTimeout(ctx, uploadInterval)
		err := a.uploads.send(sendCtx, a.monitor.Partial(now), now.Add(-settle), false)
		cancel()
		if text := fmt.Sprint(err); text != last && ctx.Err() == nil {
			fmt.Fprintln(a.log, "sending events:", text)
			last = text
		}
	}
}

// flush sends the rest at the end of the job. The VM is about to disappear.
func (a *agent) flush(ctx context.Context) {
	if a.uploads == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, flushLimit)
	defer cancel()
	// The step that asks for this has only just started.
	select {
	case <-time.After(runnerlog.Delay):
	case <-ctx.Done():
	}
	r := a.report(ctx)
	for {
		err := a.uploads.send(ctx, r, r.Finished, true)
		if err == nil {
			// The server's answer can lead to alerts.
			r = a.monitor.Report(time.Now())
			err = a.uploads.send(ctx, r, r.Finished, true)
		}
		if err == nil {
			return
		}
		select {
		case <-time.After(time.Second):
			continue
		case <-ctx.Done():
		}
		fmt.Fprintln(a.log, "sending the last events:", err)
		if n := a.uploads.missing(r); n > 0 {
			a.monitor.Gap(fmt.Sprintf("%d events of this job never reached the policy server.", n))
		}
		return
	}
}

// raised stops the job if its policy says so for an alert.
func (a *agent) raised(al monitor.ReportAlert) {
	if al.Expected == "" && slices.Contains(a.killOn, al.Name) {
		go a.stopJob(al, true)
	}
}

// isNew handles a destination or a program that is new to the workflow.
func (a *agent) isNew(alert, detail string, last bool) {
	al := monitor.ReportAlert{Name: alert, Detail: detail, Expected: a.policy.Expected(alert, "", detail)}
	if al.Expected == "" && slices.Contains(a.killOn, al.Name) {
		// At the end, only the action's own hook is left. It has to say why.
		go a.stopJob(al, !last)
	}
}
