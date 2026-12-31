package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/georgejenkins/ci-guard/internal/api"
	"github.com/georgejenkins/ci-guard/internal/monitor"
	"github.com/georgejenkins/ci-guard/internal/policy"
	"github.com/georgejenkins/ci-guard/internal/runnerlog"
)

func TestReportHealth(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan api.HealthReport, 10)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path != "/base/v1/health" || !api.Signed(base64.StdEncoding.EncodeToString(public), r.Header.Get(api.SignatureHeader), api.PurposeHealth, body) {
			t.Errorf("got %s to %s", body, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "" {
			t.Error("the identity token was sent again")
		}
		var h api.HealthReport
		json.Unmarshal(body, &h)
		got <- h
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	a := &agent{log: io.Discard, monitor: monitor.New(runnerlog.New(), time.Now(), nil)}
	a.stop("Monitoring stopped.", errors.New("x"))
	a.stop("Monitoring stopped again.", errors.New("x"))
	b := &binder{setup: &Setup{Server: srv.URL + "/base", Token: "secret"}, client: srv.Client(), key: private, job: "5-1"}
	ctx, cancel := context.WithCancel(t.Context())
	go a.reportHealth(ctx, b)
	r := <-got
	// Something new doesn't wait for the next regular report.
	start := time.Now()
	a.monitor.Alert(time.Now(), monitor.Chain{{PID: 7}}, policy.AlertRunnerMemory, "", true)
	if next := <-got; next.Number != 2 || next.Alerts[policy.AlertRunnerMemory] != 1 || time.Since(start) > api.HealthInterval/2 {
		t.Errorf("got %+v after %v", next, time.Since(start))
	}
	cancel()
	if want := (api.HealthReport{Job: "5-1", Number: 1, Alerts: map[string]int{policy.AlertTampering: 1}}); !reflect.DeepEqual(r, want) {
		t.Errorf("got %+v, want %+v", r, want)
	}
	if len(a.health.Problems) != 1 {
		t.Errorf("problems %q", a.health.Problems)
	}
	// A server that is down must not stop the agent.
	srv.Close()
	if err := b.report(t.Context(), &api.HealthReport{}); err == nil {
		t.Error("no error without a server")
	}
}

func TestOpenAddresses(t *testing.T) {
	for _, c := range []struct{ containers, buildProxy bool }{{false, false}, {true, false}, {false, true}, {true, true}} {
		list, err := openAddresses(c.containers, c.buildProxy)
		if err != nil {
			t.Fatal(err)
		}
		for address, want := range map[string]bool{
			"127.0.0.1": true, "::1": true, "0.0.0.0": true, "::": true, "169.254.169.254": true, "168.63.129.16": true,
			"172.18.0.2": c.containers, "10.255.255.254": c.containers, "10.89.0.5": c.containers || c.buildProxy, "192.0.2.1": false, "2001:db8::1": false,
		} {
			a := netip.MustParseAddr(address)
			if got := slices.ContainsFunc(list, func(p netip.Prefix) bool { return p.Contains(a) }); got != want {
				t.Errorf("%s with %+v: got %v", address, c, got)
			}
		}
	}
}
