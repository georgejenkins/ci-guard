// Command ci-guard-server gives each GitHub Actions job its egress policy.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/georgejenkins/ci-guard/internal/server"
)

const usage = `Usage: ci-guard-server --audience URL --owner-id ID --data DIR POLICIES [options]

Gives each GitHub Actions job its egress policy. It speaks plain HTTP and
expects a proxy in front of it that adds HTTPS.

  --audience URL      this server's public address; tokens must be made for it
  --owner-id ID       numeric ID of an organization or user whose repositories
                      are served; can be repeated
  --data DIR          where bindings, tickets, events and the last good
                      policies are kept

POLICIES is one of:
  --policy-repo OWNER/REPO[/FOLDER]
                      read them from the default branch, through the GitHub App
  --policy-dir DIR    read them from a folder

  --app-id ID         the GitHub App's ID or client ID
  --app-key-file FILE the GitHub App's private key
  --no-app            don't confirm with GitHub that jobs are running
  --identify-workflow OWNER/REPO/.github/workflows/FILE
                      the workflow that guard jobs call. Its jobs get a ticket
                      for each other job of a run, which then needs no identity
                      token
  --webhook-secret-file FILE
                      the App's webhook secret. The App then needs the
                      workflow job event, sent to URL/v1/github/events, to
                      raise alerts for jobs that never ask for their policy
  --cancel-runs       in enforce mode, cancel the run of a job that goes on
                      without its agent. The App needs actions: write

  --listen ADDRESS    default :8080
  --refresh DURATION  how often to look for new policies; default 1m
  --issuer URL        who signs the tokens; default GitHub
  --github-api URL    default https://api.github.com
`

type config struct {
	audience, data, policyRepo, policyDir, appID, appKeyFile string
	secretFile, identifyWorkflow                             string
	noApp, cancelRuns                                        bool
	owners                                                   []string
	listen, issuer, api                                      string
	refresh                                                  time.Duration
}

func parseArgs(args []string) (*config, error) {
	c := new(config)
	fs := flag.NewFlagSet("ci-guard-server", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&c.audience, "audience", "", "")
	fs.StringVar(&c.data, "data", "", "")
	fs.StringVar(&c.policyRepo, "policy-repo", "", "")
	fs.StringVar(&c.policyDir, "policy-dir", "", "")
	fs.StringVar(&c.appID, "app-id", "", "")
	fs.StringVar(&c.appKeyFile, "app-key-file", "", "")
	fs.BoolVar(&c.noApp, "no-app", false, "")
	fs.StringVar(&c.identifyWorkflow, "identify-workflow", "", "")
	fs.StringVar(&c.secretFile, "webhook-secret-file", "", "")
	fs.BoolVar(&c.cancelRuns, "cancel-runs", false, "")
	fs.StringVar(&c.listen, "listen", ":8080", "")
	fs.StringVar(&c.issuer, "issuer", server.GitHubIssuer, "")
	fs.StringVar(&c.api, "github-api", "https://api.github.com", "")
	fs.DurationVar(&c.refresh, "refresh", time.Minute, "")
	fs.Func("owner-id", "", func(s string) error { c.owners = append(c.owners, s); return nil })
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	switch hasApp := c.appID != "" && c.appKeyFile != ""; {
	case fs.NArg() > 0:
		return nil, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	case c.audience == "" || len(c.owners) == 0 || c.data == "":
		return nil, errors.New("--audience, --owner-id and --data are needed")
	case (c.policyRepo == "") == (c.policyDir == ""):
		return nil, errors.New("use either --policy-repo or --policy-dir")
	case c.noApp && (c.appID != "" || c.appKeyFile != "" || c.policyRepo != "" || c.secretFile != "" || c.cancelRuns || c.identifyWorkflow != ""):
		return nil, errors.New("--no-app can't be used with the App's options or --policy-repo")
	case !c.noApp && !hasApp:
		return nil, errors.New("--app-id and --app-key-file are needed, or --no-app")
	case c.identifyWorkflow != "" && !server.IsWorkflowFile(c.identifyWorkflow):
		return nil, errors.New("--identify-workflow must look like owner/repo/.github/workflows/identify.yml")
	case c.refresh < 10*time.Second:
		return nil, errors.New("--refresh must be at least 10s")
	}
	return c, nil
}

func main() {
	c, err := parseArgs(os.Args[1:])
	if errors.Is(err, flag.ErrHelp) {
		fmt.Print(usage)
		return
	} else if err != nil {
		fmt.Fprintf(os.Stderr, "ci-guard-server: %v\n\n%s", err, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(ctx, c, log); err != nil {
		log.Error("stopped", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, c *config, log *slog.Logger) error {
	s := &server.Server{Log: log, IdentifyWorkflow: c.identifyWorkflow}
	var err error
	if s.Verifier, err = server.NewVerifier(c.issuer, c.audience, c.owners); err != nil {
		return err
	}
	if s.Store, err = server.OpenStore(filepath.Join(c.data, "bindings")); err != nil {
		return err
	}
	if s.Tickets, err = server.OpenTickets(filepath.Join(c.data, "tickets")); err != nil {
		return err
	}
	if s.History, err = server.OpenHistory(c.data); err != nil {
		return err
	}
	if c.noApp {
		log.Warn("jobs are not confirmed with GitHub, because --no-app is set")
	} else {
		key, err := os.ReadFile(c.appKeyFile)
		if err != nil {
			return err
		}
		if s.GitHub, err = server.NewGitHub(c.api, c.appID, key); err != nil {
			return err
		}
	}
	var source server.Source = server.Dir(c.policyDir)
	if c.policyRepo != "" {
		parts := strings.SplitN(strings.Trim(c.policyRepo, "/"), "/", 3)
		if len(parts) < 2 {
			return errors.New("--policy-repo must look like owner/repo or owner/repo/folder")
		}
		repo := &server.Repo{GitHub: s.GitHub, Repository: parts[0] + "/" + parts[1]}
		if len(parts) == 3 {
			repo.Folder = parts[2]
		}
		source = repo
	}
	loadCtx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if s.Policies, err = server.OpenPolicies(loadCtx, source, filepath.Join(c.data, "policies.json"), log); err != nil {
		return err
	}

	if c.secretFile != "" {
		secret, err := os.ReadFile(c.secretFile)
		if err != nil {
			return err
		}
		if s.EventSecret = bytes.TrimSpace(secret); len(s.EventSecret) < 16 {
			return errors.New("the webhook secret must have at least 16 characters")
		}
	}
	s.Watch = &server.Watch{Policies: s.Policies, Store: s.Store, History: s.History, Tickets: s.Tickets, GitHub: s.GitHub, Cancel: c.cancelRuns, Log: log}
	if err := s.Watch.Load(time.Now()); err != nil {
		log.Error("some jobs that were running before the restart aren't watched", "error", err)
	}

	ln, err := net.Listen("tcp", c.listen)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       20 * time.Second,
		WriteTimeout:      45 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    32 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	go s.Policies.Watch(ctx, c.refresh)
	go s.Watch.Run(ctx)
	go prune(ctx, s, log)
	go func() {
		<-ctx.Done()
		stopCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		srv.Shutdown(stopCtx)
	}()
	log.Info("listening", "address", ln.Addr().String())
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func prune(ctx context.Context, s *server.Server, log *slog.Logger) {
	for tick := time.NewTicker(24 * time.Hour); ; {
		if err := errors.Join(s.Store.Prune(time.Now()), s.Tickets.Prune(time.Now()), s.History.Prune(time.Now())); err != nil {
			log.Error("old files could not be deleted", "error", err)
		}
		select {
		case <-ctx.Done():
			tick.Stop()
			return
		case <-tick.C:
		}
	}
}
