// Command ci-guard-agent watches a job on a GitHub-hosted runner. The action
// runs "install" as root, which starts "run" as a system service, and reads the
// results with "get" if it can't reach the service's socket itself.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/georgejenkins/musical-spork/internal/agent"
	"github.com/georgejenkins/musical-spork/internal/resolver"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "ci-guard-agent:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	usage := errors.New("usage: ci-guard-agent install [--root DIR] [--identity FILE] | run | cleanup | get RESOURCE")
	if len(args) == 0 {
		return usage
	}
	switch command, args := args[0], args[1:]; {
	case command == "install":
		fs := flag.NewFlagSet("install", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		root := fs.String("root", "/", "")
		identity := fs.String("identity", "", "")
		if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
			return usage
		}
		return install(ctx, *root, *identity)
	case command == "run" && len(args) == 0:
		return agent.Run(ctx, os.Stderr)
	case command == "cleanup" && len(args) == 0:
		return resolver.Forget()
	case command == "get" && len(args) == 1:
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		return agent.Get(ctx, args[0], os.Stdout)
	}
	return usage
}

func install(ctx context.Context, root, identity string) error {
	var id *agent.Identity
	if identity != "" {
		data, err := os.ReadFile(identity)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(data, &id); err != nil {
			return errors.New("the identity file isn't valid")
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 150*time.Second)
	defer cancel()
	h, err := agent.Install(ctx, root, id)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(h)
}
