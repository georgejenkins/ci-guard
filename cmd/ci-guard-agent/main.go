// Command ci-guard-agent watches a job on a GitHub-hosted runner and applies its
// policy. The action runs "install" as root, which starts "run" as a system
// service. That starts "gateway" and "builder" as others. The action reads the results
// with "get" if it can't reach the agent's socket itself.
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
	"slices"
	"syscall"
	"time"

	"github.com/georgejenkins/musical-spork/internal/agent"
	"github.com/georgejenkins/musical-spork/internal/builder"
	"github.com/georgejenkins/musical-spork/internal/lockdown"
	"github.com/georgejenkins/musical-spork/internal/netfilter"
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
	usage := errors.New("usage: ci-guard-agent install [--root DIR] [--setup FILE] | run | gateway | builder | cleanup | get RESOURCE")
	if len(args) == 0 {
		return usage
	}
	proxy := slices.Equal(args[1:], []string{builder.ProxyOption})
	switch command, args := args[0], args[1:]; {
	case command == "install":
		fs := flag.NewFlagSet("install", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		root := fs.String("root", "/", "")
		setup := fs.String("setup", "", "")
		if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
			return usage
		}
		return install(ctx, *root, *setup)
	case command == "run" && len(args) == 0:
		return agent.Run(ctx, os.Stderr)
	case command == "gateway" && len(args) == 0:
		return agent.RunGateway(ctx)
	case command == "builder" && (proxy || len(args) == 0):
		return agent.RunBuilder(ctx, proxy)
	case command == builder.InsideCommand && (proxy || len(args) == 0):
		return agent.RunBuilderInside(ctx, proxy)
	case command == lockdown.ProbeCommand && len(args) == 0:
		if err := lockdown.Probe(os.Stdin); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		return nil
	case command == "cleanup" && len(args) == 0:
		return netfilter.Forget()
	case command == "get" && len(args) == 1:
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		return agent.Get(ctx, args[0], os.Stdout)
	}
	return usage
}

func install(ctx context.Context, root, file string) error {
	var setup *agent.Setup
	if file != "" {
		data, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(data, &setup); err != nil {
			return errors.New("the setup file isn't valid")
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	h, err := agent.Install(ctx, root, setup)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(h)
}
