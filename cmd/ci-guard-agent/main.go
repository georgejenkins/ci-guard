// Command ci-guard-agent watches a job on a GitHub-hosted runner. The action
// runs "install" with sudo, which starts "run" as a system service.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/georgejenkins/musical-spork/internal/agent"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "ci-guard-agent:", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if len(os.Args) == 2 {
		switch os.Args[1] {
		case "install":
			ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			defer cancel()
			h, err := agent.Install(ctx)
			if err != nil {
				return err
			}
			return json.NewEncoder(os.Stdout).Encode(h)
		case "run":
			return agent.Run(ctx, os.Stderr)
		}
	}
	return fmt.Errorf("usage: ci-guard-agent install|run")
}
