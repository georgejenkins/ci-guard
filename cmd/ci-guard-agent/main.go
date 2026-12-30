// Command ci-guard-agent watches a job on a GitHub-hosted runner. The action
// runs "install" as root, which starts "run" as a system service, and reads the
// results with "get" if it can't reach the service's socket itself.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/georgejenkins/musical-spork/internal/agent"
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
	command, arg := "", ""
	switch len(args) {
	case 2:
		arg = args[1]
		fallthrough
	case 1:
		command = args[0]
	}
	switch {
	case command == "install":
		if arg == "" {
			arg = "/"
		}
		ctx, cancel := context.WithTimeout(ctx, 150*time.Second)
		defer cancel()
		h, err := agent.Install(ctx, arg)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(h)
	case command == "run" && arg == "":
		return agent.Run(ctx, os.Stderr)
	case command == "get" && arg != "":
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		return agent.Get(ctx, arg, os.Stdout)
	}
	return errors.New("usage: ci-guard-agent install [ROOT] | run | get RESOURCE")
}
