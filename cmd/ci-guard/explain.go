package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"text/tabwriter"
	"time"

	"github.com/georgejenkins/musical-spork/internal/policy"
	"github.com/georgejenkins/musical-spork/internal/server"
)

func explain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	var job policy.Job
	policies := fs.String("policies", "", "")
	maximum := fs.String("maximum", "", "")
	repository := fs.String("repository", "", "")
	local := fs.String("local", "", "")
	fs.StringVar(&job.RepositoryID, "repository-id", "", "")
	fs.StringVar(&job.WorkflowRef, "workflow-ref", "", "")
	fs.StringVar(&job.JobWorkflowRef, "job-workflow-ref", "", "")
	fs.StringVar(&job.EventName, "event", "push", "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 || (*policies == "") == (*maximum == "") || *repository == "" {
		fmt.Fprintf(stderr, "ci-guard: explain needs --repository and either --policies or --maximum\n\n%s", usage)
		return 2
	}
	if *policies != "" && (job.RepositoryID == "" || job.WorkflowRef == "") {
		fmt.Fprintf(stderr, "ci-guard: --policies also needs --repository-id and --workflow-ref\n\n%s", usage)
		return 2
	}
	if job.JobWorkflowRef == "" {
		job.JobWorkflowRef = job.WorkflowRef // as GitHub does without a reusable workflow
	}

	l := &policy.Layers{LocalName: policy.LocalFile}
	reason := ""
	if *maximum != "" {
		p, code := parseFile(*maximum, policy.Maximum, stdout, stderr)
		if p == nil {
			return code
		}
		l.Central, l.CentralName, l.Base = p, *maximum, policy.Resolve(p).WithRepository(*repository)
	} else {
		files, err := server.Dir(*policies).Load(context.Background(), "")
		if err != nil {
			fmt.Fprintf(stderr, "ci-guard: %v\n", err)
			return 2
		}
		set, err := server.ParseSet(files)
		if err != nil {
			fmt.Fprintln(stdout, err)
			return 1
		}
		var c *server.Central
		if c, l.Base, reason = set.For(job, *repository, time.Now().UTC()); c != nil {
			l.Central, l.CentralName = c.File, c.Name
		}
	}
	name := *local
	if name == "" {
		name = policy.LocalFile
	}
	if _, err := os.Stat(name); *local != "" || !errors.Is(err, os.ErrNotExist) {
		var code int
		if l.Local, code = parseFile(name, policy.Local, stdout, stderr); l.Local == nil {
			return code
		}
		l.LocalName = name
	}
	var notApplied []string
	l.Merged, notApplied = policy.Merge(l.Base, l.Local)

	switch {
	case l.Central == nil:
		fmt.Fprintf(stdout, "%s\n", reason)
	default:
		fmt.Fprintf(stdout, "Central policy: %s\n", l.CentralName)
	}
	if l.Local == nil {
		fmt.Fprintf(stdout, "Repository's own policy: none\n")
	} else {
		fmt.Fprintf(stdout, "Repository's own policy: %s\n", l.LocalName)
	}
	settings, hosts := l.Explain()
	table := func(title string, lines []policy.Line) {
		fmt.Fprintf(stdout, "\n%s\n", title)
		w := tabwriter.NewWriter(stdout, 0, 0, 3, ' ', 0)
		for _, line := range lines {
			fmt.Fprintf(w, "  %s\t%s\t%s\n", line.What, line.Value, line.From)
		}
		w.Flush()
	}
	table("Settings", settings)
	table("Hosts that can be reached", hosts)
	list := func(title string, items []string) {
		if len(items) > 0 {
			fmt.Fprintf(stdout, "\n%s\n", title)
			for _, s := range items {
				fmt.Fprintf(stdout, "  %s\n", s)
			}
		}
	}
	list("Blocked for every job", l.Merged.Blocklist)
	list("Requested, not applied", notApplied)
	return 0
}

// parseFile reads a policy file. It returns nil and an exit code if the file
// can't be used.
func parseFile(name string, kind policy.Kind, stdout, stderr io.Writer) (*policy.Policy, int) {
	data, err := readFile(name)
	if err != nil {
		fmt.Fprintf(stderr, "ci-guard: %v\n", err)
		return nil, 2
	}
	p, problems := policy.Parse(data, kind)
	if p == nil {
		printProblems(stdout, name, problems)
		return nil, 1
	}
	return p, 0
}

func printProblems(w io.Writer, name string, problems []policy.Problem) {
	for _, p := range problems {
		sep := ":"
		if p.Line == 0 {
			sep = ": "
		}
		fmt.Fprintf(w, "%s%s%s\n", name, sep, p)
	}
}
