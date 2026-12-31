package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/georgejenkins/ci-guard/internal/policy"
	"github.com/georgejenkins/ci-guard/internal/server"
)

// job is what a job's policy is made of.
type job struct {
	policy.Layers
	reason     string // why there is no central policy
	entry      string // what the repository's own policy says about the job
	notApplied []string
	server     string // only for the firewall command
}

// readJob finds the policy for the job that the arguments describe. It returns
// nil and an exit code if there is none to show.
func readJob(name string, args []string, stdout, stderr io.Writer) (*job, int) {
	j := new(job)
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	var id policy.Job
	policies := fs.String("policies", "", "")
	maximum := fs.String("maximum", "", "")
	repository := fs.String("repository", "", "")
	local := fs.String("local", "", "")
	fs.StringVar(&id.RepositoryID, "repository-id", "", "")
	fs.StringVar(&id.WorkflowRef, "workflow-ref", "", "")
	fs.StringVar(&id.JobWorkflowRef, "job-workflow-ref", "", "")
	fs.StringVar(&id.EventName, "event", "push", "")
	fs.StringVar(&id.ID, "job", "", "")
	if name == "firewall" {
		fs.StringVar(&j.server, "server", "", "")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, 0
		}
		return nil, 2
	}
	bad := func(format string, args ...any) (*job, int) {
		fmt.Fprintf(stderr, "ci-guard: "+format+"\n\n%s", append(args, usage)...)
		return nil, 2
	}
	if fs.NArg() > 0 || (*policies != "" && *maximum != "") || *repository == "" {
		return bad("%s needs --repository, and takes only one of --policies and --maximum", name)
	}
	if *policies != "" && (id.RepositoryID == "" || id.WorkflowRef == "") {
		return bad("--policies also needs --repository-id and --workflow-ref")
	}
	if id.JobWorkflowRef == "" {
		id.JobWorkflowRef = id.WorkflowRef // as GitHub does without a reusable workflow
	}
	workflow := policy.WorkflowFile(*repository, id.WorkflowRef)
	if file, short, ok := strings.Cut(id.ID, "/"); ok {
		if id.WorkflowRef != "" && file != workflow {
			return bad("--job and --workflow-ref name different workflows")
		}
		workflow, id.ID = file, short
	}
	if id.ID != "" && (!policy.IsJobID(id.ID) || (workflow == "" && id.WorkflowRef == "")) {
		return bad("--job must be a workflow file and the ID of a job in it, such as build.yml/test")
	}

	l := &j.Layers
	file := *local
	if file == "" {
		file = policy.LocalFile
	}
	l.LocalName = file
	if _, err := os.Stat(file); *local != "" || !errors.Is(err, os.ErrNotExist) {
		var code int
		if l.Local, code = parseFile(file, policy.Local, stdout, stderr); l.Local == nil {
			return nil, code
		}
		j.entry = describeEntry(l.Local, workflow, id.ID)
		l.Local, _ = l.Local.ForJob(workflow, id.ID)
	}
	switch {
	case *maximum != "":
		p, code := parseFile(*maximum, policy.Maximum, stdout, stderr)
		if p == nil {
			return nil, code
		}
		l.Central, l.CentralName, l.Base = p, *maximum, policy.Resolve(p).WithRepository(*repository)
	case *policies == "":
		// Nothing caps the repository's own policy.
		if l.Local == nil {
			fmt.Fprintf(stdout, "There is no %s, so ci-guard only monitors the jobs of this repository.\n", file)
			return nil, 0
		}
		l.Merged = policy.Resolve(l.Local).WithRepository(*repository)
		l.Central, l.CentralName, l.Local, l.Base = l.Local, l.LocalName, nil, l.Merged
		return j, 0
	default:
		files, err := server.Dir(*policies).Load(context.Background(), "")
		if err != nil {
			fmt.Fprintf(stderr, "ci-guard: %v\n", err)
			return nil, 2
		}
		set, err := server.ParseSet(files)
		if err != nil {
			fmt.Fprintln(stdout, err)
			return nil, 1
		}
		if id.ID == "" && slices.ContainsFunc(set.Candidates(id), func(c *server.Central) bool { return len(c.File.Match.Job) > 0 }) {
			return bad("a central policy has rules for single jobs of this workflow, so add --job")
		}
		var c *server.Central
		if c, l.Base, j.reason = set.For(id, *repository, time.Now().UTC()); c != nil {
			l.Central, l.CentralName = c.File, c.Name
		}
	}
	l.Merged, j.notApplied = policy.Merge(l.Base, l.Local)
	return j, 0
}

// describeEntry says what a repository's own policy has for one job.
func describeEntry(p *policy.Policy, workflow, id string) string {
	if e := p.Entry(workflow, id); e != nil && len(e.Fields) > 0 {
		return fmt.Sprintf("Its entry %s sets %s. The rest is from the top of the file.", e, strings.Join(e.Fields, ", "))
	} else if e != nil {
		return fmt.Sprintf("Its entry %s sets nothing.", e)
	} else if len(p.Jobs) == 0 {
		return ""
	} else if id != "" {
		return fmt.Sprintf("It has no entry for %s/%s, so what is at the top of the file applies.", workflow, id)
	}
	var names []string
	for _, j := range p.Jobs {
		names = append(names, j.String())
	}
	return "This is for jobs without an entry of their own. To see another, add --job. There are entries for " + strings.Join(names, ", ") + "."
}

func explain(args []string, stdout, stderr io.Writer) int {
	l, code := readJob("explain", args, stdout, stderr)
	if l == nil {
		return code
	}
	switch {
	case l.Central == nil:
		fmt.Fprintf(stdout, "%s\n", l.reason)
	case l.CentralName == l.LocalName:
		fmt.Fprintf(stdout, "Central policy: none, so nothing limits the repository's own\n")
	default:
		fmt.Fprintf(stdout, "Central policy: %s\n", l.CentralName)
	}
	if l.Local == nil && l.CentralName != l.LocalName {
		fmt.Fprintf(stdout, "Repository's own policy: none\n")
	} else {
		fmt.Fprintf(stdout, "Repository's own policy: %s\n", l.LocalName)
	}
	if l.entry != "" {
		fmt.Fprintln(stdout, l.entry)
	}
	settings, programs, hosts := l.Explain()
	table := func(title string, lines []policy.Line) {
		fmt.Fprintf(stdout, "\n%s\n", title)
		w := tabwriter.NewWriter(stdout, 0, 0, 3, ' ', 0)
		for _, line := range lines {
			fmt.Fprintf(w, "  %s\t%s\t%s\n", line.What, line.Value, line.From)
		}
		w.Flush()
	}
	table("Settings", settings)
	if len(programs) > 0 {
		table("Programs", programs)
	}
	table("Hosts that can be reached", hosts)
	credentials, risky, expected := l.Alerts()
	table("Files with credentials, and who can read them without an alert", credentials)
	table("Settings for later steps that raise an alert", risky)
	if len(expected) > 0 {
		table("Alerts that are expected", expected)
	}
	list := func(title string, items []string) {
		if len(items) > 0 {
			fmt.Fprintf(stdout, "\n%s\n", title)
			for _, s := range items {
				fmt.Fprintf(stdout, "  %s\n", s)
			}
		}
	}
	list("Blocked for every job", l.Merged.Blocklist)
	list("Requested, not applied", l.notApplied)
	return 0
}

// firewall prints the rules for GitHub's own firewall.
func firewall(args []string, stdout, stderr io.Writer) int {
	j, code := readJob("firewall", args, stdout, stderr)
	if j == nil {
		return code
	}
	var servers []string
	if j.server != "" {
		u, err := url.Parse(j.server)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" {
			fmt.Fprintln(stderr, "ci-guard: --server must start with https://")
			return 2
		}
		servers = append(servers, u.Hostname())
	}
	file, missing := j.Merged.Firewall(servers...)
	stdout.Write(file)
	if len(missing) > 0 {
		fmt.Fprintf(stderr, "ci-guard: GitHub's firewall has no wildcards, so it blocks these. List each name in the policy:\n  %s\n", strings.Join(missing, "\n  "))
	}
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
