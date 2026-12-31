// Command ci-guard works with ci-guard policy files.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"

	"github.com/georgejenkins/ci-guard/internal/policy"
)

const usage = `Usage: ci-guard validate [--central | --maximum] [file ...]
       ci-guard explain --repository OWNER/REPO [--job WORKFLOW/ID] [--local FILE]
                        [--maximum FILE]
       ci-guard explain --policies DIR --repository OWNER/REPO --repository-id ID
                        --workflow-ref REF [--job ID] [--event NAME] [--local FILE]
       ci-guard firewall OPTIONS [--server URL]
       ci-guard suggest --data DIR --repository-id ID --workflow-ref REF
                        [--job LIST] [--event LIST] [--since TIME] [--programs]
       ci-guard suggest [--programs] REPORT ...
       ci-guard events --data DIR [--repository OWNER/REPO] [--workflow-ref REF]
                       [--run ID] [--since TIME] [--alerts]

validate checks policy files. Without a file it checks .github/ci-policy.yml.

  --central          the files are central policies, which need a match section,
                     or the ` + policy.SettingsFile + ` beside them
  --maximum          the files are maximum policies for use without a server

explain prints the policy that a job would get, and where each part came from.

  --job              the job, such as build.yml/test; only its ID if
                     --workflow-ref says the workflow
  --maximum FILE     the maximum policy, for use without a server
  --policies DIR     the folder with the central policies
  --repository       the job's repository, and its numeric ID with
  --repository-id
  --workflow-ref     such as OWNER/REPO/.github/workflows/build.yml@refs/heads/main
  --job-workflow-ref the reusable workflow, if the job is in one
  --event            what started the workflow; default push
  --local FILE       the repository's own policy; default .github/ci-policy.yml

firewall prints the rules for GitHub's own firewall, for
` + policy.FirewallFile + `. Its options are those of explain and:

  --server URL       the policy server, which jobs must be able to reach

suggest prints a policy that allows what earlier jobs did. It reads what the
policy server kept, or reports that jobs wrote.

  --data DIR         the policy server's data folder
  --repository-id    whose jobs to use
  --workflow-ref     which workflow, as in a policy; the end can be a wildcard
  --job LIST         only jobs with these IDs, such as build,test
  --event LIST       only jobs that these events started, such as push,schedule
  --since TIME       only what the server got since then: a duration such as 72h,
                     or a date such as 2026-12-31
  --programs         also list the programs that steps started, which in enforce
                     mode stops all others

events prints what the policy server kept, as one JSON object per line.

  --alerts           only alerts
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run returns 0 if every file is valid, 1 if any is invalid, and 2 if the
// command itself is wrong or a file can't be read.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "validate":
		return validate(args[1:], stdout, stderr)
	case "explain":
		return explain(args[1:], stdout, stderr)
	case "firewall":
		return firewall(args[1:], stdout, stderr)
	case "suggest":
		return suggestPolicy(args[1:], stdout, stderr)
	case "events":
		return events(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	}
	fmt.Fprintf(stderr, "ci-guard: unknown command %q\n\n%s", args[0], usage)
	return 2
}

func validate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	central := fs.Bool("central", false, "")
	maximum := fs.Bool("maximum", false, "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	files := fs.Args()
	if len(files) == 0 {
		files = []string{policy.LocalFile}
	}
	kind := policy.Local
	switch {
	case *central && *maximum:
		fmt.Fprintf(stderr, "ci-guard: use --central or --maximum, not both\n")
		return 2
	case *central:
		kind = policy.Central
	case *maximum:
		kind = policy.Maximum
	}

	code := 0
	for _, name := range files {
		data, err := readFile(name)
		if err != nil {
			fmt.Fprintf(stderr, "ci-guard: %v\n", err)
			code = 2
			continue
		}
		var problems []policy.Problem
		what := kind.String() + " policy"
		if *central && filepath.Base(name) == policy.SettingsFile {
			_, problems = policy.ParseSettings(data)
			what = "settings"
		} else {
			var p *policy.Policy
			p, problems = policy.Parse(data, kind)
			// The workflows are only known beside the file's usual place.
			if folder := filepath.Dir(name); p != nil && filepath.Base(name) == path.Base(policy.LocalFile) {
				if info, err := os.Stat(filepath.Join(folder, "workflows")); err == nil && info.IsDir() {
					problems = append(problems, p.CheckJobs(os.DirFS(filepath.Join(folder, "workflows")))...)
				}
			}
		}
		printProblems(stdout, name, problems)
		if policy.HasErrors(problems) {
			code = max(code, 1)
		} else {
			fmt.Fprintf(stdout, "%s: valid %s\n", name, what)
		}
	}
	return code
}

func readFile(name string) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// One byte over the limit is enough for Parse to refuse the file.
	return io.ReadAll(io.LimitReader(f, policy.MaxFileSize+1))
}
