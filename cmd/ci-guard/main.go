// Command ci-guard works with ci-guard policy files.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/georgejenkins/musical-spork/internal/policy"
)

const usage = `Usage: ci-guard validate [--central] [file ...]

Checks policy files. Without a file it checks .github/ci-policy.yml.

  --central   the files are central policies, which need a match section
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
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	files := fs.Args()
	if len(files) == 0 {
		files = []string{".github/ci-policy.yml"}
	}
	kind := policy.Local
	if *central {
		kind = policy.Central
	}

	code := 0
	for _, name := range files {
		data, err := readFile(name)
		if err != nil {
			fmt.Fprintf(stderr, "ci-guard: %v\n", err)
			code = 2
			continue
		}
		_, problems := policy.Parse(data, kind)
		for _, p := range problems {
			sep := ":"
			if p.Line == 0 {
				sep = ": "
			}
			fmt.Fprintf(stdout, "%s%s%s\n", name, sep, p)
		}
		if policy.HasErrors(problems) {
			code = max(code, 1)
		} else {
			fmt.Fprintf(stdout, "%s: valid %s policy\n", name, kind)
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
