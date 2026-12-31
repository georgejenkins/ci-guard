package agent

import (
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/georgejenkins/ci-guard/internal/policy"
)

// realPrograms returns the rules for programs by their real paths, which is how
// the kernel knows them. The runner's own programs may always run. It returns
// nil if every program may.
//
// It has to be called before the first step, which could change links.
func (r *runner) realPrograms(p *policy.Programs) (*policy.Programs, error) {
	if p == nil {
		return nil, nil
	}
	out := &policy.Programs{Deny: withTargets(p.Deny)}
	if p.Allow == nil {
		return out, nil
	}
	own, err := r.programs()
	if err != nil {
		return nil, err
	}
	allow := append(withTargets(*p.Allow), own...)
	out.Allow = &allow
	return out, nil
}

// withTargets adds what the links in a list of programs lead to.
func withTargets(list []string) []string {
	out := slices.Clone(list)
	add := func(s string) {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	for _, p := range list {
		if start, ok := strings.CutSuffix(p, "*"); !ok {
			if real, err := filepath.EvalSymlinks(p); err == nil {
				add(real)
			}
		} else if folder, name := filepath.Split(start); folder != "/" {
			if real, err := filepath.EvalSymlinks(folder); err == nil {
				add(strings.TrimSuffix(real, "/") + "/" + name + "*")
			}
		}
	}
	return out
}

// programs lists the runner's own programs, and the agent.
func (r *runner) programs() ([]string, error) {
	folders := []string{filepath.Join(r.root, "bin")}
	if tools := r.tools(); tools != "" {
		nodes, err := filepath.Glob(filepath.Join(tools, "*", "bin"))
		if err != nil {
			return nil, err
		}
		folders = append(folders, nodes...)
	}
	out := []string{filepath.Join(Dir, agentUnit)}
	for _, f := range folders {
		err := filepath.WalkDir(f, func(name string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				return err
			}
			if info, err := d.Info(); err != nil || info.Mode()&0o111 == 0 {
				return err
			}
			if ok, err := isProgram(name); err != nil || !ok {
				return err
			}
			real, err := filepath.EvalSymlinks(name)
			out = append(out, real)
			return err
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// isProgram reports whether the kernel could run a file, by how it begins. The
// runner's libraries are marked as executable too.
func isProgram(name string) (bool, error) {
	f, err := os.Open(name)
	if err != nil {
		return false, err
	}
	defer f.Close()
	start := make([]byte, 4)
	n, err := io.ReadFull(f, start)
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		err = nil
	}
	return strings.HasPrefix(string(start[:n]), "#!") || string(start[:n]) == "\x7fELF", err
}
