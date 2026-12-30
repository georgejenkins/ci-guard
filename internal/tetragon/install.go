package tetragon

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/georgejenkins/musical-spork/internal/fetch"
)

// Version is the pinned Tetragon release.
const Version = "v1.8.0"

// release is the archive for one processor type.
type release struct {
	arch   string
	sha256 string
}

// releases lists only archives that have been downloaded and checked.
var releases = map[string]release{
	"amd64": {"amd64", "e88691c5f05a2a61aba58974a080603050b924c7f13ecc06f3d05172feb05f59"},
}

// Supported reports whether there is a pinned Tetragon for this processor.
func Supported(goarch string) bool {
	_, ok := releases[goarch]
	return ok
}

// Install downloads the pinned Tetragon, checks its SHA-256, and extracts what
// the agent needs into dir.
func Install(ctx context.Context, goarch, dir string) error {
	rel, ok := releases[goarch]
	if !ok {
		return fmt.Errorf("no pinned Tetragon release for %s", goarch)
	}
	url := fmt.Sprintf("https://github.com/cilium/tetragon/releases/download/%s/tetragon-%s-%s.tar.gz", Version, Version, rel.arch)
	return install(ctx, http.DefaultClient, url, rel.sha256, dir)
}

func install(ctx context.Context, client *http.Client, url, sum, dir string) error {
	if err := os.MkdirAll(filepath.Join(dir, "bpf"), 0o755); err != nil {
		return err
	}
	found := false
	err := fetch.Archive(ctx, client, url, sum, dir, func(name string) (string, os.FileMode) {
		switch {
		case strings.HasSuffix(name, "/usr/local/bin/tetragon"):
			found = true
			return filepath.Join(dir, "tetragon"), 0o755
		case strings.HasSuffix(path.Dir(name), "/usr/local/lib/tetragon/bpf") && strings.HasSuffix(name, ".o"):
			// Only the last part of the name is used, so an entry can't leave dir.
			return filepath.Join(dir, "bpf", path.Base(name)), 0o644
		}
		return "", 0
	})
	if err != nil {
		return fmt.Errorf("downloading Tetragon: %w", err)
	}
	if !found {
		return errors.New("the archive has no tetragon program")
	}
	return nil
}
