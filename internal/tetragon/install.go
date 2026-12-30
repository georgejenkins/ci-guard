package tetragon

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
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

const maxArchive = 300 << 20

// Install downloads the pinned Tetragon, checks its SHA-256, and extracts what
// the agent needs into dir. Nothing is extracted unless the checksum matches.
func Install(ctx context.Context, goarch, dir string) error {
	rel, ok := releases[goarch]
	if !ok {
		return fmt.Errorf("no pinned Tetragon release for %s", goarch)
	}
	url := fmt.Sprintf("https://github.com/cilium/tetragon/releases/download/%s/tetragon-%s-%s.tar.gz", Version, Version, rel.arch)
	return install(ctx, http.DefaultClient, url, rel.sha256, dir)
}

func install(ctx context.Context, client *http.Client, url, sum, dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "download-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()

	for attempt := 1; ; attempt++ {
		if err = download(ctx, client, url, sum, tmp); err == nil {
			break
		}
		if attempt == 3 || errors.Is(err, errChecksum) || ctx.Err() != nil {
			return fmt.Errorf("downloading Tetragon: %w", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(attempt) * time.Second):
		}
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	return extract(tmp, dir)
}

var errChecksum = errors.New("SHA-256 doesn't match the pinned value")

func download(ctx context.Context, client *http.Client, url, sum string, f *os.File) error {
	if err := f.Truncate(0); err != nil {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("server returned %s", res.Status)
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(res.Body, maxArchive+1))
	if err != nil {
		return err
	}
	if n > maxArchive {
		return errors.New("archive is larger than expected")
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != sum {
		return fmt.Errorf("%w: got %s", errChecksum, got)
	}
	return nil
}

// extract copies the Tetragon program and its BPF objects out of the archive.
func extract(r io.Reader, dir string) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(dir, "bpf"), 0o755); err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	found := false
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		name := path.Clean("/" + hdr.Name)
		var dst string
		mode := os.FileMode(0o644)
		switch {
		case strings.HasSuffix(name, "/usr/local/bin/tetragon"):
			dst, mode, found = filepath.Join(dir, "tetragon"), 0o755, true
		case strings.HasSuffix(path.Dir(name), "/usr/local/lib/tetragon/bpf") && strings.HasSuffix(name, ".o"):
			// Only the last part of the name is used, so an entry can't leave dir.
			dst = filepath.Join(dir, "bpf", path.Base(name))
		default:
			continue
		}
		if err := writeFile(dst, tr, mode); err != nil {
			return err
		}
	}
	if !found {
		return errors.New("the archive has no tetragon program")
	}
	return nil
}

func writeFile(name string, r io.Reader, mode os.FileMode) error {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, r); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
