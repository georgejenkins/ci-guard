// Package fetch installs programs from archives with a known SHA-256.
package fetch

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
	"time"
)

const maxArchive = 300 << 20

// ErrChecksum means that an archive isn't the expected one.
var ErrChecksum = errors.New("SHA-256 doesn't match the pinned value")

// Archive downloads a .tar.gz file, checks its SHA-256, and extracts files into
// dir, which it creates. Nothing is extracted unless the checksum matches.
//
// place says where a file goes and with which permissions, or returns an empty
// path to leave it out. Names in the archive start with a slash and have no
// "..".
func Archive(ctx context.Context, client *http.Client, url, sum, dir string, place func(name string) (string, os.FileMode)) error {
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
		if attempt == 3 || errors.Is(err, ErrChecksum) || ctx.Err() != nil {
			return err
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
	return extract(tmp, place)
}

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
		return fmt.Errorf("%w: got %s", ErrChecksum, got)
	}
	return nil
}

func extract(r io.Reader, place func(name string) (string, os.FileMode)) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	for tr := tar.NewReader(gz); ; {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		dst, mode := place(path.Clean("/" + hdr.Name))
		if dst == "" {
			continue
		}
		if err := writeFile(dst, tr, mode); err != nil {
			return err
		}
	}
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
