package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	dir := t.TempDir()
	write := func(name, data string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := write("good.yml", "version: 1\n")
	bad := write("bad.yml", "version: 1\nmode: x\n")
	empty := write("empty.yml", "")
	central := write("central.yml", "version: 1\nmatch: { repository_id: \"1\" }\n")

	tests := []struct {
		name string
		args []string
		code int
		want string
	}{
		{"valid", []string{"validate", good}, 0, "good.yml: valid local policy"},
		{"invalid", []string{"validate", bad}, 1, "bad.yml:2:7: error: mode must be one of"},
		{"problem without a line", []string{"validate", empty}, 1, "empty.yml: error: file is empty"},
		{"one of two invalid", []string{"validate", good, bad}, 1, "good.yml: valid"},
		{"central", []string{"validate", "--central", central}, 0, "valid central policy"},
		{"central file checked as local", []string{"validate", central}, 1, "match is only allowed"},
		{"missing file", []string{"validate", filepath.Join(dir, "none.yml")}, 2, "no such file"},
		{"unknown command", []string{"apply"}, 2, "unknown command"},
		{"no command", nil, 2, "Usage"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			if code := run(tt.args, &out, &out); code != tt.code {
				t.Errorf("exit code %d, want %d", code, tt.code)
			}
			if !strings.Contains(out.String(), tt.want) {
				t.Errorf("got %q, want it to contain %q", out.String(), tt.want)
			}
		})
	}
}
