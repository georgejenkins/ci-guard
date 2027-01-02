package main

import (
	"strings"
	"testing"
	"time"
)

func TestParseArgs(t *testing.T) {
	const base = "--audience https://ci.example.com --owner-id 77 --data /data "
	const app = "--app-id 1 --app-key-file key.pem "
	for args, want := range map[string]string{
		base + app + "--policy-repo example-org/policies/ci":                                                  "",
		base + app + "--policy-dir policies":                                                                  "",
		base + "--owner-id 78 --no-app --policy-dir policies --refresh 10s":                                   "",
		base + app + "--policy-dir p --identify-workflow example-org/ci-guard/.github/workflows/identify.yml": "",
		"": "are needed",
		"--audience https://ci.example.com --data /data " + app + "--policy-dir p": "--owner-id",
		base + app: "either --policy-repo or --policy-dir",
		base + app + "--policy-dir p --policy-repo o/r": "either --policy-repo or --policy-dir",
		base + "--policy-dir p":                         "--app-id and --app-key-file",
		base + "--app-id 1 --policy-dir p":              "--app-id and --app-key-file",
		base + "--no-app --policy-repo o/r":             "--no-app can't be used",
		base + app + "--no-app --policy-dir p":          "--no-app can't be used",
		base + "--no-app --policy-dir p --identify-workflow o/r/.github/workflows/identify.yml": "--no-app can't be used",
		base + app + "--policy-dir p --identify-workflow identify.yml":                          "must look like",
		base + app + "--policy-dir p --identify-workflow o/r/.github/workflows/i.yml@main":      "must look like",
		base + app + "--policy-dir p --refresh 1s":                                              "at least 10s",
		base + app + "--policy-dir p extra":                                                     "unexpected argument",
		base + app + "--policy-dir p --allow-everything":                                        "not defined",
	} {
		c, err := parseArgs(strings.Fields(args))
		switch {
		case want == "" && err != nil:
			t.Errorf("%s: %v", args, err)
		case want == "" && (c.audience != "https://ci.example.com" || c.owners[0] != "77" || c.listen != ":8080"):
			t.Errorf("%s: %+v", args, c)
		case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
			t.Errorf("%s: got %v, want %q", args, err, want)
		}
	}
	c, err := parseArgs(strings.Fields(base + app + "--policy-dir p"))
	if err != nil || c.refresh != time.Minute || c.issuer != "https://token.actions.githubusercontent.com" {
		t.Errorf("defaults: %+v, %v", c, err)
	}
}
