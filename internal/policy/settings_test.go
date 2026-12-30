package policy

import (
	"strings"
	"testing"
	"time"
)

func TestParseSettings(t *testing.T) {
	s, problems := ParseSettings([]byte("version: 1\nblocklist: [evil.example, \"*.evil.example\"]\nenforce_unlisted_from: 2027-03-31\n"))
	if s == nil || len(problems) != 0 || len(s.Blocklist) != 2 || s.EnforceUnlistedFrom.Format(time.DateOnly) != "2027-03-31" {
		t.Fatalf("got %+v %v", s, problems)
	}
	if s, _ := ParseSettings([]byte("version: 1\n")); s == nil || !s.EnforceUnlistedFrom.IsZero() {
		t.Errorf("only a version: %+v", s)
	}
	for text, want := range map[string]string{
		"":                                "file is empty",
		"blocklist: []":                   "version is missing",
		"version: 1\nblock: []":           "unknown field",
		"version: 1\nblocklist: evil.com": "must be a list",
		"version: 1\nblocklist: [\"*\"]":  "wildcard",
		"version: 1\nblocklist: [\"*.githubusercontent.com\"]":    "would stop every job",
		"version: 1\nblocklist: [github.com]":                     "would stop every job",
		"version: 1\nenforce_unlisted_from: 31/03/2027":           "must be a date",
		"version: 1\nenforce_unlisted_from: true":                 "must be a date",
		"version: 1\nenforce_unlisted_from: 2027-03-31T00:00:00Z": "must be a date",
	} {
		s, problems := ParseSettings([]byte(text))
		if s != nil || len(problems) == 0 || !strings.Contains(problems[0].Message, want) {
			t.Errorf("%q: got %+v %v", text, s, problems)
		}
	}
}

func TestUnlisted(t *testing.T) {
	from := time.Date(2027, 3, 31, 0, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		from, now time.Time
		mode      Mode
		reason    string
	}{
		{time.Time{}, from, ModeMonitor, "no date is set"},
		{from, from.Add(-time.Second), ModeMonitor, "from 2027-03-31"},
		{from, from, ModeEnforce, ""},
	} {
		e, reason := (&Settings{EnforceUnlistedFrom: tt.from}).Unlisted(tt.now)
		if e.Mode != tt.mode || !strings.Contains(reason, tt.reason) || e.Docker != DockerBuild {
			t.Errorf("%v at %v: got %v %q", tt.from, tt.now, e.Mode, reason)
		}
	}
}
