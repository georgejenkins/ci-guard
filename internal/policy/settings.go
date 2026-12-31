package policy

import (
	"slices"
	"time"

	"go.yaml.in/yaml/v3"
)

// SettingsFile is the name of the file that holds Settings, beside the central
// policies.
const SettingsFile = "settings.yml"

// Settings apply to every job.
type Settings struct {
	// Blocklist has hosts that no job may reach, whatever its policy or mode.
	Blocklist []string
	// EnforceUnlistedFrom is when jobs that no central policy matches change
	// from monitor to enforce mode. It is zero if they never do.
	EnforceUnlistedFrom time.Time
	// These are as in a policy, for every job.
	Credentials    []Credential
	RiskySettings  RiskySettings
	ExpectedAlerts []ExpectedAlert
}

// Apply adds what holds for every job to a policy.
func (s *Settings) Apply(e *Effective) {
	e.Blocklist = s.Blocklist
	e.Credentials = slices.Concat(s.Credentials, e.Credentials)
	e.RiskySettings = s.RiskySettings.with(&e.RiskySettings)
	e.ExpectedAlerts = slices.Concat(s.ExpectedAlerts, e.ExpectedAlerts)
}

// ParseSettings reads and validates a settings file, like Parse.
func ParseSettings(data []byte) (*Settings, []Problem) {
	return parseSettings(&parser{kind: Central, known: &builtIn().RiskySettings}, data)
}

func parseSettings(p *parser, data []byte) (*Settings, []Problem) {
	s := new(Settings)
	if root := p.document(data); root != nil {
		p.settings(root, s)
	}
	return checked(p, s)
}

func (p *parser) settings(root *yaml.Node, s *Settings) {
	fields, ok := p.mapping(root, "the settings", "version", "blocklist", "enforce_unlisted_from", "credentials", "risky_settings", "expected_alerts")
	if !ok {
		return
	}
	p.version(root, fields["version"])
	if n := fields["blocklist"]; n != nil {
		hosts, items, _ := p.strList(n, "blocklist")
		for i, h := range hosts {
			if err := checkHost(h); err != nil {
				p.errorf(items[i], "%s: %v", h, err)
			} else if slices.ContainsFunc(RequiredHosts, func(r string) bool { return hostCovers(h, r) }) {
				p.errorf(items[i], "%s: GitHub's runner needs this host, so blocking it would stop every job", h)
			}
		}
		s.Blocklist = hosts
	}
	if n := fields["enforce_unlisted_from"]; n != nil {
		t, err := time.Parse(time.DateOnly, n.Value)
		if n.Kind != yaml.ScalarNode || err != nil {
			p.errorf(n, "enforce_unlisted_from must be a date, such as 2027-03-31")
		}
		s.EnforceUnlistedFrom = t
	}
	if n := fields["credentials"]; n != nil {
		setList(&s.Credentials, p.credentials(n))
	}
	if n := fields["risky_settings"]; n != nil {
		if r := p.riskySettings(n); r != nil {
			s.RiskySettings = *r
		}
	}
	if n := fields["expected_alerts"]; n != nil {
		setList(&s.ExpectedAlerts, p.expectedAlerts(n))
	}
}

// Unlisted returns the policy for a job that no central policy matches, and
// the reason to show for it.
func (s *Settings) Unlisted(now time.Time) (e Effective, reason string) {
	e = StrictDefault()
	switch from := s.EnforceUnlistedFrom; {
	case from.IsZero():
		e.Mode = ModeMonitor
		return e, "It is in monitor mode, because no date is set for enforcing it."
	case now.Before(from):
		e.Mode = ModeMonitor
		return e, "It will be enforced from " + from.Format(time.DateOnly) + "."
	}
	return e, ""
}
