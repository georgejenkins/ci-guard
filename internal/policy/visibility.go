package policy

import (
	"encoding/json"
	"fmt"
	"strings"

	"go.yaml.in/yaml/v3"
)

// TLSVisibility says which encrypted requests are read in monitor mode. Enforce
// mode reads those to hosts under https, whatever this says.
type TLSVisibility int

const (
	// VisibilityOff leaves everything encrypted, so only hosts are known.
	VisibilityOff TLSVisibility = iota
	// VisibilityListed reads requests to the hosts under https.
	VisibilityListed
	// VisibilityAll reads them for all hosts, except those under dns and those
	// that the GitHub runner needs.
	VisibilityAll
)

func (v TLSVisibility) String() string { return [...]string{"off", "on", "all hosts"}[v] }

// yaml returns the value as a policy file has it.
func (v TLSVisibility) yaml() string { return [...]string{"false", "true", "all"}[v] }

// MarshalJSON writes true and false where it can, because earlier releases know
// nothing else.
func (v TLSVisibility) MarshalJSON() ([]byte, error) {
	if v == VisibilityAll {
		return []byte(`"all"`), nil
	}
	return []byte(v.yaml()), nil
}

func (v *TLSVisibility) UnmarshalJSON(data []byte) error {
	var value any
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	switch value {
	case false, nil:
		*v = VisibilityOff
	case true:
		*v = VisibilityListed
	case "all":
		*v = VisibilityAll
	default:
		return fmt.Errorf("unknown tls_visibility %s", data)
	}
	return nil
}

func (p *parser) visibility(n *yaml.Node) *TLSVisibility {
	v := VisibilityOff
	switch {
	case n.Kind == yaml.ScalarNode && n.Value == "all":
		v = VisibilityAll
	case n.Kind != yaml.ScalarNode || n.Tag != "!!bool":
		p.errorf(n, "tls_visibility must be true, false or all")
		return nil
	case strings.EqualFold(n.Value, "true"):
		v = VisibilityListed
	}
	return &v
}

// Reads reports whether requests to a host are read in monitor mode. Hosts that
// enforce mode would never decrypt stay encrypted.
func (e *Effective) Reads(host string) bool {
	if e.Mode == ModeEnforce || e.TLSVisibility == VisibilityOff {
		return false
	}
	switch e.Access(host) {
	case Open:
		return false
	case Limited:
		return true
	}
	return e.TLSVisibility == VisibilityAll && !e.Blocks(host)
}
