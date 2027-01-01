package policy

import (
	"encoding/json"
	"testing"
)

func TestReads(t *testing.T) {
	const hosts = "dns: [db.example.com, \"*.in.example\"]\nhttps: [{host: registry.npmjs.org}, {host: api.example.com, methods: [GET]}]\n"
	for _, tt := range []struct {
		name, text  string
		listed, all bool
	}{
		{"off", "mode: monitor\n", false, false},
		{"listed", "mode: monitor\ntls_visibility: true\n", true, false},
		{"all", "mode: monitor\ntls_visibility: all\n", true, true},
		{"enforce", "mode: enforce\ntls_visibility: all\n", false, false},
	} {
		e := central(t, tt.text+hosts)
		e.Blocklist, e.RunnerHosts = []string{"evil.example"}, []string{"productionresultssa0.blob.core.windows.net"}
		for host, want := range map[string]bool{
			"registry.npmjs.org": tt.listed, "api.example.com": tt.listed, "github.com": tt.listed, "api.github.com": tt.listed,
			"other.example": tt.all, "codeload.github.com.other.example": tt.all,
			// Enforce mode never decrypts these.
			"db.example.com": false, "a.in.example": false, "evil.example": false,
			"codeload.github.com": false, "results-receiver.actions.githubusercontent.com": false, "productionresultssa0.blob.core.windows.net": false,
		} {
			if got := e.Reads(host); got != want {
				t.Errorf("%s: %s: got %v, want %v", tt.name, host, got, want)
			}
		}
	}
}

func TestMergeVisibility(t *testing.T) {
	for _, tt := range []struct {
		central, local string
		want           TLSVisibility
		refused        bool
	}{
		{"", "", VisibilityOff, false},
		{"", "tls_visibility: true", VisibilityListed, false},
		{"tls_visibility: true", "tls_visibility: all", VisibilityAll, false},
		{"tls_visibility: all", "", VisibilityAll, false},
		{"tls_visibility: all", "tls_visibility: true", VisibilityAll, true},
		{"tls_visibility: true", "tls_visibility: false", VisibilityListed, true},
	} {
		e, notApplied := Merge(central(t, tt.central), local(t, tt.local))
		if e.TLSVisibility != tt.want || (len(notApplied) > 0) != tt.refused {
			t.Errorf("%q and %q: got %v, %q", tt.central, tt.local, e.TLSVisibility, notApplied)
		}
	}
}

func TestVisibilityJSON(t *testing.T) {
	for v, want := range map[TLSVisibility]string{VisibilityOff: "false", VisibilityListed: "true", VisibilityAll: `"all"`} {
		data, err := json.Marshal(v)
		got := VisibilityAll - v
		if err != nil || string(data) != want || json.Unmarshal(data, &got) != nil || got != v {
			t.Errorf("%v: got %s, %v, %v", v, data, got, err)
		}
	}
	var v TLSVisibility
	if err := json.Unmarshal([]byte(`"some"`), &v); err == nil {
		t.Error("an unknown value was accepted")
	}
}
