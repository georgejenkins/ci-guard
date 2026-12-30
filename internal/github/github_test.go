package github

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestStorage(t *testing.T) {
	var answer string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/meta" || r.Header.Get("Authorization") != "Bearer t" {
			t.Errorf("got %s with %q", r.URL, r.Header.Get("Authorization"))
		}
		io.WriteString(w, answer)
	}))
	defer srv.Close()
	c := &Client{API: srv.URL, HTTP: srv.Client()}
	for in, want := range map[string]string{
		`{"domains": {"actions_inbound": {
			"full_domains": ["productionresultssa1.blob.core.windows.net", "ProductionResultsSA0.blob.core.windows.net", "github.com", "a.b.blob.core.windows.net", "blob.core.windows.net", ".blob.core.windows.net"],
			"wildcard_domains": ["*.blob.core.windows.net", "*.actions.githubusercontent.com"]}}}`: "productionresultssa0.blob.core.windows.net productionresultssa1.blob.core.windows.net",
		`{"domains": {"actions": ["*.blob.core.windows.net", "productionresultssa0.blob.core.windows.net", "x.blob.core.windows.net.evil.example"]}}`: "productionresultssa0.blob.core.windows.net",
		`{"domains": {"actions": ["*.blob.core.windows.net"]}}`: "",
		`{}`:   "",
		`nope`: "",
	} {
		answer = in
		got, err := c.Storage(t.Context(), "t")
		if !slices.Equal(got, strings.Fields(want)) || (err != nil) != (want == "") {
			t.Errorf("%s: got %q, %v", in, got, err)
		}
	}
}
