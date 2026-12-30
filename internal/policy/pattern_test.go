package policy

import "testing"

func TestHostMatches(t *testing.T) {
	tests := []struct {
		pattern, host string
		want          bool
	}{
		{"example.com", "example.com", true},
		{"example.com", "EXAMPLE.com.", true},
		{"example.com", "a.example.com", false},
		{"example.com", "badexample.com", false},
		{"*.example.com", "a.example.com", true},
		{"*.example.com", "a.b.example.com", true},
		{"*.example.com", "example.com", false},
		{"*.example.com", ".example.com", false},
		{"*.example.com", "badexample.com", false},
		{"*.example.com", "example.com.evil.net", false},
	}
	for _, tt := range tests {
		if got := HostMatches(tt.pattern, tt.host); got != tt.want {
			t.Errorf("HostMatches(%q, %q) = %v", tt.pattern, tt.host, got)
		}
	}
}

func TestPathMatches(t *testing.T) {
	tests := []struct {
		pattern, path string
		want          bool
	}{
		{"/a", "/a", true},
		{"/a", "/a/", false},
		{"/a/*", "/a/b/c", true},
		{"/a/*", "/a/", true},
		{"/a/*", "/a", false},
		{"/a*", "/ab", true},
		{"/repos/example-org/*", "/repos/example-org-evil/x", false},
	}
	for _, tt := range tests {
		if got := PathMatches(tt.pattern, tt.path); got != tt.want {
			t.Errorf("PathMatches(%q, %q) = %v", tt.pattern, tt.path, got)
		}
	}
}

// Merging relies on any two host patterns being either disjoint or nested.
func TestHostPatternsNestOrAreDisjoint(t *testing.T) {
	patterns := []string{"example.com", "a.example.com", "*.example.com", "*.a.example.com", "*.b.example.com", "b.a.example.com", "example.org"}
	names := []string{"example.com", "a.example.com", "b.example.com", "b.a.example.com", "c.b.a.example.com", "x.b.example.com", "example.org", "badexample.com"}
	for _, a := range patterns {
		if err := checkHost(a); err != nil {
			t.Fatalf("%s: %v", a, err)
		}
		for _, b := range patterns {
			nested := hostCovers(a, b) || hostCovers(b, a)
			for _, n := range names {
				inA, inB := HostMatches(a, n), HostMatches(b, n)
				if inA && inB && !nested {
					t.Errorf("%s and %s both match %s but aren't nested", a, b, n)
				}
				if hostCovers(a, b) && inB && !inA {
					t.Errorf("%s should cover %s, but not for %s", a, b, n)
				}
			}
		}
	}
}
