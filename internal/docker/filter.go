// Package docker limits what a job can do with the VM's Docker daemon, which
// runs as root.
package docker

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// allowed are the requests that a job may make if it can only build images. A
// name in braces stands for a part of a path, and the name of an image can have
// several.
var allowed = compile(
	"GET /_ping", "HEAD /_ping", "GET /version", "GET /info", "GET /events", "GET /system/df", "POST /auth",
	"GET /images/json", "GET /images/search", "GET /images/get", "GET /images/{image}/json", "GET /images/{image}/history",
	"GET /images/{image}/get", "GET /images/{image}/attestations", "POST /images/create", "POST /images/load", "POST /images/prune",
	"POST /images/{image}/push", "POST /images/{image}/tag", "DELETE /images/{image}", "GET /distribution/{image}/json",
	"POST /build/prune",
	// Without containers there is nothing in these, but docker ps should work.
	"GET /containers/json", "GET /networks", "GET /volumes",
)

type rule struct {
	method string
	path   *regexp.Regexp
}

func compile(list ...string) (rules []rule) {
	for _, s := range list {
		method, path, _ := strings.Cut(s, " ")
		path = strings.ReplaceAll(regexp.QuoteMeta(path), `\{image\}`, `[\w.:@/-]+`)
		rules = append(rules, rule{method, regexp.MustCompile(`^(?:/v[0-9]+\.[0-9]+)?` + path + `$`)})
	}
	return rules
}

// permits reports whether a job may make a request.
func permits(r *http.Request) bool {
	// An upgrade would leave HTTP, where nothing is checked. Docker also reads
	// settings from a form in the body.
	if r.Header.Get("Upgrade") != "" || strings.Contains(strings.ToLower(strings.Join(r.Header["Content-Type"], " ")), "form") {
		return false
	}
	// The daemon would fetch an import's address as root, which can reach
	// services of the VM's cloud that the job can't.
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || slices.ContainsFunc(q["fromSrc"], func(s string) bool { return s != "" && s != "-" }) {
		return false
	}
	return permitsPath(r.Method, r.URL)
}

func permitsPath(method string, u *url.URL) bool {
	// Docker must not read the path in another way than this does.
	if u.Host != "" || u.Opaque != "" || u.RawPath != "" {
		return false
	}
	for part := range strings.SplitSeq(strings.TrimPrefix(u.Path, "/"), "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	for _, r := range allowed {
		if r.method == method && r.path.MatchString(u.Path) {
			return true
		}
	}
	return false
}

// refusal explains why a request was refused, and what to do instead.
func refusal(path string) string {
	switch {
	// docker buildx names its containers this way.
	case strings.Contains(path, "buildx_buildkit_"), regexp.MustCompile(`^(/v[0-9.]+)?/(build|session|grpc)$`).MatchString(path):
		return "ci-guard: this job's policy only allows image builds without root. Use docker build or docker buildx build with the builder in BUILDX_BUILDER, and remove docker/setup-buildx-action."
	case regexp.MustCompile(`^(/v[0-9.]+)?/(containers|exec)/`).MatchString(path):
		return "ci-guard: this job's policy doesn't allow containers. It can only build, pull and push images."
	}
	return "ci-guard: this job's policy doesn't allow this Docker request. It can only build, pull and push images."
}

// Serve passes on the requests that a job may make to the daemon at socket.
// blocked is called for each of the others.
func Serve(ctx context.Context, l net.Listener, socket string, blocked func(method, path string)) error {
	proxy := &httputil.ReverseProxy{
		Rewrite: func(p *httputil.ProxyRequest) {
			p.Out.URL.Scheme, p.Out.URL.Host, p.Out.Host = "http", "docker", p.In.Host
			p.Out.URL.RawQuery = p.In.URL.RawQuery
		},
		Transport: &http.Transport{
			DisableCompression: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return new(net.Dialer).DialContext(ctx, "unix", socket)
			},
		},
		FlushInterval: -1,
		ErrorLog:      log.New(io.Discard, "", 0),
	}
	srv := &http.Server{
		ErrorLog: log.New(io.Discard, "", 0),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if permits(r) {
				proxy.ServeHTTP(w, r)
				return
			}
			blocked(r.Method, r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			json.NewEncoder(w).Encode(map[string]string{"message": refusal(r.URL.Path)})
		}),
	}
	defer context.AfterFunc(ctx, func() { srv.Close() })()
	if err := srv.Serve(l); ctx.Err() == nil {
		return err
	}
	return nil
}
