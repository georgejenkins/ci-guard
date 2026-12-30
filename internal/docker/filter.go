// Package docker limits what a job can do with the VM's Docker daemon, which
// runs as root.
package docker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
)

// imageRules are what a job may do if it can only build images. A name in
// braces stands for a part of a path, and the name of an image can have several
// parts.
var imageRules = compile(map[string]check{
	"GET /_ping": nil, "HEAD /_ping": nil, "GET /version": nil, "GET /info": nil, "GET /events": nil, "GET /system/df": nil, "POST /auth": nil,
	"GET /images/json": nil, "GET /images/search": nil, "GET /images/get": nil, "GET /images/{image}/json": nil, "GET /images/{image}/history": nil,
	"GET /images/{image}/get": nil, "GET /images/{image}/attestations": nil, "POST /images/create": checkImport, "POST /images/load": nil, "POST /images/prune": nil,
	"POST /images/{image}/push": nil, "POST /images/{image}/tag": nil, "DELETE /images/{image}": nil, "GET /distribution/{image}/json": nil,
	"POST /build/prune": nil,
	// Without containers there is nothing in these, but docker ps should work.
	"GET /containers/json": nil, "GET /networks": nil, "GET /volumes": nil,
})

// containerRules are what a job may also do if it can run containers.
var containerRules = compile(map[string]check{
	"POST /containers/create": func(f *Filter, r *http.Request) error { return rewrite(r, f.create) },
	"POST /containers/{id}/update": func(_ *Filter, r *http.Request) error {
		return rewrite(r, func(u *container.UpdateConfig) error {
			return refuseField(difference(u.Resources, safeResources(u.Resources)))
		})
	},
	"POST /containers/{id}/exec": func(_ *Filter, r *http.Request) error {
		return rewrite(r, func(e *container.ExecCreateRequest) error {
			if e.Privileged {
				return refuseField("Privileged")
			}
			return nil
		})
	},
	"POST /exec/{id}/start": nil, "POST /exec/{id}/resize": nil, "GET /exec/{id}/json": nil,
	"POST /containers/{id}/start": checkStart, "POST /containers/{id}/attach": nil,
	"POST /containers/{id}/stop": nil, "POST /containers/{id}/kill": nil, "POST /containers/{id}/restart": nil, "POST /containers/{id}/pause": nil,
	"POST /containers/{id}/unpause": nil, "POST /containers/{id}/wait": nil, "POST /containers/{id}/resize": nil, "POST /containers/{id}/rename": nil,
	"GET /containers/{id}/json": nil, "GET /containers/{id}/logs": nil, "GET /containers/{id}/top": nil, "GET /containers/{id}/stats": nil,
	"GET /containers/{id}/changes": nil, "GET /containers/{id}/export": nil, "GET /containers/{id}/archive": nil, "HEAD /containers/{id}/archive": nil,
	"PUT /containers/{id}/archive": nil, "DELETE /containers/{id}": nil, "POST /containers/prune": nil, "POST /commit": nil,
	"POST /networks/create": func(_ *Filter, r *http.Request) error { return rewrite(r, checkCreateNetwork) },
	"POST /networks/{id}/connect": func(f *Filter, r *http.Request) error {
		return rewrite(r, func(c *network.ConnectRequest) error { return checkEndpoint(c.EndpointConfig) })
	},
	"POST /networks/{id}/disconnect": nil, "GET /networks/{id}": nil, "DELETE /networks/{id}": nil, "POST /networks/prune": nil,
	"POST /volumes/create": func(_ *Filter, r *http.Request) error { return rewrite(r, checkVolume) },
	"GET /volumes/{id}":    nil, "DELETE /volumes/{id}": nil, "POST /volumes/prune": nil,
})

// streams are requests that turn into a connection to a container.
var streams = regexp.MustCompile(`^(?:/v[0-9]+\.[0-9]+)?/(?:containers/[\w.-]+/attach|exec/[\w.-]+/start)$`)

// check looks at a request further, and can change it. nil allows it as it is.
type check func(*Filter, *http.Request) error

type rule struct {
	method string
	path   *regexp.Regexp
	check  check
}

func compile(list map[string]check) (rules []rule) {
	for s, c := range list {
		method, path, _ := strings.Cut(s, " ")
		path = strings.NewReplacer(`\{image\}`, `[\w.:@/-]+`, `\{id\}`, `[\w.-]+`).Replace(regexp.QuoteMeta(path))
		rules = append(rules, rule{method, regexp.MustCompile(`^(?:/v[0-9]+\.[0-9]+)?` + path + `$`), c})
	}
	return rules
}

// Filter passes on the requests that a job may make to Docker.
type Filter struct {
	// Socket leads to the daemon.
	Socket string
	// Containers allows containers within limits, and Everything all requests.
	Containers, Everything bool
	// Env are variables for every container, and Certificates the VM's folder
	// that they lead to. It is mounted at CertificatesDir. A variable that has
	// the job's own value, as in HostEnv, is replaced.
	Env, HostEnv map[string]string
	Certificates string
	// Pin checks what a container mounts from the VM. See Pins.
	Pin func(path string, readOnly, create bool) (pinned string, nowReadOnly bool, err error)
	// Blocked is called for each request that is refused.
	Blocked func(method, path string, reason error)

	proxy *httputil.ReverseProxy
}

// CertificatesDir is where containers find the certificates that they accept.
const CertificatesDir = "/etc/ci-guard"

// errNotAllowed stands for a request that no rule matches.
var errNotAllowed = errors.New("no rule allows it")

// permit returns why a job may not make a request. It can change the request.
func (f *Filter) permit(r *http.Request) error {
	// Docker must not read the path in another way than this does.
	if r.URL.Host != "" || r.URL.Opaque != "" || r.URL.RawPath != "" {
		return errNotAllowed
	}
	for part := range strings.SplitSeq(strings.TrimPrefix(r.URL.Path, "/"), "/") {
		if part == "" || part == "." || part == ".." {
			return errNotAllowed
		}
	}
	// Docker also reads settings from a form in the body.
	if strings.Contains(strings.ToLower(strings.Join(r.Header["Content-Type"], " ")), "form") {
		return errNotAllowed
	}
	rules := imageRules
	if f.Containers {
		rules = slices.Concat(rules, containerRules)
	}
	for _, rule := range rules {
		if rule.method != r.Method || !rule.path.MatchString(r.URL.Path) {
			continue
		}
		// An upgrade leaves HTTP, where nothing is checked.
		if r.Header.Get("Upgrade") != "" && !(f.Containers && streams.MatchString(r.URL.Path)) {
			return errNotAllowed
		}
		if rule.check != nil {
			return rule.check(f, r)
		}
		return nil
	}
	return errNotAllowed
}

// checkImport refuses imports from an address. The daemon would fetch it as
// root, which can reach services of the VM's cloud that the job can't.
func checkImport(_ *Filter, r *http.Request) error {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || slices.ContainsFunc(q["fromSrc"], func(s string) bool { return s != "" && s != "-" }) {
		return refusef("images can't be imported from an address. Download the file first")
	}
	return nil
}

func checkStart(_ *Filter, r *http.Request) error {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || q.Has("checkpoint") || q.Has("checkpoint-dir") {
		return refusef("containers can't be started from a checkpoint")
	}
	setBody(r, nil) // settings can only be given when a container is created
	return nil
}

func setBody(r *http.Request, data []byte) {
	r.Body, r.ContentLength, r.TransferEncoding = io.NopCloser(bytes.NewReader(data)), int64(len(data)), nil
	if data == nil {
		r.Body = http.NoBody
	}
}

// rewrite replaces a request's body with what f checked.
func rewrite[T any](r *http.Request, f func(*T) error) error {
	v, err := decode[T](r.Body)
	if err != nil {
		return err
	}
	if err := f(v); err != nil {
		return err
	}
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	setBody(r, data)
	return nil
}

func (f *Filter) create(c *container.CreateRequest) error {
	w := &rewriter{pin: f.Pin, bridge: f.isBridge}
	if err := w.create(c); err != nil {
		return err
	}
	f.addCertificates(c)
	return nil
}

// CheckContainer returns what is wrong with a container that was created
// without this filter. Its networks aren't checked.
func (f *Filter) CheckContainer(h container.HostConfig) error {
	// Docker lists its defaults here.
	for _, l := range []struct {
		list *[]string
		need []string
	}{
		{&h.MaskedPaths, []string{"/proc/kcore", "/proc/keys", "/proc/timer_list", "/sys/firmware"}},
		{&h.ReadonlyPaths, []string{"/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger"}},
	} {
		if !slices.ContainsFunc(l.need, func(p string) bool { return !slices.Contains(*l.list, p) }) {
			*l.list = nil
		}
	}
	w := &rewriter{pin: f.Pin, bridge: f.isBridge}
	return w.create(&container.CreateRequest{HostConfig: &h})
}

// isBridge asks Docker about a network. One that doesn't exist is left to
// Docker's own error.
func (f *Filter) isBridge(name string) (bool, error) {
	req, err := http.NewRequest(http.MethodGet, "http://docker/networks/"+url.PathEscape(name), nil)
	if err != nil {
		return false, err
	}
	res, err := (&http.Client{Transport: f.proxy.Transport, Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return false, err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotFound {
		return true, nil
	} else if res.StatusCode != http.StatusOK {
		return false, fmt.Errorf("Docker returned %s for the network %q", res.Status, name)
	}
	var n network.Inspect
	if err := json.NewDecoder(res.Body).Decode(&n); err != nil {
		return false, err
	}
	return n.Driver == "bridge" || n.Driver == "null", nil
}

// refusal explains why a request was refused, and what to do instead.
func refusal(path string, containers bool, reason error) string {
	var r refused
	if errors.As(reason, &r) {
		return "ci-guard: this job's policy doesn't allow this Docker request: " + strings.TrimSuffix(r.reason, ".") + "."
	}
	if !errors.Is(reason, errNotAllowed) {
		return "ci-guard: this Docker request can't be checked: " + reason.Error()
	}
	can := "It can only build, pull and push images."
	if containers {
		can = "It can run containers, and build, pull and push images."
	}
	switch {
	// docker buildx names its containers this way.
	case strings.Contains(path, "buildx_buildkit_"), regexp.MustCompile(`^(/v[0-9.]+)?/(build|session|grpc)$`).MatchString(path):
		return "ci-guard: this job's policy only allows image builds without root. Use docker build or docker buildx build with the builder in BUILDX_BUILDER, and remove docker/setup-buildx-action."
	case !containers && regexp.MustCompile(`^(/v[0-9.]+)?/(containers|exec)/`).MatchString(path):
		return "ci-guard: this job's policy doesn't allow containers. " + can
	}
	return "ci-guard: this job's policy doesn't allow this Docker request. " + can
}

// Prepare makes the filter ready for use.
func (f *Filter) Prepare() {
	f.proxy = &httputil.ReverseProxy{
		Rewrite: func(p *httputil.ProxyRequest) {
			p.Out.URL.Scheme, p.Out.URL.Host, p.Out.Host = "http", "docker", p.In.Host
			p.Out.URL.RawQuery = p.In.URL.RawQuery
		},
		Transport: &http.Transport{
			DisableCompression: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return new(net.Dialer).DialContext(ctx, "unix", f.Socket)
			},
		},
		FlushInterval: -1,
		ErrorLog:      log.New(io.Discard, "", 0),
	}
}

func (f *Filter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var err error
	if !f.Everything {
		err = f.permit(r)
	} else if containerCreate.MatchString(r.URL.Path) && r.Method == http.MethodPost {
		err = rewrite(r, func(c *container.CreateRequest) error { f.addCertificates(c); return nil })
	}
	if err == nil {
		f.proxy.ServeHTTP(w, r)
		return
	}
	f.Blocked(r.Method, r.URL.Path, err)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	json.NewEncoder(w).Encode(map[string]string{"message": refusal(r.URL.Path, f.Containers, err)})
}

var containerCreate = regexp.MustCompile(`^(?:/v[0-9]+\.[0-9]+)?/containers/create$`)

// Serve answers requests until ctx ends.
func (f *Filter) Serve(ctx context.Context, l net.Listener) error {
	srv := &http.Server{ErrorLog: log.New(io.Discard, "", 0), Handler: f}
	defer context.AfterFunc(ctx, func() { srv.Close() })()
	if err := srv.Serve(l); ctx.Err() == nil {
		return err
	}
	return nil
}
