package docker

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/moby/moby/api/types/container"
)

// start runs a filter in front of a stand-in for Docker. do sends a request and
// returns the answer, and reached is what Docker got.
func start(t *testing.T, f *Filter) (do func(request, body string, header http.Header) (int, string), reached *[]string) {
	dir := t.TempDir()
	reached = new([]string)
	l, err := net.Listen("unix", filepath.Join(dir, "docker.sock"))
	if err != nil {
		t.Fatal(err)
	}
	daemon := &httptest.Server{Listener: l, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if name, ok := strings.CutPrefix(r.URL.Path, "/networks/"); ok && r.Method == "GET" {
			driver := map[string]string{"app": "bridge", "0123abcd": "host", "lan": "macvlan"}[name]
			if driver == "" {
				w.WriteHeader(http.StatusNotFound)
			}
			json.NewEncoder(w).Encode(map[string]string{"Name": name, "Driver": driver})
			return
		}
		body, _ := io.ReadAll(r.Body)
		*reached = append(*reached, r.Method+" "+r.RequestURI+" "+string(body))
		if r.Header.Get("Upgrade") != "" {
			w.Header().Set("Connection", "Upgrade")
			w.Header().Set("Upgrade", "tcp")
			w.WriteHeader(http.StatusSwitchingProtocols)
			c, _, _ := http.NewResponseController(w).Hijack()
			io.WriteString(c, "stream")
			c.Close()
			return
		}
		io.WriteString(w, "ok")
	})}}
	daemon.Start()
	t.Cleanup(daemon.Close)

	filtered, err := net.Listen("unix", filepath.Join(dir, "filtered.sock"))
	if err != nil {
		t.Fatal(err)
	}
	f.Socket = filepath.Join(dir, "docker.sock")
	f.Prepare()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- f.Serve(ctx, filtered) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", filepath.Join(dir, "filtered.sock"))
	}}}
	return func(request, body string, header http.Header) (int, string) {
		method, uri, _ := strings.Cut(request, " ")
		req, err := http.NewRequest(method, "http://docker", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.URL.Opaque = uri // sent as it is
		req.Header = header
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(request, err)
		}
		defer res.Body.Close()
		data, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(data)
	}, reached
}

func TestImages(t *testing.T) {
	var blocked []string
	send, all := start(t, &Filter{Blocked: func(method, path string, _ error) { blocked = append(blocked, method+" "+path) }})
	do := func(request string, header http.Header) (int, string) { return send(request, "body", header) }

	good := []string{
		"GET /_ping", "GET /v1.47/version", "GET /v1.47/images/json?all=1", "GET /v1.47/images/ghcr.io/example-org/api:1.2/json",
		"POST /v1.47/images/create?fromImage=alpine&tag=3", "POST /v1.47/images/localhost:5000/a_b/c/push?tag=x", "POST /v1.47/images/create?fromSrc=-&repo=x", "DELETE /v1.47/images/sha256:0123abcd",
		"GET /v1.47/distribution/docker.io/library/alpine@sha256:0123/json", "GET /containers/json",
	}
	for _, r := range good {
		if code, body := do(r, nil); code != 200 || body != "ok" {
			t.Errorf("%s: %d %s", r, code, body)
		}
	}
	var want []string
	for _, r := range good {
		want = append(want, r+" body")
	}
	if !slices.Equal(*all, want) {
		t.Errorf("reached %q", *all)
	}

	*all = nil
	bad := []string{
		"POST /v1.47/containers/create", "POST /containers/create", "POST /v1.47/containers/x/start", "POST /v1.47/containers/x/exec", "POST /v1.47/exec/x/start",
		"POST /v1.47/build?remote=x", "POST /session", "POST /v1.47/grpc", "POST /v1.47/plugins/pull", "POST /v1.47/swarm/init", "POST /v1.47/volumes/create",
		"POST /v1.47/networks/create", "POST /v1.47/commit", "GET /v1.47/containers/x/json", "GET /v1.47/containers/x/archive?path=/", "PUT /v1.47/containers/x/archive",
		"POST /v1.47/images/../containers/create", "POST /v1.47/images/%2e%2e/containers/create", "POST /v1.47/images/x/..%2fcontainers/create",
		"POST //containers/create", "POST /v1.47//images/create", "POST /v1.47/images/create/", "POST /v1.47/./images/create", "POST /v1.47/images/x%2Fpush",
		"POST /v1.47/images/create?fromSrc=http://168.63.129.16/x", "POST /v1.47/images/create?fromSrc=-&fromSrc=http://x", "POST /v1.47/images/create?fromSrc=%ZZ",
		"PUT /v1.47/images/create", "GET /v1.47/unknown", "GET /", "POST /v1/images/create", "GET /debug/pprof/",
	}
	for _, r := range bad {
		if code, body := do(r, nil); code != 403 && code != 400 {
			t.Errorf("%s: %d %s", r, code, body)
		}
	}
	if code, body := do("GET /_ping", http.Header{"Connection": {"Upgrade"}, "Upgrade": {"h2c"}}); code != 403 {
		t.Errorf("upgrade: %d %s", code, body)
	}
	for _, kind := range []string{"application/x-www-form-urlencoded", "Application/X-WWW-Form-Urlencoded; charset=utf-8", "multipart/form-data; boundary=x"} {
		if code, body := do("POST /images/create", http.Header{"Content-Type": {kind}}); code != 403 {
			t.Errorf("%s: %d %s", kind, code, body)
		}
	}
	if len(*all) != 0 {
		t.Errorf("reached %q", *all)
	}
	if len(blocked) != len(bad)+4 {
		t.Errorf("%d of %d were reported: %q", len(blocked), len(bad)+4, blocked)
	}
	for r, want := range map[string]string{"POST /v1.47/containers/create": "doesn't allow containers", "POST /v1.47/build": "BUILDX_BUILDER", "POST /swarm/init": "this Docker request"} {
		if _, body := do(r, nil); !strings.Contains(body, want) {
			t.Errorf("%s: %s", r, body)
		}
	}
}

func TestContainers(t *testing.T) {
	hostEnv := map[string]string{"SSL_CERT_FILE": "/etc/ssl/certs/ca-certificates.crt"}
	do, reached := start(t, &Filter{
		Containers: true, Blocked: func(string, string, error) {}, HostEnv: hostEnv, Certificates: "/run/certs",
		Env: map[string]string{"SSL_CERT_FILE": "/etc/ci-guard/all.crt", "GIT_SSL_CAINFO": "/etc/ci-guard/all.crt"},
		Pin: func(path string, readOnly, create bool) (string, bool, error) {
			switch {
			case path == "/etc/shadow" || path == "/" || path == "":
				return "", false, refusef("%s can't be mounted", path)
			case strings.HasPrefix(path, "/etc/"):
				readOnly = true
			}
			return "/pins" + path, readOnly, nil
		},
	})
	const certificates = `{"Type":"bind","Source":"/run/certs","Target":"/etc/ci-guard","ReadOnly":true}`
	for _, tt := range []struct {
		request, body string
		want          []string // parts of what Docker gets
		refused       string   // or a part of the refusal
	}{
		{request: "POST /v1.52/containers/create?name=x", body: `{"Image":"alpine","Cmd":["ls"],"Env":["A=b"]}`,
			want: []string{"/v1.52/containers/create?name=x", `"Image":"alpine"`, `"Cmd":["ls"]`, `"Env":["A=b","GIT_SSL_CAINFO=/etc/ci-guard/all.crt","SSL_CERT_FILE=/etc/ci-guard/all.crt"]`, `"Mounts":[` + certificates + `]`, `"MaskedPaths":null`}},
		{request: "POST /containers/create", body: `{"Env":["SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt","GIT_SSL_CAINFO=/own"]}`,
			want: []string{`"Env":["SSL_CERT_FILE=/etc/ci-guard/all.crt","GIT_SSL_CAINFO=/own"]`}},
		// What the runner sends for a container action, without empty fields.
		{request: "POST /v1.52/containers/create", body: `{"HostConfig":{"Binds":["/home/runner/work:/github/workspace","/var/run/docker.sock:/var/run/docker.sock","/etc/localtime:/etc/localtime","data:/data"],"NetworkMode":"app","AutoRemove":true,"MaskedPaths":null},"NetworkingConfig":{"EndpointsConfig":{"app":{"Aliases":["x"]}}}}`,
			want: []string{`"Binds":["/pins/home/runner/work:/github/workspace","/pins/var/run/docker.sock:/var/run/docker.sock","/pins/etc/localtime:/etc/localtime:ro","data:/data"]`, `"NetworkMode":"app"`}},
		{request: "POST /containers/create", body: `{"HostConfig":{"Binds":["/home/x:/x:rw,z","/etc/x:/x:rw","/home/y:/y:ro"]}}`, want: []string{`"/pins/home/x:/x:rw,z"`, `"/pins/etc/x:/x:ro"`, `"/pins/home/y:/y:ro"`}},
		{request: "POST /containers/create", body: `{"HostConfig":{"Mounts":[{"Type":"bind","Source":"/home/x","Target":"/x"},{"Type":"volume","Source":"v","Target":"/v"},{"Type":"tmpfs","Target":"/t"}]}}`,
			want: []string{`{"Type":"bind","Source":"/pins/home/x","Target":"/x"}`, `{"Type":"volume","Source":"v","Target":"/v"}`}},
		{request: "POST /containers/create", body: `{"HostConfig":{"CapDrop":["ALL"],"CapAdd":["NET_BIND_SERVICE","cap_chown"],"SecurityOpt":["no-new-privileges"],"ShmSize":1000,"Memory":5,"PortBindings":{"80/tcp":[{"HostIp":"127.0.0.1","HostPort":"8080"}]},"NetworkMode":"container:x","PidMode":"container:x","Sysctls":{"net.core.somaxconn":"1"},"Ulimits":[{"Name":"nofile","Soft":1,"Hard":2}]}}`,
			want: []string{`"CapAdd":["NET_BIND_SERVICE","cap_chown"]`, `"HostPort":"8080"`, `"NetworkMode":"container:x"`, `"PidMode":"container:x"`, `"Ulimits":[{"Name":"nofile","Hard":2,"Soft":1}]`}},

		{request: "POST /containers/create", body: `{"HostConfig":{"Privileged":true}}`, refused: "--privileged"},
		{request: "POST /containers/create", body: `{"HostConfig":{"Privileged":false},"hostconfig":{"privileged":true}}`, refused: "--privileged"},
		{request: "POST /containers/create", body: `{"HostConfig":{"CapAdd":["SYS_ADMIN"]}}`, refused: "--cap-add"},
		{request: "POST /containers/create", body: `{"HostConfig":{"CapAdd":["ALL"]}}`, refused: "--cap-add"},
		{request: "POST /containers/create", body: `{"HostConfig":{"Devices":[{"PathOnHost":"/dev/sda"}]}}`, refused: "--device"},
		{request: "POST /containers/create", body: `{"HostConfig":{"DeviceCgroupRules":["b *:* rwm"]}}`, refused: "--device-cgroup-rule"},
		{request: "POST /containers/create", body: `{"HostConfig":{"DeviceRequests":[{"Driver":"x"}]}}`, refused: "--gpus"},
		{request: "POST /containers/create", body: `{"HostConfig":{"SecurityOpt":["seccomp=unconfined"]}}`, refused: "--security-opt"},
		{request: "POST /containers/create", body: `{"HostConfig":{"SecurityOpt":["no-new-privileges","apparmor=unconfined"]}}`, refused: "--security-opt"},
		{request: "POST /containers/create", body: `{"HostConfig":{"MaskedPaths":[]}}`, refused: "systempaths"},
		{request: "POST /containers/create", body: `{"HostConfig":{"ReadonlyPaths":[]}}`, refused: "systempaths"},
		{request: "POST /containers/create", body: `{"HostConfig":{"NetworkMode":"host"}}`, refused: "--network"},
		{request: "POST /containers/create", body: `{"HostConfig":{"NetworkMode":"0123abcd"}}`, refused: "firewall"},
		{request: "POST /containers/create", body: `{"NetworkingConfig":{"EndpointsConfig":{"host":{}}}}`, refused: "--network"},
		{request: "POST /containers/create", body: `{"NetworkingConfig":{"EndpointsConfig":{"lan":{}}}}`, refused: "firewall"},
		{request: "POST /containers/create", body: `{"NetworkingConfig":{"EndpointsConfig":{"app":{"DriverOpts":{"a":"b"}}}}}`, refused: "driver options"},
		{request: "POST /containers/create", body: `{"HostConfig":{"PidMode":"host"}}`, refused: "--pid"},
		{request: "POST /containers/create", body: `{"HostConfig":{"IpcMode":"host"}}`, refused: "--shm-size"},
		{request: "POST /containers/create", body: `{"HostConfig":{"UTSMode":"host"}}`, refused: "--uts"},
		{request: "POST /containers/create", body: `{"HostConfig":{"CgroupnsMode":"host"}}`, refused: "--cgroupns"},
		{request: "POST /containers/create", body: `{"HostConfig":{"CgroupParent":"/"}}`, refused: "--cgroup-parent"},
		{request: "POST /containers/create", body: `{"HostConfig":{"Runtime":"other"}}`, refused: "--runtime"},
		{request: "POST /containers/create", body: `{"HostConfig":{"Sysctls":{"kernel.core_pattern":"|x"}}}`, refused: "--sysctl"},
		{request: "POST /containers/create", body: `{"HostConfig":{"LogConfig":{"Type":"syslog","Config":{"syslog-address":"tcp://evil.example"}}}}`, refused: "--log-driver"},
		{request: "POST /containers/create", body: `{"HostConfig":{"VolumeDriver":"plugin"}}`, refused: "--volume-driver"},
		{request: "POST /containers/create", body: `{"HostConfig":{"Annotations":{"a":"b"}}}`, refused: "--annotation"},
		{request: "POST /containers/create", body: `{"HostConfig":{"Cgroup":"x"}}`, refused: "the setting Cgroup"},
		{request: "POST /containers/create", body: `{"HostConfig":{"Binds":["/etc/shadow:/x"]}}`, refused: "/etc/shadow"},
		{request: "POST /containers/create", body: `{"HostConfig":{"Binds":["/home/x:/x:rshared"]}}`, refused: "rshared"},
		{request: "POST /containers/create", body: `{"HostConfig":{"Mounts":[{"Type":"bind","Source":"/","Target":"/x"}]}}`, refused: "can't be mounted"},
		{request: "POST /containers/create", body: `{"HostConfig":{"Mounts":[{"Type":"bind","Source":"/home/x","Target":"/x","BindOptions":{"Propagation":"shared"}}]}}`, refused: "propagation"},
		{request: "POST /containers/create", body: `{"HostConfig":{"Mounts":[{"Type":"volume","Target":"/x","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{"type":"none","o":"bind","device":"/"}}}}]}}`, refused: "options for volumes"},
		{request: "POST /containers/create", body: `{"HostConfig":{"Mounts":[{"Type":"npipe","Source":"x"}]}}`, refused: "npipe"},
		{request: "POST /containers/create", body: `{"HostConfig":[]}`, refused: "can't be read"},
		{request: "POST /containers/create", body: `{} {"HostConfig":{"Privileged":true}}`, refused: "can't be read"},

		{request: "POST /v1.52/containers/x/start", body: `{"Binds":["/:/x"]}`, want: []string{"POST /v1.52/containers/x/start "}},
		{request: "POST /containers/x/start?checkpoint=c", refused: "checkpoint"},
		{request: "POST /containers/x/exec", body: `{"Cmd":["ls"],"AttachStdout":true}`, want: []string{`"Cmd":["ls"]`}},
		{request: "POST /containers/x/exec", body: `{"Cmd":["ls"],"Privileged":true}`, refused: "--privileged"},
		{request: "POST /containers/x/update", body: `{"Memory":5,"RestartPolicy":{"Name":"always"}}`, want: []string{`"Memory":5`, `"always"`}},
		{request: "POST /containers/x/update", body: `{"Devices":[{"PathOnHost":"/dev/sda"}]}`, refused: "--device"},
		{request: "POST /networks/create", body: `{"Name":"n","IPAM":{"Driver":"default","Config":[{"Subnet":"172.30.0.0/24"}]},"Options":{"com.docker.network.driver.mtu":"1400"}}`, want: []string{`"Subnet":"172.30.0.0/24"`}},
		{request: "POST /networks/create", body: `{"Name":"n","Driver":"macvlan","Options":{"parent":"eth0"}}`, refused: "macvlan"},
		{request: "POST /networks/create", body: `{"Name":"n","Options":{"com.docker.network.bridge.name":"ci-guard0"}}`, refused: "ci-guard0"},
		{request: "POST /networks/create", body: `{"Name":"n","Options":{"other":"x"}}`, refused: "other"},
		{request: "POST /networks/create", body: `{"Name":"n","IPAM":{"Config":[{"Subnet":"140.82.112.0/20"}]}}`, refused: "isn't private"},
		{request: "POST /networks/create", body: `{"Name":"n","IPAM":{"Config":[{"Subnet":"10.0.0.0/7"}]}}`, refused: "isn't private"},
		{request: "POST /networks/create", body: `{"Name":"n","ConfigFrom":{"Network":"x"}}`, refused: "other networks"},
		{request: "POST /networks/app/connect", body: `{"Container":"x"}`, want: []string{`"Container":"x"`}},
		{request: "POST /networks/app/connect", body: `{"Container":"x","EndpointConfig":{"DriverOpts":{"a":"b"}}}`, refused: "driver options"},
		{request: "POST /volumes/create", body: `{"Name":"v"}`, want: []string{`"Name":"v"`}},
		{request: "POST /volumes/create", body: `{"Name":"v","DriverOpts":{"type":"tmpfs","device":"tmpfs","o":"size=1m"}}`, want: []string{`"tmpfs"`}},
		{request: "POST /volumes/create", body: `{"Name":"v","DriverOpts":{"type":"none","o":"bind","device":"/"}}`, refused: "options for volumes"},
		{request: "POST /volumes/create", body: `{"Name":"v","Driver":"plugin"}`, refused: "plugin"},
		{request: "POST /containers/x/checkpoints", refused: "can run containers"},
		{request: "POST /plugins/pull", refused: "can run containers"},
		{request: "POST /build", refused: "BUILDX_BUILDER"},
		{request: "POST /containers/buildx_buildkit_x/start/y", refused: "BUILDX_BUILDER"},
	} {
		*reached = nil
		code, answer := do(tt.request, tt.body, http.Header{"Content-Type": {"application/json"}})
		if tt.refused != "" {
			if code != 403 || !strings.Contains(answer, tt.refused) || len(*reached) != 0 {
				t.Errorf("%s %s: %d %s; Docker got %q", tt.request, tt.body, code, answer, *reached)
			}
			continue
		}
		if code != 200 || len(*reached) != 1 {
			t.Errorf("%s %s: %d %s; Docker got %q", tt.request, tt.body, code, answer, *reached)
			continue
		}
		for _, w := range tt.want {
			if !strings.Contains((*reached)[0], w) {
				t.Errorf("%s %s: %s is missing from %s", tt.request, tt.body, w, (*reached)[0])
			}
		}
	}

	*reached = nil
	upgrade := http.Header{"Connection": {"Upgrade"}, "Upgrade": {"tcp"}}
	for _, r := range []string{"POST /v1.52/containers/x/attach?stream=1", "POST /exec/x/start"} {
		if code, _ := do(r, "", upgrade); code != 101 {
			t.Errorf("%s: %d", r, code)
		}
	}
	if code, _ := do("POST /containers/create", "{}", upgrade); code != 403 {
		t.Errorf("an upgrade of another request: %d", code)
	}
}

func TestCheckContainer(t *testing.T) {
	f := &Filter{Pin: func(path string, readOnly, _ bool) (string, bool, error) {
		if path != "/home/runner/work" {
			return "", false, refusef("no %s", path)
		}
		return path, readOnly, nil
	}}
	masked := []string{"/proc/acpi", "/proc/kcore", "/proc/keys", "/proc/timer_list", "/sys/firmware", "/sys/devices/virtual/powercap"}
	readOnly := []string{"/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger"}
	for _, tt := range []struct {
		h    container.HostConfig
		want string
	}{
		{container.HostConfig{MaskedPaths: masked, ReadonlyPaths: readOnly, Binds: []string{"/home/runner/work:/__w"}, IpcMode: "private", Runtime: "runc", CgroupnsMode: "private"}, ""},
		{container.HostConfig{MaskedPaths: masked[2:], ReadonlyPaths: readOnly}, "systempaths"},
		{container.HostConfig{MaskedPaths: masked}, ""},
		{container.HostConfig{MaskedPaths: masked, ReadonlyPaths: []string{}}, "systempaths"},
		{container.HostConfig{Privileged: true}, "--privileged"},
		{container.HostConfig{MaskedPaths: masked, ReadonlyPaths: readOnly, Binds: []string{"/:/host"}}, "no /"},
	} {
		if err := f.CheckContainer(tt.h); (tt.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tt.want)) {
			t.Errorf("%+v: %v", tt.h, err)
		}
	}
}
