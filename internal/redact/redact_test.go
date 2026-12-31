package redact

import (
	"encoding/base64"
	"encoding/hex"
	"math/rand/v2"
	"strings"
	"testing"
	"unicode/utf8"
)

const (
	ghToken = "ghp_16C7e42F292c6912E7710c838347Ae178B4a"
	random1 = "q7Zp1XvR9sTb3LkM5nWc"
	weak    = "hunter2"
)

// Every secret below must disappear, including short, memorable ones where the
// command shows that the argument is a secret.
func TestSecretsAreRemoved(t *testing.T) {
	tests := []struct{ name, program, args, secret string }{
		{"known token", "/usr/bin/tool", "upload " + ghToken, ghToken},
		{"token in path", "/usr/bin/curl", "https://hooks.example.com/services/T0/" + random1, random1},
		{"random positional", "./deploy.sh", "prod " + random1, random1},
		{"hex key", "./deploy.sh", "9f86d081884c7d659a2feaa0c55ad015", "9f86d081884c7d659a2feaa0c55ad015"},
		{"jwt", "/usr/bin/tool", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl", "c2lnbmF0dXJl"},
		{"url password", "/usr/bin/git", "clone https://me:" + weak + "@github.com/a/b", weak},
		{"url user token", "/usr/bin/git", "clone https://" + weak + "@github.com/a/b", weak},
		{"query string", "/usr/bin/curl", "https://example.com/x?k=" + weak, weak},
		{"query with quote", "/usr/bin/curl", `"https://example.com/x?a=b c&k=` + weak + `"`, weak},
		{"query without scheme", "/usr/bin/curl", "example.com/x?k=" + weak, weak},
		{"fragment", "/usr/bin/curl", "https://example.com/x#" + weak, weak},
		{"malformed url", "/usr/bin/curl", "https://exa%zzmple.com/" + weak, weak},
		{"auth header", "/usr/bin/curl", `-H "Authorization: Bearer ` + weak + `" https://example.com`, weak},
		{"custom header", "/usr/bin/curl", `-H "X-Thing: ` + weak + `" https://example.com`, weak},
		{"header without space", "/usr/bin/curl", "-H X-Thing:" + weak + " https://example.com", weak},
		{"attached header", "/usr/bin/curl", `"-HX-Thing: ` + weak + `" https://example.com`, weak},
		{"long header", "/usr/bin/wget", `"--header=X-Thing: ` + weak + `" https://example.com`, weak},
		{"curl user", "/usr/bin/curl", "-u me:" + weak + " https://example.com", weak},
		{"curl long user", "/usr/bin/curl", "--user me:" + weak + " https://example.com", weak},
		{"curl body", "/usr/bin/curl", "-d " + weak + " https://example.com", weak},
		{"curl combined flags", "/usr/bin/curl", "-sSfd " + weak + " https://example.com", weak},
		{"curl attached body", "/usr/bin/curl", "-sd" + weak + " https://example.com", weak},
		{"curl json", "/usr/bin/curl", `--json {"a":"` + weak + `"} https://example.com`, weak},
		{"curl data-raw", "/usr/bin/curl", `--data-raw "a ` + weak + ` b" https://example.com`, weak},
		{"curl form", "/usr/bin/curl", "-F a=" + weak + " https://example.com", weak},
		{"curl cookie", "/usr/bin/curl", "-b a=" + weak + " https://example.com", weak},
		{"wget post", "/usr/bin/wget", "--post-data=" + weak + " https://example.com", weak},
		{"httpie body", "/usr/bin/http", "POST example.com a=" + weak, weak},
		{"httpie header", "/usr/bin/http", "example.com X-A:" + weak, weak},
		{"long password flag", "/usr/bin/tool", "--password " + weak, weak},
		{"long password equals", "/usr/bin/tool", "--db-password=" + weak, weak},
		{"api key flag", "/usr/bin/tool", "--api-key " + weak, weak},
		{"java storepass", "/usr/bin/keytool", "-storepass " + weak, weak},
		{"openssl passin", "/usr/bin/openssl", "rsa -passin pass:" + weak, weak},
		{"mysql", "/usr/bin/mysql", "-uroot -p" + weak, weak},
		{"docker env", "/usr/bin/docker", "run -e A=" + weak + " img", weak},
		{"docker lower-case env", "/usr/bin/docker", "run -e a=" + weak + " img", weak},
		{"docker combined env", "/usr/bin/docker", "run -ite a=" + weak + " img", weak},
		{"docker long env", "/usr/bin/docker", "run --env a=" + weak + " img", weak},
		{"docker build arg", "/usr/bin/docker", "build --build-arg a=" + weak + " .", weak},
		{"docker login", "/usr/bin/docker", "login -u me -p " + weak, weak},
		{"env wrapper", "/usr/bin/env", "FOO=" + weak + " ./x", weak},
		{"sudo wrapper", "/usr/bin/sudo", "curl -d " + weak + " https://example.com", weak},
		{"make variable", "/usr/bin/make", "KEY=" + weak, weak},
		{"npm auth", "/usr/bin/npm", "config set //registry.npmjs.org/:_authToken=" + weak, weak},
		{"git header", "/usr/bin/git", `-c "http.https://github.com/.extraheader=AUTHORIZATION: basic ` + weak + `" fetch`, weak},
		{"shell script", "/bin/bash", `-c "echo ` + weak + ` | nc example.com 1"`, weak},
		{"shell script flags", "/bin/bash", `-ec "echo ` + weak + `"`, weak},
		{"python script", "/usr/bin/python3.12", `-c "import x; x('` + weak + `')"`, weak},
		{"node script", "/usr/bin/node", `-e "f('` + weak + `')"`, weak},
		{"script with inner quotes", "/bin/sh", `-c "curl -H "X-A: ` + weak + `" https://example.com"`, weak},
		{"combined shell flags", "/bin/bash", `-xeuc "echo ` + weak + `"`, weak},
		{"perl script", "/usr/bin/perl", `-ne "print '` + weak + `'"`, weak},
		{"multi-line argument", "/usr/bin/tool", "\"a b\n" + weak + "\"", weak},
		{"pem", "/usr/bin/tool", "\"-----BEGIN PRIVATE KEY-----\n" + weak + "\n-----END PRIVATE KEY-----\"", weak},
		{"unterminated pem", "/usr/bin/tool", "\"-----BEGIN PRIVATE KEY-----\n" + weak, weak},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Args(tt.program, tt.args); strings.Contains(got, tt.secret) {
				t.Errorf("secret kept: %s", got)
			}
		})
	}
}

// Ordinary commands must stay recognizable.
func TestUsefulArgumentsAreKept(t *testing.T) {
	tests := []struct{ program, args, want string }{
		{"/usr/bin/curl", "-sSfL -o /tmp/x https://example.com/a/b.tar.gz", "-sSfL -o /tmp/x https://example.com/a/b.tar.gz"},
		{"/usr/bin/curl", "-X POST -d body https://example.com/a?b=c", "-X POST -d *** https://example.com/a?***"},
		{"/usr/bin/npm", "ci --ignore-scripts", "ci --ignore-scripts"},
		{"/usr/bin/pip", "install requests==2.32.3 --index-url https://pypi.org/simple", "install requests==2.32.3 --index-url https://pypi.org/simple"},
		{"/usr/bin/apt-get", "install -y build-essential", "install -y build-essential"},
		{"/usr/bin/docker", "run --rm -p 8080:80 public.ecr.aws/docker/library/nginx:alpine", "run --rm -p 8080:80 public.ecr.aws/docker/library/nginx:alpine"},
		{"/usr/bin/git", "clone --depth=1 https://github.com/example-org/api", "clone --depth=1 https://github.com/example-org/api"},
		{"/usr/bin/python3", "-m http.server 8000", "-m http.server 8000"},
		{"/usr/bin/bash", "-e /home/runner/work/_temp/build.sh", "-e /home/runner/work/_temp/build.sh"},
		{"/usr/bin/go", "build ./cmd/ci-guard-agent", "build ./cmd/ci-guard-agent"},
		{"/usr/bin/java", "-jar my-application-runner.jar", "-jar my-application-runner.jar"},
		{"/usr/lib/git-core/git-remote-https", "origin https://github.com/example-org/api", "origin https://github.com/example-org/api"},
	}
	for _, tt := range tests {
		if got := Args(tt.program, tt.args); got != tt.want {
			t.Errorf("Args(%q, %q)\n got %q\nwant %q", tt.program, tt.args, got, tt.want)
		}
	}
}

// Random strings must be found wherever they are, at the lengths real keys use.
func TestRandomKeys(t *testing.T) {
	r := rand.NewChaCha8([32]byte{1})
	missed := map[int]int{}
	const keys = 1000
	for range keys {
		b := make([]byte, 24)
		r.Read(b)
		key := base64.RawURLEncoding.EncodeToString(b)
		for _, s := range []string{key[:24], key, hex.EncodeToString(b[:10]), hex.EncodeToString(b[:16]), hex.EncodeToString(b)} {
			if strings.Contains(Args("/usr/bin/curl", "http://example.com/"+s+" "+s), s) {
				missed[len(s)]++
			}
		}
	}
	if missed[20] > 2 || missed[32] > 2 || missed[48] > 0 || missed[24] > keys/200 {
		t.Errorf("missed keys, by length: %v", missed)
	}
	for _, name := range []string{"actions-runner-linux-x64", "getElementsByClassName", "test_connection_refused", "application_default_credentials"} {
		if got := Args("/usr/bin/ls", "/srv/"+name); got != "/srv/"+name {
			t.Errorf("%s became %s", name, got)
		}
	}
}

func TestOutputIsOneSafeLine(t *testing.T) {
	got := Args("/usr/bin/tool", "a\x1b[31m b\r\n::error::x \u202e"+strings.Repeat("word ", 200))
	if strings.ContainsAny(got, "\x1b\r\n\u202e") {
		t.Errorf("control characters kept: %q", got)
	}
	if utf8.RuneCountInString(got) > MaxLength {
		t.Errorf("result is %d characters long", utf8.RuneCountInString(got))
	}
}

func FuzzArgs(f *testing.F) {
	f.Add("/usr/bin/curl", `-H "a: b" "`)
	f.Add("", "\xff -")
	f.Add("node", "-e")
	f.Fuzz(func(t *testing.T, program, args string) {
		got := Args(program, args)
		if !utf8.ValidString(got) || utf8.RuneCountInString(got) > MaxLength {
			t.Errorf("bad result %q", got)
		}
	})
}

func TestHostname(t *testing.T) {
	token := "ghp_" + strings.Repeat("a1B2", 9)
	for name, want := range map[string]string{
		"registry.npmjs.org":                           "registry.npmjs.org",
		token + ".example.org":                         "***.example.org",
		"x." + token + ".example.org":                  "x.***.example.org",
		"productionresultssa0.blob.example.net":        "productionresultssa0.blob.example.net",
		"e3b0c44298fc1c149afbf4c8996fb924.example.org": "e3b0c44298fc1c149afbf4c8996fb924.example.org",
	} {
		if got := Hostname(name); got != want {
			t.Errorf("%s: got %s, want %s", name, got, want)
		}
	}
}

func TestPath(t *testing.T) {
	for in, want := range map[string]string{
		"/usr/bin/x86_64-linux-gnu-gcc-13":            "/usr/bin/x86_64-linux-gnu-gcc-13",
		"/usr/lib/llvm-18/lib/clang/18/bin/lld-link":  "/usr/lib/llvm-18/lib/clang/18/bin/lld-link",
		"/opt/ghp_" + strings.Repeat("a1", 18) + "/x": "/opt/***/x",
		"/opt/q8Zr2Lk9Xw4Tn7Vb3Mc6/tool":              "/opt/***/tool",
		"/tmp/a\nb":                                   "/tmp/a b",
		"":                                            "",
	} {
		if got := Path(in); got != want {
			t.Errorf("Path(%q) = %q, want %q", in, got, want)
		}
	}
}
