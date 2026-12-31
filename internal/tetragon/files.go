package tetragon

import (
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cilium/tetragon/api/v1/tetragon"

	"github.com/georgejenkins/ci-guard/internal/monitor"
	"github.com/georgejenkins/ci-guard/internal/policy"
	"github.com/georgejenkins/ci-guard/internal/redact"
)

const (
	fileRead  = 1 // FMODE_READ
	fileWrite = 2 // FMODE_WRITE

	environment = "/environ" // of a process, in /proc
	// gitCredentials is the start of the name of a file that actions/checkout
	// makes in the runner's temporary folder. It has the job's token.
	gitCredentials = "git-credentials-"
	// SettingsFolder is where the runner makes a file for each step that sets
	// variables or folders with programs for later ones. It is in the runner's
	// temporary folder.
	SettingsFolder = "_runner_file_commands"
)

// credential is a file that holds a secret.
type credential struct {
	end string // of its path
	// users are the programs that need it for their usual work, as patterns for
	// path.Match. One with a slash is a part of the program's path instead, for
	// those that run in a Python of their own. Reading the file with another
	// program raises an alert. A program can have any name, so this only finds
	// those that don't pretend.
	users []string
}

var (
	node       = []string{"node", "npm", "npx", "yarn*", "pnpm*", "pnpx", "corepack", "bun", "bunx", "deno"}
	git        = []string{"git", "git-*"}
	python     = []string{"python*", "pip*", "pypy*", "uv", "uvx", "poetry", "twine", "hatch", "flit"}
	containers = []string{"docker*", "com.docker.cli", "buildctl", "buildx", "podman", "skopeo", "buildah", "crane", "cosign", "oras", "ko", "helm", "kubectl", "trivy", "syft", "grype", "pack", "skaffold"}
	ssh        = []string{"ssh", "ssh-add", "ssh-agent", "ssh-keygen", "scp", "sftp"}
	azure      = []string{"/az/bin/"}
	gcloud     = []string{"/google-cloud-sdk/"}
	terraform  = []string{"terraform*", "tofu"}
	kubernetes = []string{"aws", "kustomize", "helmfile", "kubelogin", "argocd", "flux"} // beside those in containers
)

// credentials are the files that are watched.
var credentials = []credential{
	{"/.ssh/id_rsa", ssh},
	{"/.ssh/id_ecdsa", ssh},
	{"/.ssh/id_ed25519", ssh},
	{"/.aws/credentials", slices.Concat(terraform, []string{"aws"})},
	{"/.azure/msal_token_cache.json", azure},
	{"/.azure/service_principal_entries.json", azure},
	{"/gcloud/credentials.db", gcloud},
	{"/gcloud/access_tokens.db", gcloud},
	{"/gcloud/application_default_credentials.json", slices.Concat(gcloud, terraform)},
	{"/.kube/config", slices.Concat(containers, kubernetes, terraform, azure, gcloud)},
	// Projects have this one too, so whatever copies a project reads it as well.
	{"/.npmrc", slices.Concat(node, git, containers, []string{"cp", "rsync", "tar", "zip"})},
	{"/.netrc", slices.Concat(git, python, []string{"curl", "wget", "go", "bazel*"})},
	{"/.pypirc", python},
	{"/.git-credentials", git},
	{"/.docker/config.json", slices.Concat(containers, azure, gcloud, []string{"node", "java"})},
	{"/.m2/settings.xml", []string{"java", "mvn*"}},
	{"/.cargo/credentials.toml", []string{"cargo*"}},
	{"/.gem/credentials", []string{"ruby*", "gem*", "bundle*", "rake"}},
	{"/.config/gh/hosts.yml", []string{"gh"}},
}

// temporaryFolders are the names of the runner's temporary folder: on the VM, in
// a job's container and in the container of an action.
func temporaryFolders(vm string) []string {
	list := []string{"/__w/_temp", "/github/runner_temp"}
	if vm != "" {
		list = append(list, vm)
	}
	return list
}

func watchedEnds() (list []string) {
	for _, c := range credentials {
		list = append(list, c.end)
	}
	return append(list, environment)
}

func watchedStarts(temp string) (list []string) {
	for _, dir := range temporaryFolders(temp) {
		list = append(list, dir+"/"+gitCredentials, dir+"/"+SettingsFolder+"/")
	}
	return append(list, "/github/file_commands/")
}

// environmentOf matches the environment variables of a process.
var environmentOf = regexp.MustCompile(`^/proc/(\d+)/(?:task/\d+/)?environ$`)

// ps opens the environment variables of every process, even if it doesn't show
// them. These are arguments with which it doesn't. If ps can't read an option
// such as -x, or two of them contradict each other, it reads all of them in
// another way, where -e shows the variables. So the first two forms, which allow
// -e, only have options that go together.
var plainList = regexp.MustCompile(`^(?:` +
	`-[AadefFlLw]+(?: |$)(?:` + plainOption + `)*|` +
	`(?:-[AadeLw]*o ?[\w%:=,.+-]+(?: |$)|-[AadeLw]+(?: |$)|` + plainOption + `)*|` +
	`(?:-?[AaxufFjlLTwv]*o ?[\w%:=,.+-]+(?: |$)|-?[AaxufFjlLTwv]+(?: |$)|` + plainOption + `)*` +
	`)$`)

const plainOption = `(?:-?p ?[\d,]+|-ww?|--forest|--no-headers?|--sort[= ][\w,+-]+)(?: |$)`

func listsProcesses(p monitor.Process, args string) bool {
	return p.Container == "" && (p.Binary == "/usr/bin/ps" || p.Binary == "/bin/ps") && !strings.Contains(args, "environ") && plainList.MatchString(args)
}

// opened handles an event about a file that a process opens.
func (h *Handler) opened(t time.Time, chain monitor.Chain, k *tetragon.ProcessKprobe, p *Protection, blocked bool) {
	args := k.GetArgs()
	file, mode := arg(args, 0).GetFileArg().GetPath(), intArg(args, 1)
	program := path.Base(chain[0].Binary)
	alert := func(name, detail string) { h.Monitor.Alert(t, chain, name, detail, blocked) }

	if m := environmentOf.FindStringSubmatch(file); m != nil {
		pid, _ := strconv.Atoi(m[1])
		// Inside a container, a process knows itself under another ID.
		data := k.GetData()
		if pid == chain[0].PID || pid == int(intArg(data, 0)) || pid == int(intArg(data, 1)) || slices.Contains(h.Runner, chain[0].PID) ||
			listsProcesses(chain[0], k.GetProcess().GetArguments()) {
			return
		}
		detail := ""
		if chain[0].Container == "" && slices.Contains(h.Runner, pid) {
			detail = "of the GitHub runner"
		}
		alert(policy.AlertProcessEnvironment, detail)
		return
	}
	folder, name := path.Split(file)
	if base := path.Base(folder); base == SettingsFolder || folder == "/github/file_commands/" {
		if mode&fileWrite != 0 && p.SettingOpened != nil {
			p.SettingOpened(t, chain, name)
		}
		return
	}
	var users []string
	if i := slices.IndexFunc(credentials, func(c credential) bool { return strings.HasSuffix(file, c.end) }); i >= 0 {
		users = credentials[i].users
	} else if strings.HasPrefix(name, gitCredentials) {
		users = append(git, "node")
	} else {
		// The runner's own. There may be an event about its inode number too.
		if p.Files == nil || !slices.Contains(slices.Collect(maps.Values(p.Files.Secrets)), file) {
			alert(policy.AlertCredentials, redact.Text(file))
		}
		return
	}
	uses := func(pattern string) bool {
		if strings.Contains(pattern, "/") {
			return strings.Contains(path.Clean(chain[0].Binary), pattern)
		}
		ok, _ := path.Match(pattern, program)
		return ok
	}
	if mode&fileRead != 0 && !slices.ContainsFunc(users, uses) {
		alert(policy.AlertCredentials, redact.Text(file))
	}
}

// RunnerCredentials returns the paths of the files that can have those of the
// runner. The policy protect-secrets has them too.
func RunnerCredentials(root string) []string {
	return []string{root + "/.credentials", root + "/.credentials_rsaparams"}
}
