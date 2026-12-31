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

// temporaryFolders are the names of the runner's temporary folder: on the VM, in
// a job's container and in the container of an action.
func temporaryFolders(vm string) []string {
	list := []string{"/__w/_temp", "/github/runner_temp"}
	if vm != "" {
		list = append(list, vm)
	}
	return list
}

// watchedEnds returns how the paths of the files with credentials end, in quotes.
func (p *Protection) watchedEnds() []string {
	ends := []string{environment}
	for _, c := range p.credentials() {
		if end := c.Ending(); !slices.Contains(ends, end) {
			ends = append(ends, end)
		}
	}
	list, _ := quote(ends)
	return list
}

func (p *Protection) credentials() []policy.Credential {
	if p.Credentials == nil {
		return policy.CredentialFiles(nil)
	}
	return p.Credentials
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
	list := p.credentials()
	may, watched := policy.MayRead(list, file, chain[0].Binary)
	switch {
	case slices.Contains(RunnerCredentials(p.RunnerRoot), file):
		watched = false // no policy can let a program read these
	case strings.HasPrefix(name, gitCredentials):
		may, watched = slices.Contains([]string{"git", "node"}, program) || strings.HasPrefix(program, "git-"), true
	case !watched && slices.ContainsFunc(list, func(c policy.Credential) bool { return strings.HasSuffix(file, c.Ending()) }):
		return // it only ends like a file in the list, which is all that Tetragon can compare
	}
	if !watched {
		// The runner's own. There may be an event about its inode number too.
		if p.Files == nil || !slices.Contains(slices.Collect(maps.Values(p.Files.Secrets)), file) {
			alert(policy.AlertCredentials, redact.Text(file))
		}
		return
	}
	if mode&fileRead != 0 && !may {
		alert(policy.AlertCredentials, redact.Text(file))
	}
}

// RunnerCredentials returns the paths of the files that can have those of the
// runner. The policy protect-secrets has them too.
func RunnerCredentials(root string) []string {
	return []string{root + "/.credentials", root + "/.credentials_rsaparams"}
}
