package tetragon

import (
	"cmp"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/cilium/tetragon/api/v1/tetragon"

	"github.com/georgejenkins/ci-guard/internal/monitor"
	"github.com/georgejenkins/ci-guard/internal/policy"
	"github.com/georgejenkins/ci-guard/internal/redact"
)

// CanaryProtocol is an IP protocol number reserved for experiments. The agent
// opens a raw socket with it to check that events still arrive.
const CanaryProtocol = 253

// Handler sends Tetragon events to a monitor.
type Handler struct {
	Monitor *monitor.Monitor
	// Self are the agent's and Tetragon's process IDs, which are left out.
	Self []int
	// Program is the agent's own program. Its other processes are left out too,
	// unless the job's user, which has the ID User, started them.
	Program string
	User    uint32
	// Resolver is an address that only leads to the gateway's DNS server, whose
	// lookups are recorded in another way.
	Resolver netip.AddrPort
	// Runner are the process IDs of the GitHub runner.
	Runner     []int
	protection atomic.Pointer[Protection]
	programs   atomic.Bool // the policy that lists programs reports them
	// Canary is called when the agent's own test event arrives.
	Canary func()
	source atomic.Pointer[Sources]
}

// Sources is told about source files.
type Sources struct {
	// CheckedOut is called when git has written the index of a work tree.
	CheckedOut func(t time.Time, chain monitor.Chain, index string)
	// Changed is called when a file or folder that is being watched is about to
	// change. It gets both names if it is moved.
	Changed func(t time.Time, chain monitor.Chain, paths ...string)
}

// Follow says who is told about source files. It must be called before the
// policies for them are loaded.
func (h *Handler) Follow(s *Sources) { h.source.Store(s) }

// Protect says what the policies that can block are for. It must be called
// before they are loaded.
func (h *Handler) Protect(p *Protection) { h.protection.Store(p) }

var (
	byRuntime = regexp.MustCompile(containerRuntime)
	loader    = regexp.MustCompile(monitor.Loader)
)

// Handle records one event.
func (h *Handler) Handle(res *tetragon.GetEventsResponse) {
	t := time.Now()
	if ts := res.GetTime(); ts != nil {
		t = ts.AsTime()
	}
	switch ev := res.GetEvent().(type) {
	case *tetragon.GetEventsResponse_ProcessExit:
		p := ev.ProcessExit.GetProcess()
		h.Monitor.Exit(t, int(p.GetPid().GetValue()), p.GetExecId())
	case *tetragon.GetEventsResponse_ProcessExec:
		p := ev.ProcessExec.GetProcess()
		if byRuntime.MatchString(ev.ProcessExec.GetParent().GetBinary()) {
			h.Monitor.Enter(t, int(p.GetPid().GetValue()), p.GetDocker())
		}
		if loader.MatchString(p.GetBinary()) {
			args := p.GetArguments()
			if args == "" && strings.Contains(p.GetFlags(), "Args") {
				args = "?" // Tetragon couldn't read them
			}
			h.Monitor.Loaded(t, int(p.GetPid().GetValue()), args)
		}
	case *tetragon.GetEventsResponse_ProcessKprobe:
		h.kprobe(t, ev.ProcessKprobe)
	}
}

func (h *Handler) kprobe(t time.Time, k *tetragon.ProcessKprobe) {
	pid := int(k.GetProcess().GetPid().GetValue())
	args := k.GetArgs()
	if slices.Contains(h.Self, pid) {
		if k.GetFunctionName() == "security_socket_create" && intArg(args, 2) == CanaryProtocol && h.Canary != nil {
			h.Canary()
		}
		return
	}
	if p := k.GetProcess(); h.Program != "" && p.GetBinary() == h.Program && p.GetUid().GetValue() != h.User {
		return
	}
	chain := newChain(k)
	protection := h.protection.Load()
	if protection == nil {
		protection = new(Protection)
	}
	stopped := k.GetAction() == tetragon.KprobeAction_KPROBE_ACTION_OVERRIDE
	if k.GetFunctionName() == "security_bprm_check" {
		s := monitor.Start{
			File: arg(args, 0).GetLinuxBinprmArg().GetPath(), Root: intArg(args, 1) == 0 || intArg(args, 2) == 0,
			Hidden: intArg(args, 3) == 0,
		}
		// The policy that can stop a program tells of it too.
		if k.GetPolicyName() == programsPolicy {
			s.Blocked = stopped
			h.programs.Store(protection.blocksPrograms())
		} else if h.programs.Load() || (protection.Hidden && (s.Hidden || s.File == "")) {
			return
		}
		s.NotAllowed = !protection.Programs.Allows(s.File)
		if s.Hidden || s.File == "" || s.NotAllowed {
			chain[0].Args = redact.Args(chain[0].Binary, k.GetProcess().GetArguments())
		}
		h.Monitor.Exec(t, chain, s)
		return
	}
	// Redact before anything is kept.
	chain[0].Args = redact.Args(chain[0].Binary, k.GetProcess().GetArguments())

	if k.GetPolicyName() == dnsPolicy {
		if s := arg(args, 0).GetSockArg(); s != nil {
			h.dnsSend(t, chain, "tcp", s.GetSaddr(), s.GetSport(), s.GetDaddr(), s.GetDport())
		} else if s := arg(args, 0).GetSkbArg(); s != nil && protocolName(s.GetProtocol()) == "udp" {
			h.dnsSend(t, chain, "udp", s.GetSaddr(), s.GetSport(), s.GetDaddr(), s.GetDport())
		}
		return
	}
	source := h.source.Load()
	if k.GetPolicyName() == checkoutPolicy && source != nil {
		source.CheckedOut(t, chain, arg(args, 1).GetPathArg().GetPath())
		return
	}
	if strings.HasPrefix(k.GetPolicyName(), filesPolicy) && source != nil {
		paths := []string{arg(args, 0).GetPathArg().GetPath()}
		if to := arg(args, 1).GetPathArg(); to != nil {
			paths = append(paths, to.GetPath())
		}
		source.Changed(t, chain, paths...)
		return
	}
	if k.GetPolicyName() == egressPolicy {
		if s, to := arg(args, 0).GetSockArg(), arg(args, 1).GetSockaddrArg(); s != nil && to != nil {
			if server, err := address(to.GetAddr(), to.GetPort()); err == nil {
				h.Monitor.Deny(t, chain, protocolName(s.GetProtocol()), server)
			}
		}
		return
	}
	if k.GetPolicyName() == runnerPolicy {
		if f := protection.Files; f != nil {
			if name, ok := f.Secrets[arg(args, 1).GetSizeArg()]; ok && k.GetFunctionName() == "security_file_open" {
				h.Monitor.Alert(t, chain, policy.AlertCredentials, name, protection.Secrets && stopped)
				return
			}
			paths := []string{arg(args, 0).GetPathArg().GetPath()}
			if to := arg(args, 1).GetPathArg(); to != nil {
				paths = append(paths, to.GetPath())
			}
			f.Changed(t, chain, f.Block && stopped, paths...)
		}
		return
	}
	if k.GetPolicyName() == featuresPolicy {
		detail := "io_uring"
		switch k.GetFunctionName() {
		default:
			if slices.Contains(ringUsers, path.Base(chain[0].Binary)) {
				return
			}
		case "security_create_user_ns":
			detail = "a user namespace"
		case "security_socket_create":
			detail = familyName(intArg(args, 0)) + " socket"
		}
		h.Monitor.Alert(t, chain, policy.AlertKernelFeature, detail, protection.Restrict && stopped)
		return
	}
	blocked := protection.Secrets && stopped
	alert := func(name, detail string) { h.Monitor.Alert(t, chain, name, detail, blocked) }
	switch k.GetFunctionName() {
	case "tcp_connect":
		if s := arg(args, 0).GetSockArg(); s != nil {
			h.connect(t, chain, "tcp", s.GetSaddr(), s.GetSport(), s.GetDaddr(), s.GetDport())
		}
	case "ip_send_skb", "ip6_send_skb":
		if s := arg(args, 0).GetSkbArg(); s != nil {
			h.connect(t, chain, protocolName(s.GetProtocol()), s.GetSaddr(), s.GetSport(), s.GetDaddr(), s.GetDport())
		}
	case "security_socket_create":
		if setsDockerRules(k) {
			return
		}
		alert(policy.AlertRawSocket, socketName(intArg(args, 0)))
	case "security_ptrace_access_check":
		target := int(intArg(args, 0))
		switch {
		case slices.Contains(h.Runner, target):
			alert(policy.AlertRunnerMemory, fmt.Sprintf("process %d", target))
		case slices.Contains(protection.Guard, target):
			alert(policy.AlertTampering, "tried to access the memory of ci-guard")
		case target != pid:
			alert(policy.AlertProcessMemory, fmt.Sprintf("process %d", target))
		}
	case "security_task_kill":
		alert(policy.AlertTampering, fmt.Sprintf("sent signal %d to ci-guard", intArg(args, 1)))
	case "security_bpf":
		alert(policy.AlertEBPF, "")
	case "security_kernel_read_file":
		alert(policy.AlertKernelModule, redact.Text(arg(args, 0).GetFileArg().GetPath()))
	case "security_kernel_load_data":
		alert(policy.AlertKernelModule, "")
	case "security_file_open":
		h.opened(t, chain, k, protection, blocked)
	case "security_socket_connect":
		h.Monitor.DockerClient(t, chain)
	}
}

// setsDockerRules reports whether a process is one that Docker's daemon starts
// to change the firewall, which it does for each network.
func setsDockerRules(k *tetragon.ProcessKprobe) bool {
	p := k.GetParent()
	return p.GetUid().GetValue() == 0 && path.Base(p.GetBinary()) == "dockerd" && k.GetProcess().GetDocker() == ""
}

func (h *Handler) dnsSend(t time.Time, chain monitor.Chain, protocol, from string, fromPort uint32, to string, toPort uint32) {
	client, err1 := address(from, fromPort)
	server, err2 := address(to, toPort)
	if err1 != nil || err2 != nil {
		return
	}
	h.Monitor.DNSSend(t, chain, monitor.Flow{Protocol: protocol, Client: client, Server: server})
}

func (h *Handler) connect(t time.Time, chain monitor.Chain, protocol, from string, fromPort uint32, to string, toPort uint32) {
	if protocol != "tcp" && protocol != "udp" {
		fromPort, toPort = 0, 0
	}
	server, err := address(to, toPort)
	if err != nil {
		return
	}
	// The kernel filter can't see IPv4 loopback written as an IPv6 address.
	// Port 0 means "connect to nothing", which programs use to pick a route.
	if server.Addr().IsLoopback() || (protocol == "udp" && toPort == 0) || server == h.Resolver {
		return
	}
	client, _ := address(from, fromPort) // only used to find the program
	h.Monitor.Connect(t, chain, monitor.Flow{Protocol: protocol, Client: client, Server: server})
}

func address(ip string, port uint32) (netip.AddrPort, error) {
	a, err := netip.ParseAddr(ip)
	return netip.AddrPortFrom(a.Unmap().WithZone(""), uint16(port)), err
}

// newChain lists a process and its ancestors, nearest first, without arguments.
func newChain(k *tetragon.ProcessKprobe) monitor.Chain {
	procs := []*tetragon.Process{k.GetProcess()}
	if p := k.GetParent(); p != nil {
		procs = append(procs, p)
	}
	procs = append(procs, k.GetAncestors()...)
	chain := make(monitor.Chain, 0, len(procs))
	for _, p := range procs {
		chain = append(chain, monitor.Process{
			ExecID:    p.GetExecId(),
			PID:       int(p.GetPid().GetValue()),
			Binary:    p.GetBinary(),
			Start:     p.GetStartTime().AsTime(),
			Container: p.GetDocker(),
		})
	}
	return chain
}

func arg(args []*tetragon.KprobeArgument, i int) *tetragon.KprobeArgument {
	if i < len(args) {
		return args[i]
	}
	return nil
}

func intArg(args []*tetragon.KprobeArgument, i int) int64 {
	switch a := arg(args, i).GetArg().(type) {
	case *tetragon.KprobeArgument_IntArg:
		return int64(a.IntArg)
	case *tetragon.KprobeArgument_UintArg:
		return int64(a.UintArg)
	case *tetragon.KprobeArgument_SizeArg:
		return int64(a.SizeArg)
	case *tetragon.KprobeArgument_LongArg:
		return a.LongArg
	}
	return -1
}

func protocolName(s string) string {
	s = strings.ToLower(strings.TrimPrefix(s, "IPPROTO_"))
	switch s {
	case "":
		return "ip"
	case "icmpv6":
		return "icmp"
	}
	return s
}

// ringUsers are programs that try io_uring whenever they start, and go on
// without it. An alert about each of them would hide the others.
var ringUsers = []string{"node", "dig", "host", "nslookup"}

// familyName names a kind of socket that few programs use.
func familyName(family int64) string {
	names := map[int64]string{17: "a packet", 21: "an RDS", 29: "a CAN", 30: "a TIPC", 31: "a Bluetooth", 38: "a kernel crypto (AF_ALG)", 40: "a VM (AF_VSOCK)", 44: "an XDP"}
	return cmp.Or(names[family], fmt.Sprintf("an unusual (family %d)", family))
}

func socketName(family int64) string {
	if family == 17 {
		return "packet socket"
	}
	return "raw IP socket"
}

// IsRunner reports whether a program is part of the GitHub runner.
func IsRunner(exe string) bool {
	switch path.Base(exe) {
	case "Runner.Worker", "Runner.Listener":
		return true
	}
	return false
}
