package docker

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/api/types/volume"
)

// A container's root user is the VM's root user, held back by Docker's default
// limits. The functions here let a job change only the settings that keep those
// limits. Whatever isn't known here is refused.

const maxBody = 4 << 20

// refused is a reason that the job gets to see.
type refused struct{ reason string }

func (r refused) Error() string { return r.reason }

func refusef(format string, args ...any) error { return refused{fmt.Sprintf(format, args...)} }

// decode reads a request into Docker's own type. Only what fits into it is
// passed on, so Docker can't read the request in another way.
func decode[T any](body io.Reader) (*T, error) {
	data, err := io.ReadAll(io.LimitReader(body, maxBody+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBody {
		return nil, refusef("the request is too large")
	}
	v := new(T)
	if err := json.Unmarshal(data, v); err != nil {
		return nil, refusef("the request can't be read: %v", err)
	}
	return v, nil
}

// options are the command line's names for settings that jobs try to use.
var options = map[string]string{
	"Privileged": "--privileged", "CapAdd": "--cap-add", "Devices": "--device", "DeviceCgroupRules": "--device-cgroup-rule", "DeviceRequests": "--gpus",
	"SecurityOpt": "--security-opt", "NetworkMode": "--network", "PidMode": "--pid", "IpcMode": "--ipc", "UTSMode": "--uts", "UsernsMode": "--userns",
	"CgroupnsMode": "--cgroupns", "CgroupParent": "--cgroup-parent", "Runtime": "--runtime", "Sysctls": "--sysctl", "LogConfig": "--log-driver",
	"VolumeDriver": "--volume-driver", "MaskedPaths": "--security-opt systempaths", "ReadonlyPaths": "--security-opt systempaths", "Annotations": "--annotation",
}

// hints say what to do instead.
var hints = map[string]string{
	"NetworkMode": "Publish ports with -p instead.",
	"IpcMode":     "Use --shm-size for more shared memory.",
}

// difference returns the name of the first field that differs, or nothing.
func difference(a, b any) string {
	x, y := reflect.ValueOf(a), reflect.ValueOf(b)
	for i := range x.NumField() {
		f := x.Type().Field(i)
		switch {
		case f.Anonymous && f.Type.Kind() == reflect.Struct:
			if name := difference(x.Field(i).Interface(), y.Field(i).Interface()); name != "" {
				return name
			}
		case x.Field(i).IsZero() && y.Field(i).IsZero():
		case (f.Type.Kind() == reflect.Slice || f.Type.Kind() == reflect.Map) && x.Field(i).Len() == 0 && y.Field(i).Len() == 0 && !unmasks(f.Name):
		case !reflect.DeepEqual(x.Field(i).Interface(), y.Field(i).Interface()):
			return f.Name
		}
	}
	return ""
}

// unmasks reports whether an empty list differs from none. It then takes away
// the protection of /proc and /sys.
func unmasks(field string) bool { return field == "MaskedPaths" || field == "ReadonlyPaths" }

func refuseField(name string) error {
	if name == "" {
		return nil
	}
	option := options[name]
	if option == "" {
		option = "the setting " + name
	}
	return refused{strings.TrimSpace(fmt.Sprintf("this value of %s isn't allowed, because it can weaken what keeps a container apart from the VM. %s", option, hints[name]))}
}

// defaultCaps are what Docker gives every container.
var defaultCaps = []string{
	"AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD", "NET_BIND_SERVICE", "NET_RAW", "SETFCAP", "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT",
}

func oneOf[T comparable](v T, allowed ...T) T {
	if slices.Contains(allowed, v) {
		return v
	}
	var zero T
	return zero
}

// filterList and filterMap keep the entries that are allowed.
func filterList(list []string, allowed func(string) bool) (out []string) {
	for _, s := range list {
		if allowed(s) {
			out = append(out, s)
		}
	}
	return out
}

func filterMap(m map[string]string, allowed func(key, value string) bool) map[string]string {
	out := make(map[string]string)
	for k, v := range m {
		if allowed(k, v) {
			out[k] = v
		}
	}
	return out
}

func safeResources(r container.Resources) container.Resources {
	return container.Resources{
		CPUShares: r.CPUShares, Memory: r.Memory, NanoCPUs: r.NanoCPUs, BlkioWeight: r.BlkioWeight,
		CPUPeriod: r.CPUPeriod, CPUQuota: r.CPUQuota, CPURealtimePeriod: r.CPURealtimePeriod, CPURealtimeRuntime: r.CPURealtimeRuntime,
		CpusetCpus: r.CpusetCpus, CpusetMems: r.CpusetMems, MemoryReservation: r.MemoryReservation, MemorySwap: r.MemorySwap,
		MemorySwappiness: r.MemorySwappiness, OomKillDisable: r.OomKillDisable, PidsLimit: r.PidsLimit, Ulimits: r.Ulimits,
	}
}

// joinsContainer matches modes such as container:NAME. Every container has
// these limits, so sharing with one adds nothing.
func joinsContainer(mode string) bool { return strings.HasPrefix(mode, "container:") }

// checkHost returns what is wrong with a container's settings, other than its
// network, binds and mounts.
func checkHost(h container.HostConfig) error {
	safe := container.HostConfig{
		Binds: h.Binds, ContainerIDFile: h.ContainerIDFile, NetworkMode: h.NetworkMode, PortBindings: h.PortBindings, RestartPolicy: h.RestartPolicy,
		AutoRemove: h.AutoRemove, VolumesFrom: h.VolumesFrom, ConsoleSize: h.ConsoleSize, Mounts: h.Mounts,
		VolumeDriver: oneOf(h.VolumeDriver, "local"),
		LogConfig:    h.LogConfig,

		CapAdd: filterList(h.CapAdd, func(c string) bool {
			return slices.Contains(defaultCaps, strings.TrimPrefix(strings.ToUpper(c), "CAP_"))
		}),
		CapDrop: h.CapDrop, DNS: h.DNS, DNSOptions: h.DNSOptions, DNSSearch: h.DNSSearch, ExtraHosts: h.ExtraHosts, GroupAdd: h.GroupAdd,
		CgroupnsMode: oneOf(h.CgroupnsMode, "private"),
		IpcMode:      oneOf(h.IpcMode, "none", "private", "shareable"),
		// The VM's user namespace is the default, and has no effect of its own.
		UsernsMode: oneOf(h.UsernsMode, "host"),
		Links:      h.Links, OomScoreAdj: h.OomScoreAdj, PublishAllPorts: h.PublishAllPorts, ReadonlyRootfs: h.ReadonlyRootfs,
		SecurityOpt: filterList(h.SecurityOpt, func(s string) bool {
			return slices.Contains([]string{"no-new-privileges", "no-new-privileges:true", "no-new-privileges=true", "seccomp=builtin", "apparmor=docker-default", "label=disable", "label:disable"}, s)
		}),
		StorageOpt: filterMap(h.StorageOpt, func(k, _ string) bool { return k == "size" }),
		Tmpfs:      h.Tmpfs, ShmSize: h.ShmSize, Umask: h.Umask, Init: h.Init,
		// The others belong to the whole VM. Docker checks that too.
		Sysctls:   filterMap(h.Sysctls, func(k, _ string) bool { return strings.HasPrefix(k, "net.") }),
		Runtime:   oneOf(h.Runtime, "runc", "io.containerd.runc.v2"),
		Isolation: oneOf(h.Isolation, "default"),
		Resources: safeResources(h.Resources),
	}
	if joinsContainer(string(h.IpcMode)) {
		safe.IpcMode = h.IpcMode
	}
	if joinsContainer(string(h.PidMode)) {
		safe.PidMode = h.PidMode
	}
	// The other drivers make the daemon send logs elsewhere.
	if !slices.Contains([]string{"", "none", "local", "json-file", "journald"}, h.LogConfig.Type) {
		safe.LogConfig = container.LogConfig{}
	}
	return refuseField(difference(h, safe))
}

// rewriter changes requests so that what was checked is what Docker uses.
type rewriter struct {
	// pin returns another path for a file or folder of the VM. It leads to the
	// same place, but a job can't make it lead elsewhere. readOnly is what the
	// job asked for. create makes a folder if there is nothing yet.
	pin func(path string, readOnly, create bool) (newPath string, nowReadOnly bool, err error)
	// bridge reports whether a network keeps its containers behind the VM's
	// firewall.
	bridge func(network string) (bool, error)
}

func (w *rewriter) create(c *container.CreateRequest) error {
	if c.HostConfig == nil {
		c.HostConfig = new(container.HostConfig)
	}
	if c.Config == nil {
		c.Config = new(container.Config)
	}
	h := c.HostConfig
	if err := checkHost(*h); err != nil {
		return err
	}
	if mode := string(h.NetworkMode); !joinsContainer(mode) {
		if err := w.checkNetwork(mode); err != nil {
			return err
		}
	}
	if c.NetworkingConfig != nil {
		for name, e := range c.NetworkingConfig.EndpointsConfig {
			if err := errors.Join(w.checkNetwork(name), checkEndpoint(e)); err != nil {
				return err
			}
		}
	}
	for i, b := range h.Binds {
		var err error
		if h.Binds[i], err = w.bind(b); err != nil {
			return err
		}
	}
	for i := range h.Mounts {
		if err := w.mount(&h.Mounts[i]); err != nil {
			return err
		}
	}
	return nil
}

func (w *rewriter) checkNetwork(name string) error {
	switch name {
	case "host":
		return refuseField("NetworkMode")
	case "", "default", "bridge", "none":
		return nil
	}
	ok, err := w.bridge(name)
	if err != nil {
		return err
	}
	if !ok {
		return refusef("the network %q isn't allowed, because its containers aren't behind the VM's firewall. Use a bridge network", name)
	}
	return nil
}

func checkEndpoint(e *network.EndpointSettings) error {
	if e != nil && len(e.DriverOpts) > 0 {
		return refusef("driver options for a container's network aren't allowed")
	}
	return nil
}

// bindOptions can follow the paths in a bind. The first ones don't change what
// is mounted.
var bindOptions = []string{"rw", "ro", "z", "Z", "nocopy", "cached", "delegated", "consistent", "default", "private", "rprivate", "slave", "rslave"}

// bind checks one SOURCE:TARGET[:OPTIONS].
func (w *rewriter) bind(s string) (string, error) {
	parts := strings.Split(s, ":")
	if len(parts) < 2 || len(parts) > 3 || !strings.HasPrefix(parts[0], "/") {
		return s, nil // a volume, or something that Docker refuses
	}
	var opts []string
	if len(parts) == 3 {
		opts = strings.Split(parts[2], ",")
	}
	for _, o := range opts {
		if !slices.Contains(bindOptions, o) {
			return "", refusef("the option %q in -v %s isn't allowed", o, s)
		}
	}
	path, readOnly, err := w.pin(parts[0], slices.Contains(opts, "ro"), true)
	if err != nil {
		return "", err
	}
	if readOnly && !slices.Contains(opts, "ro") {
		opts = append(slices.DeleteFunc(opts, func(o string) bool { return o == "rw" }), "ro")
	}
	if len(opts) == 0 {
		return path + ":" + parts[1], nil
	}
	return path + ":" + parts[1] + ":" + strings.Join(opts, ","), nil
}

func (w *rewriter) mount(m *mount.Mount) error {
	switch m.Type {
	case mount.TypeTmpfs, mount.TypeImage:
		return nil
	case mount.TypeVolume:
		if o := m.VolumeOptions; o != nil && o.DriverConfig != nil {
			return checkDriver(o.DriverConfig.Name, o.DriverConfig.Options)
		}
		return nil
	case mount.TypeBind:
	default:
		return refusef("mounts of the type %q aren't allowed", m.Type)
	}
	if o := m.BindOptions; o != nil {
		if !slices.Contains([]mount.Propagation{"", mount.PropagationPrivate, mount.PropagationRPrivate, mount.PropagationSlave, mount.PropagationRSlave}, o.Propagation) {
			return refusef("the mount propagation %q isn't allowed", o.Propagation)
		}
	}
	path, readOnly, err := w.pin(m.Source, m.ReadOnly, m.BindOptions != nil && m.BindOptions.CreateMountpoint)
	if err != nil {
		return err
	}
	m.Source, m.ReadOnly = path, readOnly || m.ReadOnly
	return nil
}

// checkDriver checks a volume's driver. The local one can mount any device or
// folder of the VM.
func checkDriver(name string, opts map[string]string) error {
	if name != "" && name != "local" {
		return refusef("the volume driver %q isn't allowed", name)
	}
	if len(opts) > 0 && opts["type"] != "tmpfs" {
		return refusef("options for volumes aren't allowed, except for type=tmpfs. Mount a folder with -v instead")
	}
	return nil
}

func checkVolume(v *volume.CreateRequest) error {
	if v.ClusterVolumeSpec != nil {
		return refusef("cluster volumes aren't allowed")
	}
	return checkDriver(v.Driver, v.DriverOpts)
}

// bridgeOptions are safe for the job to choose.
var bridgeOptions = []string{
	"com.docker.network.bridge.enable_icc", "com.docker.network.bridge.enable_ip_masquerade", "com.docker.network.bridge.host_binding_ipv4",
	"com.docker.network.bridge.name", "com.docker.network.container_iface_prefix", "com.docker.network.driver.mtu",
}

var bridgeName = regexp.MustCompile(`^[a-zA-Z][\w.-]{0,14}$`)

// checkCreateNetwork allows bridges only. The other kinds send their traffic
// past the VM's firewall.
func checkCreateNetwork(n *network.CreateRequest) error {
	if n.Driver != "" && n.Driver != "bridge" {
		return refusef("networks with the driver %q aren't allowed, because their containers aren't behind the VM's firewall. Use the driver bridge", n.Driver)
	}
	if n.Ingress || n.ConfigOnly || n.ConfigFrom != nil || (n.Scope != "" && n.Scope != "local") {
		return refusef("networks for swarms, and those made from other networks, aren't allowed")
	}
	for k, v := range n.Options {
		if !slices.Contains(bridgeOptions, k) {
			return refusef("the network option %q isn't allowed", k)
		}
		if k == "com.docker.network.bridge.name" && (!bridgeName.MatchString(v) || strings.HasPrefix(v, "ci-guard")) {
			return refusef("the bridge name %q isn't allowed", v)
		}
	}
	if n.IPAM == nil {
		return nil
	}
	if (n.IPAM.Driver != "" && n.IPAM.Driver != "default") || len(n.IPAM.Options) > 0 {
		return refusef("another driver for a network's addresses isn't allowed")
	}
	for _, c := range n.IPAM.Config {
		// Otherwise the VM would send traffic for part of the internet to
		// this network's containers.
		if c.Subnet.IsValid() && !isPrivate(c.Subnet) {
			return refusef("the network %s isn't allowed, because it isn't private", c.Subnet)
		}
	}
	return nil
}

var privateNetworks = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("fc00::/7"),
}

func isPrivate(p netip.Prefix) bool {
	return slices.ContainsFunc(privateNetworks, func(n netip.Prefix) bool { return n.Bits() <= p.Bits() && n.Contains(p.Addr()) })
}

// addCertificates makes the container's programs accept the gateway.
func (f *Filter) addCertificates(c *container.CreateRequest) {
	if len(f.Env) == 0 {
		return
	}
	if c.Config == nil {
		c.Config = new(container.Config)
	}
	if c.HostConfig == nil {
		c.HostConfig = new(container.HostConfig)
	}
	set := make(map[string]bool)
	for i, e := range c.Config.Env {
		name, value, _ := strings.Cut(e, "=")
		set[name] = true
		if own := f.HostEnv[name]; own != "" && value == own && f.Env[name] != "" {
			c.Config.Env[i] = name + "=" + f.Env[name]
		}
	}
	for _, name := range slices.Sorted(maps.Keys(f.Env)) {
		if !set[name] {
			c.Config.Env = append(c.Config.Env, name+"="+f.Env[name])
		}
	}
	c.HostConfig.Mounts = append(c.HostConfig.Mounts, mount.Mount{Type: mount.TypeBind, Source: f.Certificates, Target: CertificatesDir, ReadOnly: true})
}
