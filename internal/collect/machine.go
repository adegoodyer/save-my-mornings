package collect

import (
	"bytes"
	"context"
	_ "embed"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
)

//go:embed machine.sh
var machineScript string

// Machines reads Linux machines: this one, or others over SSH. It uses the ssh command, so
// the user's own config, keys, agent and known hosts all apply.
type Machines struct {
	SSH        string // default "ssh"
	Unattended bool   // fail when a password or passphrase is needed, don't ask
}

// Machine is an inventory with what the fixed checks need.
type Machine struct {
	Inventory
	kernel    string
	arch      string
	loaded    map[string]bool
	builtin   map[string]bool
	loadable  map[string]bool
	blocked   map[string]string // module to the line in modprobe.d that stops it
	refused   map[string]bool   // modules on the kernel's own list, by the exact name it compares
	locked    bool              // no module can be loaded any more
	cpu       map[string]bool
	processes map[string]bool
	listening []string
	node      bool            // a cluster's nodes, of which only the kernel and the processor were read
	partial   bool            // some of those nodes weren't read
	cpuSome   map[string]bool // features that only some of those nodes have
}

// HasSettings reports whether its programs' settings can be read.
func (m *Machine) HasSettings() bool { return m != nil && !m.node }

// Local reads the machine it runs on.
func (m Machines) Local(ctx context.Context) (Machine, error) {
	return read(here(ctx), "this machine")
}

// here runs a script on this machine. In the collector's container, SMM_HOST_ROOT is where the
// machine's own root is mounted. The script runs there so that it reads the machine rather
// than the container: its packages, its programs and its settings.
func here(ctx context.Context) *exec.Cmd {
	if root := os.Getenv("SMM_HOST_ROOT"); root != "" && root != "/" {
		return exec.CommandContext(ctx, "chroot", root, "/bin/sh", "-s")
	}
	return exec.CommandContext(ctx, "sh", "-s")
}

// Remote reads another machine. The host is anything ssh takes, such as a name in its config.
func (m Machines) Remote(ctx context.Context, host string) (Machine, error) {
	cmd, err := m.ssh(ctx, host, "sh -s")
	if err != nil {
		return Machine{}, err
	}
	return read(cmd, host)
}

func (m Machines) ssh(ctx context.Context, host, run string) (*exec.Cmd, error) {
	if host == "" || strings.HasPrefix(host, "-") {
		return nil, fmt.Errorf("%q isn't a host", host)
	}
	command := m.SSH
	if command == "" {
		command = "ssh"
	}
	args := []string{"-T", "-o", "ConnectTimeout=15"}
	if m.Unattended {
		args = append(args, "-o", "BatchMode=yes")
	}
	return exec.CommandContext(ctx, command, append(args, "--", host, run)...), nil
}

func read(cmd *exec.Cmd, name string) (Machine, error) {
	out, err := run(cmd, name)
	if err != nil {
		return Machine{}, err
	}
	return parseMachine(name, out)
}

func run(cmd *exec.Cmd, name string) (string, error) {
	cmd.Stdin = strings.NewReader(machineScript)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s: %w: %s", name, err, lastLine(stderr.String()))
	}
	return stdout.String(), nil
}

// Snapshot runs the machine script here and gives what it printed, for a collector to send.
// The script only collects names and versions, so there's nothing secret in it.
func (m Machines) Snapshot(ctx context.Context) (string, error) {
	return run(here(ctx), "this machine")
}

// ParseMachine reads what the machine script printed on a machine called name.
func ParseMachine(name, out string) (Machine, error) { return parseMachine(name, out) }

var oldKernel = regexp.MustCompile(`^(?:linux-image-(?:unsigned-)?|kernel-core$|kernel$|linux-(?:lts|virt)$)`)

// kernelParts come from the kernel's source, but aren't the kernel.
var kernelParts = regexp.MustCompile(`^(linux-(headers|tools|modules|libc-dev|buildinfo|cloud-tools|doc|source)|kernel-(headers|devel|tools|modules|doc|srpm))`)

func sectionsOf(out string) map[string][]string {
	sections := map[string][]string{}
	section := ""
	for line := range strings.Lines(out) {
		line = strings.TrimRight(line, "\r\n")
		if s, ok := strings.CutPrefix(line, "@@"); ok {
			section = s
			sections[s] = []string{}
		} else if section != "" && strings.TrimSpace(line) != "" {
			sections[section] = append(sections[section], line)
		}
	}
	return sections
}

func parseMachine(name, out string) (Machine, error) {
	sections := sectionsOf(out)
	if sections["end"] == nil {
		return Machine{}, fmt.Errorf("%s: the answer was cut short", name)
	}
	k := sections["kernel"]
	if len(k) != 3 || k[0] != "Linux" {
		return Machine{}, fmt.Errorf("%s isn't a Linux machine", name)
	}

	m := Machine{Inventory: Inventory{Name: name, Collected: time.Now(), OS: osName(sections["os"])}, kernel: k[1], arch: k[2]}
	m.node, m.partial, m.cpuSome = sections["node"] != nil, sections["partial"] != nil, set(sections["cpusome"])
	m.loaded, m.processes = set(sections["loaded"]), set(sections["processes"])
	m.builtin, m.loadable = modules(sections["builtin"]), modules(sections["loadable"])
	m.blocked = map[string]string{}
	for _, l := range sections["modprobe"] {
		f := strings.Fields(l)
		if f[0] == "install" && len(f) > 2 && slices.Contains([]string{"/bin/false", "/bin/true", "/usr/bin/false", "/usr/bin/true"}, f[2]) {
			m.blocked[module(f[1])] = strings.Join(f, " ")
		}
	}
	m.refused = map[string]bool{}
	for _, l := range sections["refused"] {
		if list, ok := strings.CutPrefix(l, "module_blacklist="); ok {
			for _, n := range strings.Split(list, ",") {
				if n != "" {
					m.refused[n] = true
				}
			}
		}
		m.locked = m.locked || l == "modules_disabled=1"
	}
	for _, l := range sections["cpu"] {
		_, flags, _ := strings.Cut(l, ":")
		m.cpu = set(strings.Fields(flags))
	}
	for _, l := range sections["listening"] {
		if proto, addr, ok := strings.Cut(l, "\t"); ok {
			m.listening = append(m.listening, addr+"/"+strings.ToUpper(proto))
		}
	}
	m.readPackages(sections)
	m.Packages = append(m.Packages, m.kernelPackage())
	m.Kernel = &Kernel{Version: m.kernel, Modules: m.use(sections["builtin"], sections["loadable"]), Refused: slices.Sorted(maps.Keys(m.refused))}
	if m.locked {
		m.Kernel.Refused = []string{"every module"}
	}
	for _, p := range sections["loadable"] {
		if line := m.blocked[moduleAt(p)]; line != "" {
			if m.Kernel.Told == nil {
				m.Kernel.Told = map[string]string{}
			}
			m.Kernel.Told[folderOf(p)] = line
		}
	}

	m.Context = []assess.Fact{{Kind: "os", Text: imageOS(m.Inventory, m.arch)}}
	if open := slices.DeleteFunc(slices.Clone(m.listening), loopback); len(open) > 0 {
		m.Context = append(m.Context, assess.Fact{Kind: "exposure", Text: "listens on " + strings.Join(open, ", ") +
			". A firewall may still be in the way"})
	}
	m.findGaps(sections)
	return m, nil
}

func (m *Machine) readPackages(sections map[string][]string) {
	add := func(kind string, f []string, source, packager string) {
		if source == f[0] {
			source = ""
		}
		m.Packages = append(m.Packages, Package{Name: f[0], Version: f[1], Type: kind, Source: source, Packager: packager})
	}
	for _, l := range sections["deb"] {
		if f := strings.Split(l, "\t"); len(f) == 6 && strings.HasPrefix(f[0], "ii") && !kernelParts.MatchString(f[1]) { // installed, not just known about
			add("deb", f[1:], f[3], person(f[4]))
			if f[5] != f[2] {
				m.Packages[len(m.Packages)-1].SourceVersion = f[5]
			}
		}
	}
	for _, l := range sections["rpm"] {
		if f := strings.Split(l, "\t"); len(f) == 4 && !kernelParts.MatchString(f[0]) {
			add("rpm", f, sourceRPM.ReplaceAllString(f[2], ""), f[3])
		}
	}
	for _, l := range sections["apk"] {
		if f := strings.Split(l, "\t"); len(f) == 4 {
			add("apk", f, f[2], person(f[3]))
		}
	}
	for _, l := range sections["snap"] {
		m.SawSnaps = m.SawSnaps || l == "looked"
		if f := strings.Split(l, "\t"); len(f) == 3 {
			add("snap", f, "", strings.TrimRight(f[2], "*✓"))
		}
	}
}

// kernelPackage is the kernel that's running, which isn't always the newest one installed.
func (m *Machine) kernelPackage() Package {
	p := Package{Name: "linux", Version: m.kernel, Type: "kernel", Note: "the kernel that's running"}
	var installed []string
	for _, q := range m.Packages {
		if !oldKernel.MatchString(q.Name) {
			continue
		}
		if strings.HasSuffix(q.Name, m.kernel) || strings.HasPrefix(m.kernel, strings.TrimPrefix(q.Version, "0:")) {
			p.Note += fmt.Sprintf(", from package %s %s", q.Name, q.Version)
			p.Packager = q.Packager
			continue
		}
		if strings.ContainsAny(q.Name, "0123456789") || q.Type == "rpm" {
			installed = append(installed, strings.TrimSpace(q.Name+" "+q.Version))
		}
	}
	if len(installed) > 0 {
		p.Note += ". Also installed but not running: " + strings.Join(installed, "; ")
	}
	return p
}

func (m *Machine) findGaps(sections map[string][]string) {
	if len(sections["deb"])+len(sections["rpm"])+len(sections["apk"]) == 0 {
		m.Gaps = append(m.Gaps, "no package manager was recognised, so its packages aren't known")
	}
	if len(m.loadable) == 0 {
		m.Gaps = append(m.Gaps, "the kernel's list of modules couldn't be read, so only loaded ones are known")
	}
	if len(m.cpu) == 0 {
		m.Gaps = append(m.Gaps, "the CPU's features couldn't be read")
	}
	for _, engine := range []string{"dockerd", "containerd", "conmon"} {
		if m.processes[engine] {
			m.Gaps = append(m.Gaps, "it runs containers ("+engine+"), which aren't covered")
			break
		}
	}
}

// use works out how each folder of the kernel's code is used, from where its modules are.
func (m *Machine) use(builtin, loadable []string) map[string]Use {
	out := map[string]Use{}
	for _, p := range slices.Concat(builtin, loadable) {
		dir, n := folderOf(p), moduleAt(p)
		use := Loadable
		switch {
		case m.loaded[n] || m.builtin[n]:
			use = InUse
		case m.locked || m.refused[n]:
			use = Refused
		case strings.HasPrefix(dir, "drivers/") || strings.HasPrefix(dir, "sound/"):
			use = NoHardware // udev loads a driver when it finds the hardware
		}
		// a folder is as reachable as the most reachable module in it
		if was, ok := out[dir]; !ok || reachable(use) > reachable(was) {
			out[dir] = use
		}
	}
	return out
}

func reachable(u Use) int { return slices.Index([]Use{Refused, NoHardware, Loadable, InUse}, u) }

// folderOf is where a module's source is: net/tls for kernel/net/tls/tls.ko.
func folderOf(p string) string {
	return strings.TrimPrefix(path.Dir(strings.TrimSpace(p)), "kernel/")
}

func moduleAt(p string) string {
	n, _, _ := strings.Cut(path.Base(strings.TrimSpace(p)), ".ko")
	return module(n)
}

// The fixed checks. Each answers one question about the machine, as a fact.

// butSome keeps a fact about some nodes from being taken for one about all of them.
func (m Machine) butSome() string {
	if m.partial {
		return " (on the nodes that were read, which isn't all of them)"
	}
	return ""
}

// Module says whether a kernel module is loaded, or could be.
func (m Machine) Module(name string) assess.Fact {
	n := module(name)
	text := ""
	switch {
	case m.loaded[n] && m.blocked[n] != "":
		// the block came too late, or something loaded it without reading modprobe.d
		text = "is loaded, even though modprobe is told not to load it: " + m.blocked[n]
	case m.loaded[n]:
		text = "is loaded"
	case m.builtin[n]:
		text = "is built into the kernel"
	case m.locked || m.refused[n]:
		text = "is not loaded and the kernel refuses to load it, until it's started without that setting"
	case m.blocked[n] != "":
		text = "is not loaded. modprobe is told not to load it: " + m.blocked[n]
	case len(m.loadable) == 0:
		text = "is not loaded. Whether it could be isn't known"
	case m.loadable[n]:
		text = "is not loaded, but this kernel has it and could load it"
	default:
		text = "is not loaded and this kernel doesn't have it"
	}
	return assess.Fact{Kind: "module", Text: "kernel module " + n + " " + text + m.butSome()}
}

// CPUFeature says whether the processor has a feature, by its name in /proc/cpuinfo.
func (m Machine) CPUFeature(name string) assess.Fact {
	text := "is not present"
	switch {
	case len(m.cpu) == 0:
		text = "isn't known: the CPU's features couldn't be read"
	case m.cpu[strings.ToLower(name)]:
		text = "is present"
	case m.cpuSome[strings.ToLower(name)]:
		text = "is present on some of the nodes"
	}
	return assess.Fact{Kind: "cpu", Text: fmt.Sprintf("%s CPU feature %s %s", m.arch, strings.ToLower(name), text) + m.butSome()}
}

// Process says whether a program is running, by name. Linux cuts names to 15 characters.
func (m Machine) Process(name string) assess.Fact {
	short := path.Base(name)
	if len(short) > 15 {
		short = short[:15]
	}
	text := "is not running"
	switch {
	case m.node:
		text = "may be running on the nodes: their programs aren't read"
	case m.processes[short]:
		text = "is running"
	}
	return assess.Fact{Kind: "process", Text: name + " " + text}
}

// Port says where the machine listens on a port.
func (m Machine) Port(port int) assess.Fact {
	if m.node {
		return assess.Fact{Kind: "exposure", Text: fmt.Sprintf("whether the nodes listen on port %d isn't known", port)}
	}
	var on []string
	for _, l := range m.listening {
		addr, _, _ := strings.Cut(l, "/")
		if strings.HasSuffix(addr, ":"+strconv.Itoa(port)) {
			on = append(on, l)
		}
	}
	if len(on) == 0 {
		return assess.Fact{Kind: "exposure", Text: fmt.Sprintf("nothing was seen listening on port %d", port)}
	}
	return assess.Fact{Kind: "exposure", Text: "listens on " + strings.Join(on, ", ")}
}

func loopback(addr string) bool {
	return strings.HasPrefix(addr, "127.") || strings.HasPrefix(addr, "[::1]")
}

func osName(lines []string) string {
	values := map[string]string{}
	for _, l := range lines {
		k, v, _ := strings.Cut(l, "=")
		values[k] = strings.Trim(v, `"'`)
	}
	if values["PRETTY_NAME"] != "" {
		return values["PRETTY_NAME"]
	}
	return strings.TrimSpace(values["NAME"] + " " + values["VERSION"])
}

func set(lines []string) map[string]bool {
	s := map[string]bool{}
	for _, l := range lines {
		s[strings.TrimSpace(l)] = true
	}
	return s
}

// modules turns paths like kernel/net/tls/tls.ko.zst into names.
func modules(paths []string) map[string]bool {
	s := map[string]bool{}
	for _, p := range paths {
		n, _, _ := strings.Cut(path.Base(p), ".ko")
		s[module(n)] = true
	}
	return s
}

// module gives a module's name as the kernel does: files may have - where it has _.
func module(name string) string { return strings.ReplaceAll(strings.TrimSpace(name), "-", "_") }
