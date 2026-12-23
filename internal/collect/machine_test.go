package collect

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func machine(t *testing.T, file string) Machine {
	t.Helper()
	b, err := os.ReadFile("testdata/" + file)
	if err != nil {
		t.Fatal(err)
	}
	m, err := parseMachine("example", string(b))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestMachinePackages(t *testing.T) {
	for _, tt := range []struct{ file, name, want string }{
		{"machine-ubuntu.txt", "openssl", "libssl3t64 3.0.13-0ubuntu3.6 (deb package, on Ubuntu 24.04.5 LTS, from source package openssl, packaged by Ubuntu Developers)"},
		{"machine-ubuntu.txt", "nginx", "nginx 1.30.2-1~noble (deb package, on Ubuntu 24.04.5 LTS, packaged by NGINX Packaging)"},
		{"machine-ubuntu.txt", "lxd", "lxd 5.21.4-1374f39 (snap, packaged by canonical)"},
		{"machine-alpine.txt", "openssl", "libssl3 3.5.9-r0 (apk package, on Alpine Linux v3.22, from source package openssl, packaged by Natanael Copa)"},
		{"machine-rocky.txt", "openssl", "openssl-libs 1:3.5"},
		{"machine-rocky.txt", "glibc", "(rpm package, on Rocky Linux 9."},
	} {
		if got := facts(machine(t, tt.file).Inventory, tt.name); !strings.Contains(got, tt.want) {
			t.Errorf("%s in %s: no %q in:\n%s", tt.name, tt.file, tt.want, got)
		}
	}
}

func TestMachineContext(t *testing.T) {
	got := facts(machine(t, "machine-ubuntu.txt").Inventory, "nginx")
	for _, want := range []string{
		"os: Ubuntu 24.04.5 LTS, x86_64, C library libc6 2.39-0ubuntu8.6",
		"exposure: listens on 0.0.0.0:443/TCP, [::]:22/TCP. A firewall",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "5432") || strings.Contains(got, "631") {
		t.Errorf("ports only this machine can reach were listed:\n%s", got)
	}
}

// A fix that's installed does nothing until the machine restarts.
func TestRunningKernelIsNotTheNewest(t *testing.T) {
	got := facts(machine(t, "machine-ubuntu.txt").Inventory, "linux")
	for _, want := range []string{
		"linux 6.8.0-155-generic (Ubuntu 24.04.5 LTS, packaged by Canonical Kernel Team, the kernel that's running, from package linux-image-6.8.0-155-generic 6.8.0-155.155",
		"Also installed but not running: linux-image-6.8.0-160-generic 6.8.0-160.160",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "6.8.0-31") {
		t.Errorf("a kernel that was removed is listed:\n%s", got)
	}
}

func TestChecks(t *testing.T) {
	m := machine(t, "machine-ubuntu.txt")
	bare := machine(t, "machine-alpine.txt")
	for _, tt := range []struct{ got, want string }{
		{m.Module("tls").Text, "kernel module tls is loaded"},
		{m.Module("ext4").Text, "kernel module ext4 is built into the kernel"},
		{m.Module("mlx5-ib").Text, "kernel module mlx5_ib is not loaded, but this kernel has it and could load it"},
		// blacklist doesn't stop another module, or a person, loading it
		{m.Module("bonding").Text, "kernel module bonding is not loaded, but this kernel has it and could load it"},
		{m.Module("udf").Text, "kernel module udf is not loaded. modprobe is told not to load it: install udf /bin/false"},
		{m.Module("usb_storage").Text, "modprobe is told not to load it: install usb-storage /bin/true"},
		{m.Module("snd").Text, "kernel module snd is not loaded and this kernel doesn't have it"},
		{bare.Module("tls").Text, "Whether it could be isn't known"},
		{m.CPUFeature("AVX512_VBMI").Text, "x86_64 CPU feature avx512_vbmi is present"},
		{m.CPUFeature("amx_tile").Text, "x86_64 CPU feature amx_tile is not present"},
		{bare.CPUFeature("avx2").Text, "isn't known"},
		{m.Process("nginx").Text, "nginx is running"},
		{m.Process("/usr/lib/systemd/systemd-resolved").Text, "systemd-resolved is running"}, // cut to 15 characters
		{m.Process("php-fpm").Text, "php-fpm is not running"},
		{m.Port(22).Text, "listens on [::]:22/TCP"},
		{m.Port(5432).Text, "listens on 127.0.0.1:5432/TCP"},
		{m.Port(43).Text, "nothing was seen listening on port 43"},
	} {
		if !strings.Contains(tt.got, tt.want) {
			t.Errorf("got %q, want %q", tt.got, tt.want)
		}
	}
}

func TestABlockThatDidntWorkIsNamed(t *testing.T) {
	b, err := os.ReadFile("testdata/machine-ubuntu.txt")
	if err != nil {
		t.Fatal(err)
	}
	m, err := parseMachine("example", strings.Replace(string(b), "@@modprobe\n", "@@modprobe\ninstall tls /bin/false\n", 1))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := m.Module("tls").Text, "kernel module tls is loaded, even though modprobe is told not to load it: install tls /bin/false"; got != want {
		t.Errorf("got %q", got)
	}
}

func TestKernelUse(t *testing.T) {
	k := machine(t, "machine-ubuntu.txt").Kernel
	want := map[string]Use{
		"net/tls": InUse, "fs/ext4": InUse,
		"drivers/net/bonding": NoHardware, "drivers/infiniband/hw/mlx5": NoHardware,
		"fs/udf": Loadable, // modprobe is told not to, which isn't proof
	}
	if k.Version != "6.8.0-155-generic" || len(k.Modules) != len(want) {
		t.Errorf("got %+v", k)
	}
	for dir, use := range want {
		if k.Modules[dir] != use {
			t.Errorf("%s: got %q, want %q", dir, k.Modules[dir], use)
		}
	}
	if k := machine(t, "machine-alpine.txt").Kernel; len(k.Modules) != 0 {
		t.Errorf("it says it knows about modules: %+v", k)
	}
}

func TestMachineGaps(t *testing.T) {
	if got := machine(t, "machine-ubuntu.txt").Gaps; !slices.Equal(got, []string{"it runs containers (dockerd), which aren't covered"}) {
		t.Errorf("ubuntu: %q", got)
	}
	if got := strings.Join(machine(t, "machine-alpine.txt").Gaps, "\n"); !strings.Contains(got, "list of modules") || !strings.Contains(got, "CPU") {
		t.Errorf("alpine: %q", got)
	}
}

// Half an answer would look like a machine with less on it.
func TestBadAnswersAreErrors(t *testing.T) {
	for _, tt := range []struct{ out, want string }{
		{"", "cut short"},
		{"@@os\n@@kernel\nLinux\n6.8.0\nx86_64\n@@deb\nii \tnginx", "cut short"},
		{"@@kernel\nDarwin\n25.0.0\narm64\n@@end\n", "isn't a Linux machine"},
		{"Welcome!\n@@kernel\n@@end\n", "isn't a Linux machine"},
	} {
		if _, err := parseMachine("example", tt.out); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%q: got %v, want %q", tt.out, err, tt.want)
		}
	}
}

func TestLocal(t *testing.T) {
	m, err := Machines{}.Local(t.Context())
	if runtime.GOOS != "linux" {
		if err == nil {
			t.Error("read a machine that isn't Linux")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if m.OS == "" || len(m.Packages) < 2 || m.kernel == "" {
		t.Errorf("os %q, kernel %q, %d packages", m.OS, m.kernel, len(m.Packages))
	}
}

func TestRemoteUsesSSH(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	answer, err := filepath.Abs("testdata/machine-ubuntu.txt")
	if err != nil {
		t.Fatal(err)
	}
	ssh := filepath.Join(dir, "ssh")
	if err := os.WriteFile(ssh, []byte("#!/bin/sh\necho \"$@\" > '"+log+"'; cat >> '"+log+"'; cat '"+answer+"'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	m, err := Machines{SSH: ssh, Unattended: true}.Remote(t.Context(), "monitor")
	if err != nil || m.Name != "monitor" || m.kernel != "6.8.0-155-generic" {
		t.Fatalf("got %q, %q, %v", m.Name, m.kernel, err)
	}
	b, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	args, script, _ := strings.Cut(string(b), "\n")
	if args != "-T -o ConnectTimeout=15 -o BatchMode=yes -- monitor sh -s" {
		t.Errorf("ssh was run with %q", args)
	}
	if script != machineScript {
		t.Error("something other than the script was sent")
	}
	for _, host := range []string{"", "-oProxyCommand=evil"} {
		if _, err := (Machines{SSH: ssh}).Remote(t.Context(), host); err == nil || !strings.Contains(err.Error(), "isn't a host") {
			t.Errorf("%q: got %v", host, err)
		}
	}
}

// The script must only read. These would change something.
func TestScriptOnlyReads(t *testing.T) {
	for line := range strings.Lines(machineScript) {
		code := strings.ReplaceAll(strings.ReplaceAll(line, "2>/dev/null", ""), ">/dev/null 2>&1", "")
		code = strings.ReplaceAll(code, "NR > 1", "")
		if strings.HasPrefix(strings.TrimSpace(code), "#") {
			continue
		}
		for _, bad := range []string{">", "sudo", "rm ", "tee", "modprobe -", "sysctl", "mktemp", "curl", "wget"} {
			if strings.Contains(code, bad) {
				t.Errorf("%q has %q", strings.TrimSpace(line), bad)
			}
		}
	}
}

func TestKernelHeadersArentTheKernel(t *testing.T) {
	b, err := os.ReadFile("testdata/machine-ubuntu.txt")
	if err != nil {
		t.Fatal(err)
	}
	m, err := parseMachine("example", strings.Replace(string(b), "@@deb\n", "@@deb\nii \tlinux-headers-6.8.0-155\t6.8.0-155.155\tlinux\tX <x>\t6.8.0-155.155\nii \tlinux-libc-dev\t6.8.0-155.155\tlinux\tX <x>\t6.8.0-155.155\n", 1))
	if err != nil {
		t.Fatal(err)
	}
	if got := facts(m.Inventory, "linux"); strings.Contains(got, "headers") || strings.Contains(got, "libc-dev") {
		t.Errorf("got:\n%s", got)
	}
}

// A block is only as good as what it blocks, so each way that one could fail has a case.
func TestWhatTheKernelRefuses(t *testing.T) {
	const modules = "@@loadable\nkernel/net/tls/tls.ko.zst\nkernel/net/netfilter/nf_tables.ko\nkernel/net/netfilter/nft_ct.ko\nkernel/drivers/net/tun.ko\n"
	read := func(loaded, refused, modprobe string) Machine {
		t.Helper()
		m, err := parseMachine("x", "@@kernel\nLinux\n6.18.33\nx86_64\n@@loaded\n"+loaded+"\n@@builtin\nkernel/fs/ext4/ext4.ko\n"+modules+"@@modprobe\n"+modprobe+"\n@@refused\n"+refused+"\n@@end")
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	for _, tt := range []struct {
		name, loaded, refused, folder string
		want                          Use
	}{
		{"refused", "", "module_blacklist=tls", "net/tls", Refused},
		{"one of several", "", "module_blacklist=foo,tls,bar", "net/tls", Refused},
		{"loaded before it was refused", "tls", "module_blacklist=tls", "net/tls", InUse},
		{"part of another name", "", "module_blacklist=tls_old", "net/tls", Loadable},
		{"one of two in the folder", "", "module_blacklist=nf_tables", "net/netfilter", Loadable},
		{"both in the folder", "", "module_blacklist=nf_tables,nft_ct", "net/netfilter", Refused},
		{"with a dash, which the kernel doesn't take for the same", "", "module_blacklist=nf-tables,nft-ct", "net/netfilter", Loadable},
		{"built in", "", "module_blacklist=ext4", "fs/ext4", InUse},
		{"no module may be loaded", "", "modules_disabled=1", "net/tls", Refused},
		{"any module may be loaded", "", "modules_disabled=0", "net/tls", Loadable},
		{"nothing said", "", "", "net/tls", Loadable},
	} {
		if got := read(tt.loaded, tt.refused, "").Kernel.Modules[tt.folder]; got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
	if got := read("", "module_blacklist=tls", "").Module("tls").Text; !strings.Contains(got, "the kernel refuses to load it") {
		t.Errorf("got %q", got)
	}
	// modprobe is only one way to load a module, and this has failed on a real machine
	k := read("", "", "install tls /bin/false").Kernel
	if k.Modules["net/tls"] != Loadable || k.Told["net/tls"] != "install tls /bin/false" || len(k.Refused) != 0 {
		t.Errorf("got %+v", k)
	}
}

func TestSnapsWereLookedFor(t *testing.T) {
	for said, want := range map[string]bool{"": false, "looked\n": true, "looked\nlxd\t5.21\tcanonical\n": true} {
		m, err := parseMachine("x", "@@kernel\nLinux\n6.18.33\nx86_64\n@@snap\n"+said+"@@end")
		if err != nil || m.SawSnaps != want || slices.ContainsFunc(m.Packages, func(p Package) bool { return p.Type == "snap" }) != strings.Contains(said, "lxd") {
			t.Errorf("%q: looked %t, %v, %+v", said, m.SawSnaps, err, m.Packages)
		}
	}
}

// In the collector's container the script runs in the machine's root, mounted at SMM_HOST_ROOT.
func TestTheScriptRunsInTheMachinesRoot(t *testing.T) {
	t.Setenv("SMM_HOST_ROOT", "/host")
	if c := here(t.Context()); strings.Join(c.Args, " ") != "chroot /host /bin/sh -s" {
		t.Errorf("in a container: %q", c.Args)
	}
	t.Setenv("SMM_HOST_ROOT", "")
	if c := here(t.Context()); strings.Join(c.Args, " ") != "sh -s" {
		t.Errorf("on the machine: %q", c.Args)
	}
}
