package match

import (
	"slices"
	"strings"
	"testing"

	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/cve"
)

// Dirty Wrap's record: from 4.20, fixed in 6.1.195, 6.6.165, 6.12.122, 6.18.68, 7.3.9 and 7.4-rc6.
func TestKernelFixed(t *testing.T) {
	r := record(t, "replay/dirty-wrap/cve-1.json")
	for _, tt := range []struct {
		version string
		fixed   bool
		fix     string
	}{
		{"6.18.65-talos", false, "6.18.68"},
		{"6.18.33.2-microsoft-standard-WSL2", false, "6.18.68"},
		{"6.18.68", true, ""},
		{"6.18.70-talos", true, ""},
		{"6.1.0-50-amd64", false, "6.1.195"},
		{"7.5.1", true, ""},
		{"7.0.14-33-pve", false, ""}, // a series with no fix listed
		{"4.19.300", true, ""},       // before the fault

		{"4.18.0-553.el8_10.x86_64", false, ""}, // Red Hat added the fault to it
		{"6.12.130-1.el10.x86_64", false, ""},   // and numbers its own way
		{"6.8.0-155-generic", false, ""},
		{"unknown", false, ""},
	} {
		if fixed, fix := kernelFixed(tt.version, r.Containers.CNA.Affected); fixed != tt.fixed || fix != tt.fix {
			t.Errorf("%s: got %v, %q", tt.version, fixed, fix)
		}
	}
}

func TestKernelUse(t *testing.T) {
	on := collect.Kernel{Version: "6.18.1", Modules: map[string]collect.Use{
		"net/tls": collect.Loadable, "drivers/gpu/drm/amd/amdgpu": collect.NoHardware, "drivers/net/ethernet/intel/ice": collect.NoHardware,
		"drivers/net/virtio_net": collect.InUse, "fs/udf": collect.NoHardware, // not real, but it tests files beside each other
		"drivers/gpu/drm/amd": collect.NoHardware,
	}}
	touches := func(files ...string) []cve.Affected { return []cve.Affected{{ProgramFiles: files}} }
	for _, tt := range []struct {
		files []string
		want  bool
	}{
		{[]string{"net/tls/tls_sw.c"}, true}, // not loaded, but a user could get it loaded
		{[]string{"drivers/net/ethernet/intel/ice/ice_main.c"}, false},
		{[]string{"drivers/gpu/drm/amd/display/dc/core.c"}, false}, // below its module
		{[]string{"fs/udf/inode.c"}, false},
		{[]string{"fs/udf/inode.c", "mm/slub.c"}, true},
		{[]string{"mm/slub.c"}, true},
		{[]string{"drivers/base/core.c"}, true}, // always there, though it's called a driver
		{nil, true},
	} {
		if got := kernelUses(on, touches(tt.files...)); got != tt.want {
			t.Errorf("%v: got %v", tt.files, got)
		}
	}
	if !kernelUses(collect.Kernel{Version: "6.18.1"}, touches("fs/udf/inode.c")) {
		t.Error("with no list of modules, code was taken as unused")
	}
}

func TestKernelSorts(t *testing.T) {
	r := record(t, "replay/dirty-wrap/cve-1.json")
	var old, safe, blocked Kernel
	old.Add(r, collect.Kernel{Version: "6.18.65"})
	safe.Add(r, collect.Kernel{Version: "6.18.68"})
	blocked.Add(r, collect.Kernel{Version: "6.18.65", Modules: map[string]collect.Use{"net/tls": collect.NoHardware}})
	if !slices.Equal(old.Open, []string{"CVE-2026-145930"}) || old.Newest != "6.18.68" {
		t.Errorf("old: %+v", old)
	}
	if safe.Fixed != 1 || len(safe.Open) != 0 || blocked.Unused != 1 || len(blocked.Open) != 0 {
		t.Errorf("safe: %+v, blocked: %+v", safe, blocked)
	}
}

func TestOneKernelThatRefuses(t *testing.T) {
	on := collect.Kernel{Version: "6.18.33", Modules: map[string]collect.Use{"net/tls": collect.Refused, "net/bonding": collect.Loadable, "drivers/net": collect.NoHardware}, Told: map[string]string{"net/bonding": "install bonding /bin/false"}}
	for _, tt := range []struct {
		name    string
		files   []string
		refused string
		uses    string
	}{
		{"all of it", []string{"net/tls/tls_sw.c", "net/tls/tls_main.c"}, "net/tls", "net/tls: refused"},
		{"some of it is elsewhere", []string{"net/tls/tls_sw.c", "net/core/skbuff.c"}, "", "net/core: in use"},
		{"some could be loaded", []string{"net/tls/tls_sw.c", "net/bonding/bond.c"}, "", "net/bonding: could be loaded, though modprobe is told not to load it: install bonding /bin/false"},
		{"a driver beside it", []string{"net/tls/tls_sw.c", "drivers/net/tun.c"}, "", "drivers/net: no hardware"},
		{"no files named", nil, "", ""},
	} {
		r := cve.Record{}
		r.Containers.CNA.Affected = []cve.Affected{{ProgramFiles: tt.files}}
		got := OneKernel(r, on)
		if got.Refused != tt.refused || !strings.Contains(strings.Join(got.Uses, "; "), tt.uses) {
			t.Errorf("%s: got %+v", tt.name, got)
		}
	}
	if got := OneKernel(cve.Record{}, collect.Kernel{Version: "6.18.33"}); got.Refused != "" {
		t.Errorf("with nothing known: %+v", got)
	}
}
