package collect

import (
	"os"
	"strings"
	"testing"
)

// task test:cluster runs this against a real cluster, with a program whose settings are in a Secret.
func TestASettingOnARealCluster(t *testing.T) {
	name := os.Getenv("SMM_TEST_CONTEXT")
	if name == "" {
		t.Skip("SMM_TEST_CONTEXT isn't set")
	}
	f, err := Clusters{}.Setting(t.Context(), name, "default/secretive, container nginx", Setting{"nginx", "listen"})
	if err != nil {
		t.Fatal(err)
	}
	t.Log(f.Fact.Text)
	if !strings.HasPrefix(f.Fact.Text, "nginx's settings have: listen 443 ssl. ") || strings.Join(f.From, ", ") != "secret secretive" {
		t.Errorf("%+v", f)
	}
}
