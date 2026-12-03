package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestManagerLifecycle(t *testing.T) {
	tmp := t.TempDir()
	paths := Paths{
		ConfigDir: filepath.Join(tmp, "config"),
		CacheDir:  filepath.Join(tmp, "cache"),
		DataDir:   filepath.Join(tmp, "data"),
		StateDir:  filepath.Join(tmp, "state"),
	}
	mgr := NewManager(paths)

	// EnsureDefault creates default host-aware env.
	def, err := mgr.EnsureDefault()
	if err != nil {
		t.Fatalf("EnsureDefault: %v", err)
	}
	if def.Config.Name != DefaultEnvName || def.Config.Mode != ModeHostAware {
		t.Fatalf("unexpected default config: %+v", def.Config)
	}
	if _, err := os.Stat(def.RootFS); err != nil {
		t.Fatalf("expected RootFS dir to exist: %v", err)
	}

	// Create isolated env and activate it.
	iso, err := mgr.Create("ubuntu24", ModeIsolated, "noble", BackendUserNS)
	if err != nil {
		t.Fatalf("Create isolated: %v", err)
	}
	if iso.Config.Distro != "noble" || iso.Config.Backend != BackendUserNS {
		t.Fatalf("unexpected isolated config: %+v", iso.Config)
	}
	if err := mgr.SetActive("ubuntu24"); err != nil {
		t.Fatalf("SetActive: %v", err)
	}
	if got := mgr.ActiveName(); got != "ubuntu24" {
		t.Fatalf("ActiveName = %q, want ubuntu24", got)
	}

	envs, err := mgr.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(envs) != 2 {
		t.Fatalf("len(List) = %d, want 2", len(envs))
	}

	// Delete active env resets ActiveName to default.
	if err := mgr.Delete("ubuntu24"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if got := mgr.ActiveName(); got != DefaultEnvName {
		t.Fatalf("ActiveName after delete = %q, want %q", got, DefaultEnvName)
	}
}
