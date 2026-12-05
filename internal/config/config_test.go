package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestManagerDualEnvLifecycle(t *testing.T) {
	tmp := t.TempDir()
	paths := Paths{
		ConfigDir: filepath.Join(tmp, "config"),
		CacheDir:  filepath.Join(tmp, "cache"),
		DataDir:   filepath.Join(tmp, "data"),
		StateDir:  filepath.Join(tmp, "state"),
	}
	mgr := NewManager(paths)

	// EnsureLocal creates default host-aware env.
	def, err := mgr.EnsureLocal()
	if err != nil {
		t.Fatalf("EnsureLocal: %v", err)
	}
	if def.Config.Name != LocalEnvName || def.Config.Mode != ModeHostAware {
		t.Fatalf("unexpected local config: %+v", def.Config)
	}
	if _, err := os.Stat(def.RootFS); err != nil {
		t.Fatalf("expected RootFS dir to exist: %v", err)
	}

	// GetRuntime fails before runtime is created.
	if _, err := mgr.GetRuntime(); err == nil {
		t.Fatalf("expected error when runtime does not exist yet")
	}

	// EnsureRuntime creates shared isolated runtime env.
	rt, err := mgr.EnsureRuntime("noble", BackendUserNS)
	if err != nil {
		t.Fatalf("EnsureRuntime: %v", err)
	}
	if rt.Config.Name != RuntimeEnvName || rt.Config.Mode != ModeIsolated || !rt.Config.IsRuntime || rt.Config.Distro != "noble" || rt.Config.Backend != BackendUserNS {
		t.Fatalf("unexpected runtime config: %+v", rt.Config)
	}

	resolvedRT, err := mgr.ResolveEnv(true)
	if err != nil || resolvedRT.Config.Name != RuntimeEnvName {
		t.Fatalf("ResolveEnv(true) = (%+v, %v)", resolvedRT.Config, err)
	}
	resolvedLocal, err := mgr.ResolveEnv(false)
	if err != nil || resolvedLocal.Config.Name != LocalEnvName {
		t.Fatalf("ResolveEnv(false) = (%+v, %v)", resolvedLocal.Config, err)
	}
}
