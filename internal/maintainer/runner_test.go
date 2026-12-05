package maintainer

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/apt-local/apt-local/internal/config"
	aptruntime "github.com/apt-local/apt-local/internal/runtime"
)

type stubBackend struct {
	lastSpec aptruntime.ExecSpec
	specs    []aptruntime.ExecSpec
	exitCode int
}

func (s *stubBackend) Name() string { return "stub" }

func (s *stubBackend) Exec(_ context.Context, spec aptruntime.ExecSpec) (int, error) {
	s.lastSpec = spec
	s.specs = append(s.specs, spec)
	return s.exitCode, nil
}

func TestEnsurePolicyAndRunScript(t *testing.T) {
	tmp := t.TempDir()
	mgr := config.NewManager(config.Paths{
		ConfigDir: filepath.Join(tmp, "cfg"),
		CacheDir:  filepath.Join(tmp, "cache"),
		DataDir:   filepath.Join(tmp, "data"),
		StateDir:  filepath.Join(tmp, "state"),
	})
	layout, err := mgr.EnsureRuntime("bookworm", config.BackendAuto)
	if err != nil {
		t.Fatalf("EnsureRuntime: %v", err)
	}

	sb := &stubBackend{exitCode: 0}
	err = RunScript(context.Background(), sb, layout, "nginx", "postinst", []byte("#!/bin/sh\nexit 0\n"), "configure", "")
	if err != nil {
		t.Fatalf("RunScript: %v", err)
	}
	if sb.lastSpec.Command != "/var/lib/dpkg/info/nginx.postinst" {
		t.Fatalf("unexpected command: %q", sb.lastSpec.Command)
	}
	if len(sb.lastSpec.Args) != 2 || sb.lastSpec.Args[0] != "configure" {
		t.Fatalf("unexpected args: %v", sb.lastSpec.Args)
	}
	hasMaintPath := false
	for _, e := range sb.lastSpec.EnvVars {
		if strings.HasPrefix(e, "PATH="+MaintShimsGuestDir) {
			hasMaintPath = true
		}
	}
	if !hasMaintPath {
		t.Fatalf("expected MaintShimsGuestDir prepended to PATH, got %v", sb.lastSpec.EnvVars)
	}

	if _, err := os.Stat(filepath.Join(layout.RootFS, "usr", "sbin", "policy-rc.d")); err != nil {
		t.Fatalf("expected policy-rc.d in rootfs: %v", err)
	}

	sb.exitCode = 2
	if err := RunScript(context.Background(), sb, layout, "nginx", "postinst", nil, "configure"); err == nil {
		t.Fatalf("expected non-zero exit code error")
	}
}

func TestSyncAlternativesAndBinDiff(t *testing.T) {
	tmp := t.TempDir()
	layout := config.EnvLayout{
		Config: config.EnvConfig{Name: "default", Mode: config.ModeHostAware},
		RootFS: filepath.Join(tmp, "rootfs"),
	}
	stateDir := filepath.Join(layout.RootFS, "var", "lib", "apt-local", "alternatives")
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(layout.RootFS, "usr", "bin"), 0o755); err != nil {
		t.Fatalf("MkdirAll usr/bin: %v", err)
	}

	pre := SnapshotBinEntries(layout.RootFS)

	dbContent := "meta\tauto\t\t/usr/bin/utools\n" +
		"alt\t50\t/opt/old/utools\totherpkg\t\n" +
		"alt\t100\t/opt/uTools/utools\tutools\t\n"
	if err := os.WriteFile(filepath.Join(stateDir, "utools.db"), []byte(dbContent), 0o644); err != nil {
		t.Fatalf("WriteFile utools.db: %v", err)
	}

	owned, err := SyncAlternatives(layout, "utools")
	if err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlinks require Developer Mode or elevated privilege on Windows: %v", err)
		}
		t.Fatalf("SyncAlternatives: %v", err)
	}
	if len(owned) != 2 || owned[0] != "/etc/alternatives/utools" || owned[1] != "/usr/bin/utools" {
		t.Fatalf("unexpected owned paths: %v", owned)
	}

	altTarget, err := os.Readlink(filepath.Join(layout.RootFS, "etc", "alternatives", "utools"))
	if err != nil || altTarget != "/opt/uTools/utools" {
		t.Fatalf("/etc/alternatives/utools target = %q, err=%v", altTarget, err)
	}
	binTarget, err := os.Readlink(filepath.Join(layout.RootFS, "usr", "bin", "utools"))
	if err != nil || binTarget != "/etc/alternatives/utools" {
		t.Fatalf("/usr/bin/utools target = %q, err=%v", binTarget, err)
	}

	added := DiffNewBinEntries(layout.RootFS, pre)
	if len(added) != 1 || added[0] != "/usr/bin/utools" {
		t.Fatalf("DiffNewBinEntries = %v, want [/usr/bin/utools]", added)
	}

	// Simulate removal via .removed marker
	_ = os.Remove(filepath.Join(stateDir, "utools.db"))
	_ = os.WriteFile(filepath.Join(stateDir, ".removed"), []byte("rm\tutools\t/usr/bin/utools\t\n"), 0o644)
	if _, err := SyncAlternatives(layout, ""); err != nil {
		t.Fatalf("SyncAlternatives removal: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(layout.RootFS, "usr", "bin", "utools")); !os.IsNotExist(err) {
		t.Fatalf("expected /usr/bin/utools removed, err=%v", err)
	}
	if _, err := os.Lstat(filepath.Join(layout.RootFS, "etc", "alternatives", "utools")); !os.IsNotExist(err) {
		t.Fatalf("expected /etc/alternatives/utools removed, err=%v", err)
	}
}

func TestRunPostInstallTriggersUpdatesIMCaches(t *testing.T) {
	tmp := t.TempDir()
	rootfs := filepath.Join(tmp, "rootfs")
	gtkQuery := filepath.Join(rootfs, "usr", "lib", "x86_64-linux-gnu", "libgtk-3-0t64", "gtk-query-immodules-3.0")
	gioQuery := filepath.Join(rootfs, "usr", "lib", "x86_64-linux-gnu", "glib-2.0", "gio-querymodules")
	gtk4ImDir := filepath.Join(rootfs, "usr", "lib", "x86_64-linux-gnu", "gtk-4.0", "4.0.0", "immodules")
	for _, dir := range []string{filepath.Dir(gtkQuery), filepath.Dir(gioQuery), gtk4ImDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("MkdirAll %s: %v", dir, err)
		}
	}
	_ = os.WriteFile(gtkQuery, []byte("bin"), 0o755)
	_ = os.WriteFile(gioQuery, []byte("bin"), 0o755)

	layout := config.EnvLayout{
		Config: config.EnvConfig{Name: "noble", Mode: config.ModeIsolated},
		RootFS: rootfs,
	}
	sb := &stubBackend{}
	RunPostInstallTriggers(context.Background(), sb, layout)

	var cmds []string
	for _, sp := range sb.specs {
		cmds = append(cmds, sp.Command+" "+strings.Join(sp.Args, " "))
	}
	joined := strings.Join(cmds, "\n")
	if !strings.Contains(joined, "/usr/lib/x86_64-linux-gnu/libgtk-3-0t64/gtk-query-immodules-3.0 --update-cache") {
		t.Fatalf("expected gtk-query-immodules-3.0 --update-cache trigger, got:\n%s", joined)
	}
	if !strings.Contains(joined, "/usr/lib/x86_64-linux-gnu/glib-2.0/gio-querymodules /usr/lib/x86_64-linux-gnu/gtk-4.0/4.0.0/immodules") {
		t.Fatalf("expected gio-querymodules trigger for gtk-4.0 immodules, got:\n%s", joined)
	}
}
