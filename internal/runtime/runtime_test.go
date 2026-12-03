package runtime

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apt-local/apt-local/internal/config"
)

func TestSelectBackend(t *testing.T) {
	b, err := SelectBackend(config.BackendAuto, Capabilities{UserNS: true, KernelOverlayFS: true})
	if err != nil || b.Name() != "userns+overlayfs" {
		t.Fatalf("SelectBackend(auto, userns+ovl) = (%v, %v)", b, err)
	}

	b, err = SelectBackend(config.BackendAuto, Capabilities{UserNS: true, FUSEDevice: true, FuseOverlayPath: "/opt/fuse-overlayfs"})
	if err != nil || b.Name() != "userns+fuse-overlayfs" {
		t.Fatalf("SelectBackend(auto, userns+fuse-ovl) = (%v, %v)", b, err)
	}

	b, err = SelectBackend(config.BackendAuto, Capabilities{UserNS: true})
	if err != nil || b.Name() != "userns+bind-merge" {
		t.Fatalf("SelectBackend(auto, userns+bind) = (%v, %v)", b, err)
	}

	b, err = SelectBackend(config.BackendAuto, Capabilities{UserNS: false, PRootPath: "/opt/proot", PtraceAllowed: true})
	if err != nil || b.Name() != "proot" {
		t.Fatalf("SelectBackend(auto, proot) = (%v, %v)", b, err)
	}

	b, err = SelectBackend(config.BackendAuto, Capabilities{UserNS: false})
	if err != nil || b.Name() != "prefix" {
		t.Fatalf("SelectBackend(auto, no userns/proot) = (%v, %v)", b, err)
	}

	if _, err := SelectBackend(config.BackendUserNS, Capabilities{UserNS: false, UserNSNote: "disabled"}); err == nil {
		t.Fatalf("expected error when userns explicitly requested but unavailable")
	}
}

func TestBuildPRootArgsIsolated(t *testing.T) {
	tmp := t.TempDir()
	layout := config.EnvLayout{
		Config:  config.EnvConfig{Name: "iso", Mode: config.ModeIsolated},
		RootFS:  filepath.Join(tmp, "rootfs"),
		WorkDir: filepath.Join(tmp, "work"),
		RunDir:  filepath.Join(tmp, "run"),
		LogsDir: filepath.Join(tmp, "logs"),
	}
	_ = os.MkdirAll(layout.RootFS, 0o755)
	_ = os.MkdirAll(layout.RunDir, 0o755)

	args, err := buildPRootArgs(ExecSpec{
		Layout:  layout,
		Command: "/usr/bin/jq",
		Args:    []string{"--version"},
		Cwd:     "/",
	})
	if err != nil {
		t.Fatalf("buildPRootArgs: %v", err)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "-0 -r "+layout.RootFS) || !strings.Contains(joined, "/usr/bin/jq --version") {
		t.Fatalf("unexpected proot args: %v", args)
	}
}

func TestDBusSocketAndAdjustGUIArgs(t *testing.T) {
	sock := DBusUnixSocketPath("unix:path=/run/user/1000/bus,guid=1234")
	if sock != "/run/user/1000/bus" {
		t.Fatalf("DBusUnixSocketPath = %q, want /run/user/1000/bus", sock)
	}
	args := AdjustGUIArgs("/usr/bin/code", []string{"--verbose"}, "proot")
	if len(args) != 2 || args[0] != "--no-sandbox" || args[1] != "--verbose" {
		t.Fatalf("AdjustGUIArgs = %v", args)
	}
}
