package maintainer

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apt-local/apt-local/internal/config"
	aptruntime "github.com/apt-local/apt-local/internal/runtime"
)

type stubBackend struct {
	lastSpec aptruntime.ExecSpec
	exitCode int
}

func (s *stubBackend) Name() string { return "stub" }

func (s *stubBackend) Exec(_ context.Context, spec aptruntime.ExecSpec) (int, error) {
	s.lastSpec = spec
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
	layout, err := mgr.Create("testenv", config.ModeIsolated, "bookworm", config.BackendAuto)
	if err != nil {
		t.Fatalf("Create env: %v", err)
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
