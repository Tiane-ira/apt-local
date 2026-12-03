package shim

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveArgv0(t *testing.T) {
	if cmd, ok := ResolveArgv0("/usr/local/bin/apt-local"); ok || cmd != "" {
		t.Fatalf("expected apt-local not to resolve as shim, got (%q, %v)", cmd, ok)
	}
	if cmd, ok := ResolveArgv0("/home/user/.local/share/apt-local/bin/jq"); !ok || cmd != "jq" {
		t.Fatalf("expected jq shim, got (%q, %v)", cmd, ok)
	}
}

func TestSyncAndRemovePackageShims(t *testing.T) {
	tmp := t.TempDir()
	binDir := filepath.Join(tmp, "bin")
	rootfs := filepath.Join(tmp, "rootfs")
	selfExe := filepath.Join(tmp, "apt-local")
	if err := os.WriteFile(selfExe, []byte("exe"), 0o755); err != nil {
		t.Fatalf("write selfExe: %v", err)
	}

	usrBin := filepath.Join(rootfs, "usr", "bin")
	if err := os.MkdirAll(usrBin, 0o755); err != nil {
		t.Fatalf("mkdir usrBin: %v", err)
	}
	if err := os.WriteFile(filepath.Join(usrBin, "jq"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatalf("write jq: %v", err)
	}

	files := []string{
		"/usr/bin",
		"/usr/bin/jq",
		"/usr/share/doc/jq/README",
	}
	created, err := SyncPackageShims(binDir, rootfs, selfExe, files)
	if err != nil {
		t.Fatalf("SyncPackageShims: %v", err)
	}
	if len(created) != 1 || created[0] != "jq" {
		t.Fatalf("created = %v, want [jq]", created)
	}
	if _, err := os.Lstat(filepath.Join(binDir, "jq")); err != nil {
		t.Fatalf("expected shim jq to exist: %v", err)
	}

	RemovePackageShims(binDir, files)
	if _, err := os.Lstat(filepath.Join(binDir, "jq")); !os.IsNotExist(err) {
		t.Fatalf("expected shim jq to be removed, err=%v", err)
	}
}
