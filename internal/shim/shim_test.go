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

func TestShimEnvBindings(t *testing.T) {
	tmp := t.TempDir()
	mapFile := filepath.Join(tmp, "shims.json")
	binDir := filepath.Join(tmp, "bin")
	_ = os.MkdirAll(binDir, 0o755)
	_ = os.WriteFile(filepath.Join(binDir, "newapp"), []byte("shim"), 0o755)
	_ = os.WriteFile(filepath.Join(binDir, "otherapp"), []byte("shim"), 0o755)

	if err := SetBindings(mapFile, "runtime-noble", []string{"newapp"}); err != nil {
		t.Fatalf("SetBindings: %v", err)
	}
	if err := SetBindings(mapFile, "default", []string{"otherapp"}); err != nil {
		t.Fatalf("SetBindings default: %v", err)
	}
	if got := LookupBinding(mapFile, "newapp"); got != "runtime-noble" {
		t.Fatalf("LookupBinding(newapp) = %q, want runtime-noble", got)
	}

	// Removing files from another env must not clobber runtime-noble's binding.
	if err := RemoveBindingsForFiles(mapFile, "default", []string{"/usr/bin/newapp"}); err != nil {
		t.Fatalf("RemoveBindingsForFiles wrong env: %v", err)
	}
	if got := LookupBinding(mapFile, "newapp"); got != "runtime-noble" {
		t.Fatalf("expected newapp binding preserved, got %q", got)
	}

	if err := RemoveBindingsForEnv(mapFile, binDir, "runtime-noble"); err != nil {
		t.Fatalf("RemoveBindingsForEnv: %v", err)
	}
	if got := LookupBinding(mapFile, "newapp"); got != "" {
		t.Fatalf("expected newapp binding cleared, got %q", got)
	}
	if _, err := os.Stat(filepath.Join(binDir, "newapp")); !os.IsNotExist(err) {
		t.Fatalf("expected bin/newapp removed, err=%v", err)
	}
	if got := LookupBinding(mapFile, "otherapp"); got != "default" {
		t.Fatalf("expected otherapp binding preserved, got %q", got)
	}
}

func TestSelectiveShimExposeAndUnexpose(t *testing.T) {
	tmp := t.TempDir()
	binDir := filepath.Join(tmp, "bin")
	mapFile := filepath.Join(tmp, "shims.json")
	rootfs := filepath.Join(tmp, "rootfs")
	selfExe := filepath.Join(tmp, "apt-local")
	if err := os.WriteFile(selfExe, []byte("exe"), 0o755); err != nil {
		t.Fatalf("write selfExe: %v", err)
	}

	usrBin := filepath.Join(rootfs, "usr", "bin")
	_ = os.MkdirAll(usrBin, 0o755)
	_ = os.WriteFile(filepath.Join(usrBin, "python3"), []byte("#!/bin/sh\n"), 0o755)
	_ = os.WriteFile(filepath.Join(usrBin, "pydoc3"), []byte("#!/bin/sh\n"), 0o755)

	files := []string{"/usr/bin/python3", "/usr/bin/pydoc3"}
	created, err := SyncSelectedPackageShims(binDir, rootfs, selfExe, files, map[string]bool{"python3": true})
	if err != nil {
		t.Fatalf("SyncSelectedPackageShims: %v", err)
	}
	if len(created) != 1 || created[0] != "python3" {
		t.Fatalf("created = %v, want [python3]", created)
	}
	if _, err := os.Lstat(filepath.Join(binDir, "pydoc3")); !os.IsNotExist(err) {
		t.Fatalf("expected pydoc3 not exposed, err=%v", err)
	}

	exposed, err := ExposeCommandsFromRootFS(binDir, rootfs, selfExe, []string{"pydoc3"})
	if err != nil {
		t.Fatalf("ExposeCommandsFromRootFS: %v", err)
	}
	if len(exposed) != 1 || exposed[0] != "pydoc3" {
		t.Fatalf("exposed = %v, want [pydoc3]", exposed)
	}
	if err := SetBindings(mapFile, "runtime-noble", []string{"python3", "pydoc3"}); err != nil {
		t.Fatalf("SetBindings: %v", err)
	}

	removed, err := UnexposeCommands(mapFile, binDir, "runtime-noble", []string{"pydoc3"})
	if err != nil {
		t.Fatalf("UnexposeCommands: %v", err)
	}
	if len(removed) != 1 || removed[0] != "pydoc3" {
		t.Fatalf("removed = %v, want [pydoc3]", removed)
	}
	if got := LookupBinding(mapFile, "pydoc3"); got != "" {
		t.Fatalf("expected pydoc3 binding removed, got %q", got)
	}
	if got := LookupBinding(mapFile, "python3"); got != "runtime-noble" {
		t.Fatalf("expected python3 binding preserved, got %q", got)
	}
}
