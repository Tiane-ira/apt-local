package db

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/apt-local/apt-local/internal/deb"
)

func TestStoreRecordInstallRemoveAndSnapshot(t *testing.T) {
	tmp := t.TempDir()
	hostStatus := filepath.Join(tmp, "host-status")
	hostData := "Package: libc6\n" +
		"Status: install ok installed\n" +
		"Architecture: amd64\n" +
		"Version: 2.35-0ubuntu3\n\n" +
		"Package: removed-pkg\n" +
		"Status: deinstall ok config-files\n" +
		"Architecture: amd64\n" +
		"Version: 1.0\n"
	if err := os.WriteFile(hostStatus, []byte(hostData), 0o644); err != nil {
		t.Fatalf("WriteFile hostStatus: %v", err)
	}

	hostPkgs, err := ReadHostStatus(hostStatus)
	if err != nil {
		t.Fatalf("ReadHostStatus: %v", err)
	}
	if _, ok := hostPkgs["libc6"]; !ok {
		t.Fatalf("expected libc6 in hostPkgs")
	}
	if _, ok := hostPkgs["removed-pkg"]; ok {
		t.Fatalf("did not expect deinstalled package in hostPkgs")
	}

	store := NewStore(filepath.Join(tmp, "db"))
	ctrl := deb.ControlArchive{
		Meta: deb.PackageMeta{
			Package:      "jq",
			Version:      "1.7-1",
			Architecture: "amd64",
			Raw: deb.Stanza{
				Order: []string{"package", "version", "architecture"},
				Fields: map[string]string{
					"package":      "jq",
					"version":      "1.7-1",
					"architecture": "amd64",
				},
			},
		},
		Conffiles: []string{"/etc/jq.conf"},
		Scripts: map[string][]byte{
			"postinst": []byte("#!/bin/sh\nexit 0\n"),
		},
	}
	if err := store.RecordInstall(ctrl, []string{"/usr/bin/jq"}); err != nil {
		t.Fatalf("RecordInstall: %v", err)
	}

	userPkgs, err := store.ListInstalled()
	if err != nil {
		t.Fatalf("ListInstalled: %v", err)
	}
	if got := userPkgs["jq"]; got.Meta.Version != "1.7-1" || got.Source != "user" {
		t.Fatalf("unexpected user pkg: %+v", got)
	}

	files, err := store.ReadFilesList("jq")
	if err != nil || len(files) != 1 || files[0] != "/usr/bin/jq" {
		t.Fatalf("ReadFilesList = %v, err=%v", files, err)
	}

	snap, err := ExportSnapshot(hostStatus, store, "GLIBC_2.35")
	if err != nil {
		t.Fatalf("ExportSnapshot: %v", err)
	}
	snapPath := filepath.Join(tmp, "host.snap")
	if err := WriteSnapshot(snapPath, snap); err != nil {
		t.Fatalf("WriteSnapshot: %v", err)
	}
	loadedSnap, loadedPkgs, err := LoadSnapshot(snapPath)
	if err != nil {
		t.Fatalf("LoadSnapshot: %v", err)
	}
	if loadedSnap.HostGlibc != "GLIBC_2.35" || len(loadedPkgs) != 2 {
		t.Fatalf("unexpected loaded snapshot: %+v, pkgs=%d", loadedSnap, len(loadedPkgs))
	}

	if err := store.RecordRemove("jq", false); err != nil {
		t.Fatalf("RecordRemove: %v", err)
	}
	userPkgs, _ = store.ListInstalled()
	if len(userPkgs) != 0 {
		t.Fatalf("expected 0 user pkgs after remove, got %d", len(userPkgs))
	}
}

func TestReverseDepsAndOrphanedAuto(t *testing.T) {
	tmp := t.TempDir()
	store := NewStore(filepath.Join(tmp, "db"))
	if err := store.SetAutoInstalled("libdep1", true); err != nil {
		t.Fatalf("SetAutoInstalled libdep1: %v", err)
	}
	if err := store.SetAutoInstalled("orphan1", true); err != nil {
		t.Fatalf("SetAutoInstalled orphan1: %v", err)
	}

	pkgs := map[string]InstalledPackage{
		"app": {
			Source: "user",
			Meta: deb.PackageMeta{
				Package: "app",
				Depends: []deb.DepClause{{{Name: "libdep1"}}},
			},
		},
		"libdep1": {Source: "user", Meta: deb.PackageMeta{Package: "libdep1"}},
		"orphan1": {Source: "user", Meta: deb.PackageMeta{Package: "orphan1"}},
	}

	rdeps := FindReverseDeps(pkgs, "libdep1")
	if len(rdeps) != 1 || rdeps[0] != "app" {
		t.Fatalf("FindReverseDeps = %v, want [app]", rdeps)
	}

	autoSet, err := store.LoadAutoInstalled()
	if err != nil {
		t.Fatalf("LoadAutoInstalled: %v", err)
	}
	orphans := FindOrphanedAuto(pkgs, autoSet)
	if len(orphans) != 1 || orphans[0] != "orphan1" {
		t.Fatalf("FindOrphanedAuto = %v, want [orphan1]", orphans)
	}
}
