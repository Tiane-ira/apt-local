package desktop

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/apt-local/apt-local/internal/config"
)

func TestAutostartLifecycle(t *testing.T) {
	tmp := t.TempDir()
	hostXDGData := filepath.Join(tmp, "host-xdg-data")
	hostXDGConfig := filepath.Join(tmp, "host-xdg-config")
	t.Setenv("APT_LOCAL_HOST_XDG_DATA_HOME", hostXDGData)
	t.Setenv("APT_LOCAL_HOST_XDG_CONFIG_HOME", hostXDGConfig)

	mgr := config.NewManager(config.Paths{
		ConfigDir: filepath.Join(tmp, "cfg"),
		CacheDir:  filepath.Join(tmp, "cache"),
		DataDir:   filepath.Join(tmp, "data"),
		StateDir:  filepath.Join(tmp, "state"),
	})
	rtLayout, err := mgr.EnsureRuntime("noble", config.BackendAuto)
	if err != nil {
		t.Fatalf("EnsureRuntime: %v", err)
	}
	defLayout, err := mgr.EnsureLocal()
	if err != nil {
		t.Fatalf("EnsureLocal: %v", err)
	}

	// Setup a runtime app with a .desktop file containing %f placeholder and a pixmap icon.
	markBin := filepath.Join(rtLayout.RootFS, "usr", "bin", "mark-shot")
	markIcon := filepath.Join(rtLayout.RootFS, "usr", "share", "pixmaps", "mark-shot.png")
	markDesktop := filepath.Join(rtLayout.RootFS, "usr", "share", "applications", "io.github.jswysnemc.MarkShot.desktop")
	_ = os.MkdirAll(filepath.Dir(markBin), 0o755)
	_ = os.MkdirAll(filepath.Dir(markIcon), 0o755)
	_ = os.MkdirAll(filepath.Dir(markDesktop), 0o755)
	_ = os.WriteFile(markBin, []byte("#!/bin/sh\n"), 0o755)
	_ = os.WriteFile(markIcon, []byte("PNG"), 0o644)
	_ = os.WriteFile(markDesktop, []byte("[Desktop Entry]\nType=Application\nName=Mark Shot\nComment=Screenshot tool\nExec=/usr/bin/mark-shot %f\nIcon=/usr/share/pixmaps/mark-shot.png\n"), 0o644)

	// Setup a host-aware CLI/GUI app without a .desktop file.
	utoolsBin := filepath.Join(defLayout.RootFS, "usr", "bin", "utools")
	_ = os.MkdirAll(filepath.Dir(utoolsBin), 0o755)
	_ = os.WriteFile(utoolsBin, []byte("#!/bin/sh\n"), 0o755)

	// Enable runtime autostart by command name with extra args and delay.
	e1, err := EnableAutostart(AutostartSpec{
		Layout:      rtLayout,
		SelfExe:     "/home/user/.local/bin/apt-local",
		Target:      "mark-shot",
		PackageName: "mark-shot",
		ExtraArgs:   []string{"--background"},
		DelaySec:    5,
	})
	if err != nil {
		t.Fatalf("EnableAutostart(mark-shot): %v", err)
	}
	raw1, err := os.ReadFile(e1.Path)
	if err != nil {
		t.Fatalf("read autostart file: %v", err)
	}
	if runtime.GOOS != "windows" {
		if info, statErr := os.Stat(e1.Path); statErr != nil || info.Mode().Perm()&0o111 == 0 {
			t.Fatalf("expected autostart file %s to be executable (0755), stat=(%v, %v)", e1.Path, info, statErr)
		}
	}
	txt1 := string(raw1)
	if !strings.Contains(txt1, "Exec=/home/user/.local/bin/apt-local run --runtime --gui --delay 5 -- /usr/bin/mark-shot --background") {
		t.Fatalf("unexpected Exec in autostart file:\n%s", txt1)
	}
	if strings.Contains(txt1, "%f") {
		t.Fatalf("field code %%f should be stripped, got:\n%s", txt1)
	}
	if !strings.Contains(txt1, "X-AptLocal-Package=mark-shot") || !strings.Contains(txt1, "X-GNOME-Autostart-enabled=true") {
		t.Fatalf("missing autostart metadata in:\n%s", txt1)
	}
	if !strings.Contains(txt1, "Icon="+filepath.Join(hostXDGData, "icons", "apt-local", "runtime", "mark-shot.png")) {
		t.Fatalf("expected exported icon path in:\n%s", txt1)
	}

	// Enable default env autostart with zero delay.
	e2, err := EnableAutostart(AutostartSpec{
		Layout:      defLayout,
		SelfExe:     "/home/user/.local/bin/apt-local",
		Target:      "utools",
		PackageName: "utools",
		DelaySec:    0,
	})
	if err != nil {
		t.Fatalf("EnableAutostart(utools): %v", err)
	}
	raw2, _ := os.ReadFile(e2.Path)
	if !strings.Contains(string(raw2), "Exec=/home/user/.local/bin/apt-local run --gui -- /usr/bin/utools") ||
		strings.Contains(string(raw2), "--runtime") ||
		strings.Contains(string(raw2), "--delay") {
		t.Fatalf("unexpected default autostart Exec:\n%s", string(raw2))
	}

	// List all vs filtered.
	all, err := ListAutostarts("")
	if err != nil || len(all) != 2 {
		t.Fatalf("ListAutostarts('') = (%+v, %v), want 2", all, err)
	}
	rtOnly, err := ListAutostarts(config.RuntimeEnvName)
	if err != nil || len(rtOnly) != 1 || rtOnly[0].Command != "mark-shot" {
		t.Fatalf("ListAutostarts(runtime) = (%+v, %v)", rtOnly, err)
	}

	// Package removal cleanup should delete only matching package autostart.
	removedByPkg := RemovePackageAutostarts(config.RuntimeEnvName, "mark-shot", []string{"/usr/bin/mark-shot"})
	if len(removedByPkg) != 1 {
		t.Fatalf("RemovePackageAutostarts = %v, want 1", removedByPkg)
	}
	if _, err := os.Stat(e1.Path); !os.IsNotExist(err) {
		t.Fatalf("expected %s removed on package uninstall", e1.Path)
	}

	// Disable remaining autostart by command name.
	disabled, err := DisableAutostart("", "utools")
	if err != nil || len(disabled) != 1 {
		t.Fatalf("DisableAutostart(utools) = (%+v, %v)", disabled, err)
	}
	if _, err := os.Stat(e2.Path); !os.IsNotExist(err) {
		t.Fatalf("expected %s removed by DisableAutostart", e2.Path)
	}
}
