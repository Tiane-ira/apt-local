package runtime

import (
	"encoding/binary"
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
		t.Fatalf("AdjustGUIArgs(proot) = %v", args)
	}

	// UserNS backends also run with uid=0 inside the namespace and must inject --no-sandbox for Electron apps like utools.
	for _, backend := range []string{"userns+overlayfs", "userns+fuse-overlayfs", "userns+bind-merge"} {
		uArgs := AdjustGUIArgs("/opt/uTools/utools", []string{"--flag"}, backend)
		if len(uArgs) != 2 || uArgs[0] != "--no-sandbox" || uArgs[1] != "--flag" {
			t.Fatalf("AdjustGUIArgs(%s, utools) = %v", backend, uArgs)
		}
	}

	// Prefix backend does not fake uid=0 unless explicitly overridden.
	pArgs := AdjustGUIArgs("utools", []string{"--flag"}, "prefix")
	if len(pArgs) != 1 || pArgs[0] != "--flag" {
		t.Fatalf("AdjustGUIArgs(prefix, utools) = %v", pArgs)
	}

	t.Setenv("APT_LOCAL_GUI_NO_SANDBOX", "1")
	pArgsForced := AdjustGUIArgs("utools", []string{"--flag"}, "prefix")
	if len(pArgsForced) != 2 || pArgsForced[0] != "--no-sandbox" {
		t.Fatalf("AdjustGUIArgs(prefix, forced) = %v", pArgsForced)
	}

	t.Setenv("APT_LOCAL_GUI_NO_SANDBOX", "0")
	optOut := AdjustGUIArgs("utools", []string{"--flag"}, "userns+overlayfs")
	if len(optOut) != 1 || optOut[0] != "--flag" {
		t.Fatalf("AdjustGUIArgs(opt-out) = %v", optOut)
	}
}

func TestAdjustGUIArgsWithLayoutDetectsElectronAndDesktop(t *testing.T) {
	tmp := t.TempDir()
	layout := config.EnvLayout{
		Config: config.EnvConfig{Name: "iso", Mode: config.ModeIsolated},
		RootFS: filepath.Join(tmp, "rootfs"),
	}
	appDir := filepath.Join(layout.RootFS, "opt", "CustomApp")
	binDir := filepath.Join(layout.RootFS, "usr", "bin")
	appsDir := filepath.Join(layout.RootFS, "usr", "share", "applications")
	_ = os.MkdirAll(appDir, 0o755)
	_ = os.MkdirAll(binDir, 0o755)
	_ = os.MkdirAll(appsDir, 0o755)

	_ = os.WriteFile(filepath.Join(appDir, "custom-electron"), []byte("ELF"), 0o755)
	_ = os.WriteFile(filepath.Join(appDir, "icudtl.dat"), []byte("icu"), 0o644)
	_ = os.WriteFile(filepath.Join(binDir, "custom-wrap"), []byte("#!/bin/sh\nexec /opt/CustomApp/custom-electron \"$@\"\n"), 0o755)
	_ = os.WriteFile(filepath.Join(binDir, "plain-cli"), []byte("#!/bin/sh\necho hi\n"), 0o755)
	_ = os.WriteFile(filepath.Join(binDir, "gtk-tool"), []byte("#!/bin/sh\necho gui\n"), 0o755)
	_ = os.WriteFile(filepath.Join(appsDir, "gtk-tool.desktop"), []byte("[Desktop Entry]\nName=GTK\nExec=/usr/bin/gtk-tool %U\n"), 0o644)

	if err := os.Symlink("/opt/CustomApp/custom-electron", filepath.Join(binDir, "custom-link")); err == nil {
		gotLink := AdjustGUIArgsWithLayout(layout, "custom-link", nil, "userns+overlayfs")
		if len(gotLink) != 1 || gotLink[0] != "--no-sandbox" {
			t.Fatalf("expected --no-sandbox via symlink detection, got %v", gotLink)
		}
	}

	gotDirect := AdjustGUIArgsWithLayout(layout, "/opt/CustomApp/custom-electron", []string{"--foo"}, "userns+overlayfs")
	if len(gotDirect) != 2 || gotDirect[0] != "--no-sandbox" {
		t.Fatalf("expected --no-sandbox for Electron dir markers, got %v", gotDirect)
	}

	gotWrap := AdjustGUIArgsWithLayout(layout, "custom-wrap", nil, "userns+bind-merge")
	if len(gotWrap) != 1 || gotWrap[0] != "--no-sandbox" {
		t.Fatalf("expected --no-sandbox for shell wrapper around Electron app, got %v", gotWrap)
	}

	gotCLI := AdjustGUIArgsWithLayout(layout, "plain-cli", []string{"--version"}, "userns+overlayfs")
	if len(gotCLI) != 1 || gotCLI[0] != "--version" {
		t.Fatalf("expected plain CLI untouched, got %v", gotCLI)
	}

	if !ShouldAutoEnableGUI(layout, "custom-wrap") {
		t.Fatalf("expected ShouldAutoEnableGUI true for Electron wrapper")
	}
	if !ShouldAutoEnableGUI(layout, "gtk-tool") {
		t.Fatalf("expected ShouldAutoEnableGUI true for .desktop command")
	}
	if ShouldAutoEnableGUI(layout, "plain-cli") {
		t.Fatalf("expected ShouldAutoEnableGUI false for plain CLI")
	}
}

func TestCollectHostFontMountsAndPrepareFontconfig(t *testing.T) {
	isoMounts := collectHostFontMountsWithStat(config.ModeIsolated, func(p string) bool {
		return p == "/usr/share/fonts" || p == "/mnt/c/Windows/Fonts"
	})
	if len(isoMounts) != 2 {
		t.Fatalf("expected 2 mounts in isolated mode, got %+v", isoMounts)
	}
	if isoMounts[0].HostPath != "/usr/share/fonts" || isoMounts[1].HostPath != "/mnt/c/Windows/Fonts" {
		t.Fatalf("unexpected isolated mounts: %+v", isoMounts)
	}

	hostMounts := collectHostFontMountsWithStat(config.ModeHostAware, func(p string) bool {
		return p == "/usr/share/fonts" || p == "/mnt/c/Windows/Fonts"
	})
	if len(hostMounts) != 1 || hostMounts[0].HostPath != "/mnt/c/Windows/Fonts" {
		t.Fatalf("expected only Windows fonts mount in host-aware mode, got %+v", hostMounts)
	}

	runDir := filepath.Join(t.TempDir(), "run")
	confPath, err := PrepareFontconfig(runDir, "/run", isoMounts)
	if err != nil {
		t.Fatalf("PrepareFontconfig: %v", err)
	}
	if confPath != "/run/apt-local-fonts.conf" {
		t.Fatalf("confPath = %q, want /run/apt-local-fonts.conf", confPath)
	}
	data, err := os.ReadFile(filepath.Join(runDir, "apt-local-fonts.conf"))
	if err != nil {
		t.Fatalf("read apt-local-fonts.conf: %v", err)
	}
	txt := string(data)
	if !strings.Contains(txt, `<include ignore_missing="yes">/etc/fonts/fonts.conf</include>`) ||
		!strings.Contains(txt, `<dir>/run/apt-local-fonts/host</dir>`) ||
		!strings.Contains(txt, `<dir>/run/apt-local-fonts/windows</dir>`) {
		t.Fatalf("unexpected fontconfig XML:\n%s", txt)
	}
	if _, err := os.Stat(filepath.Join(runDir, "apt-local-fonts", "host")); err != nil {
		t.Fatalf("expected host font stub dir created: %v", err)
	}
}

func makeMinimalDynamicELF(t *testing.T) []byte {
	t.Helper()
	// Minimal 64-bit ELF64 header (64 bytes) + 1 PT_INTERP program header (56 bytes) + interpreter string.
	const ehdrSize = 64
	const phdrSize = 56
	interp := "/lib64/ld-linux-x86-64.so.2\x00"
	buf := make([]byte, ehdrSize+phdrSize+len(interp))

	copy(buf[0:4], "\x7fELF")
	buf[4] = 2 // ELFCLASS64
	buf[5] = 1 // ELFDATA2LSB
	buf[6] = 1 // EV_CURRENT
	binary.LittleEndian.PutUint16(buf[16:18], 2)         // ET_EXEC
	binary.LittleEndian.PutUint16(buf[18:20], 62)        // EM_X86_64
	binary.LittleEndian.PutUint32(buf[20:24], 1)         // EV_CURRENT
	binary.LittleEndian.PutUint64(buf[32:40], ehdrSize)  // e_phoff
	binary.LittleEndian.PutUint16(buf[52:54], ehdrSize)  // e_ehsize
	binary.LittleEndian.PutUint16(buf[54:56], phdrSize)  // e_phentsize
	binary.LittleEndian.PutUint16(buf[56:58], 1)         // e_phnum

	ph := buf[ehdrSize : ehdrSize+phdrSize]
	binary.LittleEndian.PutUint32(ph[0:4], 3)                        // PT_INTERP
	binary.LittleEndian.PutUint64(ph[8:16], ehdrSize+phdrSize)       // p_offset
	binary.LittleEndian.PutUint64(ph[32:40], uint64(len(interp)))    // p_filesz
	binary.LittleEndian.PutUint64(ph[40:48], uint64(len(interp)))    // p_memsz
	copy(buf[ehdrSize+phdrSize:], interp)
	return buf
}

func TestResolvePrefixLinkerInvocation(t *testing.T) {
	tmp := t.TempDir()
	rootfs := filepath.Join(tmp, "rootfs")
	linker := filepath.Join(rootfs, "lib64", "ld-linux-x86-64.so.2")
	libDir := filepath.Join(rootfs, "lib", "x86_64-linux-gnu")
	binPath := filepath.Join(rootfs, "usr", "bin", "myapp")
	_ = os.MkdirAll(filepath.Dir(linker), 0o755)
	_ = os.MkdirAll(libDir, 0o755)
	_ = os.MkdirAll(filepath.Dir(binPath), 0o755)
	_ = os.WriteFile(linker, []byte("ld"), 0o755)
	_ = os.WriteFile(binPath, makeMinimalDynamicELF(t), 0o755)

	execBin, execArgs, used := resolvePrefixLinkerInvocation(rootfs, "myapp", binPath, []string{"--flag"})
	if !used {
		t.Fatalf("expected guest linker to be selected for dynamic ELF")
	}
	if execBin != linker {
		t.Fatalf("execBin = %q, want %q", execBin, linker)
	}
	joined := strings.Join(execArgs, " ")
	if !strings.Contains(joined, "--library-path") || !strings.Contains(joined, libDir) || !strings.Contains(joined, binPath+" --flag") {
		t.Fatalf("unexpected ld-linux args: %v", execArgs)
	}

	// Non-ELF script must not invoke ld-linux.
	scriptPath := filepath.Join(rootfs, "usr", "bin", "myscript")
	_ = os.WriteFile(scriptPath, []byte("#!/bin/sh\necho hi\n"), 0o755)
	execBin2, _, used2 := resolvePrefixLinkerInvocation(rootfs, "myscript", scriptPath, nil)
	if used2 || execBin2 != scriptPath {
		t.Fatalf("expected non-ELF script not to use ld-linux, got (%q, %v)", execBin2, used2)
	}
}
