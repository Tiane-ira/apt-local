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

	b, err = SelectBackend(config.BackendAuto, Capabilities{UserNS: true})
	if err != nil || b.Name() != "userns+bind-merge" {
		t.Fatalf("SelectBackend(auto, userns+bind) = (%v, %v)", b, err)
	}

	b, err = SelectBackend(config.BackendAuto, Capabilities{UserNS: false})
	if err != nil || b.Name() != "prefix" {
		t.Fatalf("SelectBackend(auto, no userns) = (%v, %v)", b, err)
	}

	if _, err := SelectBackend(config.BackendUserNS, Capabilities{UserNS: false, UserNSNote: "disabled"}); err == nil {
		t.Fatalf("expected error when userns explicitly requested but unavailable")
	}
}

func TestDBusSocketAndAdjustGUIArgs(t *testing.T) {
	sock := DBusUnixSocketPath("unix:path=/run/user/1000/bus,guid=1234")
	if sock != "/run/user/1000/bus" {
		t.Fatalf("DBusUnixSocketPath = %q, want /run/user/1000/bus", sock)
	}

	// Non-root UserNS and Prefix runs preserve Chromium/Electron native sandbox unless forced.
	for _, cmd := range []string{"ungoogled-chromium", "/opt/uTools/utools"} {
		args := AdjustGUIArgs(cmd, []string{"--flag"}, false)
		if len(args) != 1 || args[0] != "--flag" {
			t.Fatalf("AdjustGUIArgs(%q, effectiveRoot=false) = %v", cmd, args)
		}
	}

	// Effective root (FakeRoot / uid=0) must inject --no-sandbox without duplicating it.
	rootArgs := AdjustGUIArgs("/opt/uTools/utools", []string{"--flag"}, true)
	if len(rootArgs) != 2 || rootArgs[0] != "--no-sandbox" || rootArgs[1] != "--flag" {
		t.Fatalf("AdjustGUIArgs(utools, effectiveRoot=true) = %v", rootArgs)
	}
	noDup := AdjustGUIArgs("ungoogled-chromium", []string{"--no-sandbox", "--flag"}, true)
	if len(noDup) != 2 || noDup[0] != "--no-sandbox" || noDup[1] != "--flag" {
		t.Fatalf("AdjustGUIArgs(noDup) = %v", noDup)
	}

	t.Setenv("APT_LOCAL_GUI_NO_SANDBOX", "1")
	forced := AdjustGUIArgs("ungoogled-chromium", []string{"--flag"}, false)
	if len(forced) != 2 || forced[0] != "--no-sandbox" || forced[1] != "--flag" {
		t.Fatalf("AdjustGUIArgs(forced) = %v", forced)
	}

	t.Setenv("APT_LOCAL_GUI_NO_SANDBOX", "0")
	optOut := AdjustGUIArgs("utools", []string{"--flag"}, true)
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
		gotLinkRoot := AdjustGUIArgsWithLayout(layout, "custom-link", nil, true)
		if len(gotLinkRoot) != 1 || gotLinkRoot[0] != "--no-sandbox" {
			t.Fatalf("expected --no-sandbox via symlink detection when root, got %v", gotLinkRoot)
		}
		gotLinkNonRoot := AdjustGUIArgsWithLayout(layout, "custom-link", []string{"--foo"}, false)
		if len(gotLinkNonRoot) != 1 || gotLinkNonRoot[0] != "--foo" {
			t.Fatalf("expected non-root symlink args untouched, got %v", gotLinkNonRoot)
		}
	}

	gotDirect := AdjustGUIArgsWithLayout(layout, "/opt/CustomApp/custom-electron", []string{"--foo"}, true)
	if len(gotDirect) != 2 || gotDirect[0] != "--no-sandbox" {
		t.Fatalf("expected --no-sandbox for Electron dir markers when root, got %v", gotDirect)
	}
	gotDirectNonRoot := AdjustGUIArgsWithLayout(layout, "/opt/CustomApp/custom-electron", []string{"--foo"}, false)
	if len(gotDirectNonRoot) != 1 || gotDirectNonRoot[0] != "--foo" {
		t.Fatalf("expected non-root Electron dir args untouched, got %v", gotDirectNonRoot)
	}

	gotWrap := AdjustGUIArgsWithLayout(layout, "custom-wrap", nil, true)
	if len(gotWrap) != 1 || gotWrap[0] != "--no-sandbox" {
		t.Fatalf("expected --no-sandbox for shell wrapper around Electron app when root, got %v", gotWrap)
	}
	gotWrapNonRoot := AdjustGUIArgsWithLayout(layout, "custom-wrap", []string{"--bar"}, false)
	if len(gotWrapNonRoot) != 1 || gotWrapNonRoot[0] != "--bar" {
		t.Fatalf("expected non-root wrapper args untouched, got %v", gotWrapNonRoot)
	}

	// AppImage wrapper pointing to /opt/apt-local-appimages/<pkg>/AppRun with nested Chromium markers.
	appImgDir := filepath.Join(layout.RootFS, "opt", "apt-local-appimages", "my-browser")
	nestedBinDir := filepath.Join(appImgDir, "usr", "lib", "my-browser")
	_ = os.MkdirAll(nestedBinDir, 0o755)
	_ = os.WriteFile(filepath.Join(appImgDir, "AppRun"), []byte("#!/bin/sh\nexec \"$HERE/usr/lib/my-browser/browser\" \"$@\"\n"), 0o755)
	_ = os.WriteFile(filepath.Join(nestedBinDir, "icudtl.dat"), []byte("icu"), 0o644)
	_ = os.WriteFile(filepath.Join(binDir, "my-browser"), []byte("#!/bin/sh\nif [ -e \"/opt/apt-local-appimages/my-browser/AppRun\" ]; then APPDIR=\"/opt/apt-local-appimages/my-browser\"; fi\nexec \"$APPDIR/AppRun\" \"$@\"\n"), 0o755)
	gotAppImageRoot := AdjustGUIArgsWithLayout(layout, "my-browser", []string{"--incognito"}, true)
	if len(gotAppImageRoot) != 2 || gotAppImageRoot[0] != "--no-sandbox" || gotAppImageRoot[1] != "--incognito" {
		t.Fatalf("expected --no-sandbox for nested AppImage Chromium app when root, got %v", gotAppImageRoot)
	}
	gotAppImageNonRoot := AdjustGUIArgsWithLayout(layout, "my-browser", []string{"--incognito"}, false)
	if len(gotAppImageNonRoot) != 1 || gotAppImageNonRoot[0] != "--incognito" {
		t.Fatalf("expected non-root AppImage Chromium args untouched, got %v", gotAppImageNonRoot)
	}

	gotCLI := AdjustGUIArgsWithLayout(layout, "plain-cli", []string{"--version"}, true)
	if len(gotCLI) != 1 || gotCLI[0] != "--version" {
		t.Fatalf("expected plain CLI untouched, got %v", gotCLI)
	}

	if !ShouldAutoEnableGUI(layout, "custom-wrap") {
		t.Fatalf("expected ShouldAutoEnableGUI true for Electron wrapper")
	}
	if !ShouldAutoEnableGUI(layout, "my-browser") {
		t.Fatalf("expected ShouldAutoEnableGUI true for AppImage Chromium app")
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

func TestGUIEnvVarsAndResolveIMEnv(t *testing.T) {
	t.Setenv("DISPLAY", ":0")
	t.Setenv("GTK_IM_MODULE", "fcitx")
	t.Setenv("QT_IM_MODULE", "ibus")
	t.Setenv("XMODIFIERS", "@im=ibus")
	t.Setenv("LANG", "zh_CN.UTF-8")

	vars := GUIEnvVars()
	joined := strings.Join(vars, "\n")
	for _, want := range []string{
		"DISPLAY=:0",
		"GTK_IM_MODULE=fcitx",
		"QT_IM_MODULE=ibus",
		"XMODIFIERS=@im=ibus",
		"LANG=zh_CN.UTF-8",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("GUIEnvVars missing %q in:\n%s", want, joined)
		}
	}

	cacheSample := `
"/usr/lib/x86_64-linux-gnu/gtk-3.0/3.0.0/immodules/im-fcitx5.so"
"fcitx" "Fcitx5" "fcitx5" "/usr/locale" "ja:ko:zh:*"
"fcitx5" "Fcitx5" "fcitx5" "/usr/locale" "ja:ko:zh:*"
"/usr/lib/x86_64-linux-gnu/gtk-3.0/3.0.0/immodules/im-xim.so"
"xim" "X Input Method" "gtk30" "/usr/share/locale" "ko:ja:th:zh"
`
	mods := make(map[string]bool)
	parseGTKIMModulesCache(cacheSample, mods)
	if !mods["fcitx"] || !mods["fcitx5"] || !mods["xim"] {
		t.Fatalf("unexpected parsed immodules: %v", mods)
	}

	hostAware := config.EnvLayout{Config: config.EnvConfig{Name: "default", Mode: config.ModeHostAware}}
	// Host running fcitx5 without GTK_IM_MODULE set (common on Ubuntu GNOME X11).
	envMap := map[string]string{
		"DISPLAY":          ":0",
		"XDG_SESSION_TYPE": "x11",
		"XMODIFIERS":       "@im=ibus",
		"QT_IM_MODULE":     "ibus",
	}
	res := resolveIMEnv(hostAware, func(k string) string { return envMap[k] }, "fcitx5", mods, false, true)
	if strings.Join(res, ",") != "GTK_IM_MODULE=fcitx" {
		t.Fatalf("resolveIMEnv(fcitx5, unset GTK_IM_MODULE) = %v, want [GTK_IM_MODULE=fcitx]", res)
	}

	// Isolated runtime missing fcitx5/ibus GTK3 modules must fall back safely to gtk-im-context-simple
	// and disable XIM (never xim, which deadlocks WebKitGTK editors), while Qt falls back to ibus when available.
	isolated := config.EnvLayout{Config: config.EnvConfig{Name: "noble", Mode: config.ModeIsolated}}
	isoMods := map[string]bool{"xim": true, "wayland": true}
	isoEnv := map[string]string{
		"GTK_IM_MODULE": "fcitx",
		"QT_IM_MODULE":  "fcitx",
		"XMODIFIERS":    "@im=fcitx",
	}
	resIso := resolveIMEnv(isolated, func(k string) string { return isoEnv[k] }, "fcitx5", isoMods, false, true)
	gotIso := strings.Join(resIso, ",")
	if !strings.Contains(gotIso, "GTK_IM_MODULE=gtk-im-context-simple") ||
		!strings.Contains(gotIso, "XMODIFIERS=@im=none") ||
		!strings.Contains(gotIso, "QT_IM_MODULE=ibus") ||
		strings.Contains(gotIso, ":xim") {
		t.Fatalf("resolveIMEnv(isolated safe fallback) = %v", resIso)
	}

	// Unset GTK_IM_MODULE with only xim available must also avoid xim and select gtk-im-context-simple.
	resUnset := resolveIMEnv(isolated, func(k string) string { return "" }, "fcitx5", isoMods, false, false)
	gotUnset := strings.Join(resUnset, ",")
	if !strings.Contains(gotUnset, "GTK_IM_MODULE=gtk-im-context-simple") ||
		!strings.Contains(gotUnset, "XMODIFIERS=@im=none") ||
		strings.Contains(gotUnset, "GTK_IM_MODULE=xim") {
		t.Fatalf("resolveIMEnv(unset GTK_IM_MODULE, xim-only) = %v", resUnset)
	}

	// When fcitx5 runs and guest only has ibus GTK3 module, prefer ibus portal over gtk-im-context-simple.
	resPortal := resolveIMEnv(isolated, func(k string) string { return isoEnv[k] }, "fcitx5", map[string]bool{"ibus": true, "xim": true}, false, true)
	gotPortal := strings.Join(resPortal, ",")
	if !strings.Contains(gotPortal, "GTK_IM_MODULE=fcitx:ibus") || strings.Contains(gotPortal, "@im=none") {
		t.Fatalf("resolveIMEnv(fcitx5 with ibus portal) = %v", resPortal)
	}

	// Wayland ibus should not force GTK_IM_MODULE=ibus when unset.
	wlEnv := map[string]string{
		"WAYLAND_DISPLAY":  "wayland-0",
		"XDG_SESSION_TYPE": "wayland",
	}
	resWL := resolveIMEnv(hostAware, func(k string) string { return wlEnv[k] }, "ibus", map[string]bool{"ibus": true}, false, true)
	for _, entry := range resWL {
		if strings.HasPrefix(entry, "GTK_IM_MODULE=") {
			t.Fatalf("expected GTK_IM_MODULE not forced on pure Wayland ibus, got %v", resWL)
		}
	}
}

func TestResolveGuestLocaleEnvAndIsolatedIMCache(t *testing.T) {
	tmp := t.TempDir()
	rootfs := filepath.Join(tmp, "rootfs")
	cUtf8Dir := filepath.Join(rootfs, "usr", "lib", "locale", "C.utf8")
	if err := os.MkdirAll(cUtf8Dir, 0o755); err != nil {
		t.Fatalf("MkdirAll C.utf8: %v", err)
	}

	isolated := config.EnvLayout{
		Config: config.EnvConfig{Name: "noble", Mode: config.ModeIsolated},
		RootFS: rootfs,
	}
	hostAware := config.EnvLayout{
		Config: config.EnvConfig{Name: "default", Mode: config.ModeHostAware},
		RootFS: rootfs,
	}

	// Unsupported host locale in isolated runtime falls back to C.UTF-8, while built-in C/POSIX stays untouched.
	envMap := map[string]string{
		"LANG":    "zh_CN.UTF-8",
		"LC_TIME": "zh_CN.UTF-8",
		"LC_ALL":  "",
	}
	got := resolveGuestLocaleEnv(isolated, func(k string) string { return envMap[k] })
	joined := strings.Join(got, ",")
	if !strings.Contains(joined, "LANG=C.UTF-8") || !strings.Contains(joined, "LC_TIME=C.UTF-8") {
		t.Fatalf("resolveGuestLocaleEnv(missing zh_CN) = %v", got)
	}

	// Maintainer scripts setting LC_ALL=C and LANG=C must not be rewritten.
	maintEnv := map[string]string{
		"LC_ALL": "C",
		"LANG":   "C",
	}
	if gotMaint := resolveGuestLocaleEnv(isolated, func(k string) string { return maintEnv[k] }); len(gotMaint) != 0 {
		t.Fatalf("expected C locale preserved, got %v", gotMaint)
	}

	// Host-aware runtime shares host /usr/lib/locale and should not rewrite LANG.
	if gotHost := resolveGuestLocaleEnv(hostAware, func(k string) string { return envMap[k] }); len(gotHost) != 0 {
		t.Fatalf("expected host-aware locale untouched, got %v", gotHost)
	}

	// Once zh_CN.utf8 exists in guest rootfs, zh_CN.UTF-8 is preserved.
	if err := os.MkdirAll(filepath.Join(rootfs, "usr", "lib", "locale", "zh_CN.utf8"), 0o755); err != nil {
		t.Fatalf("MkdirAll zh_CN.utf8: %v", err)
	}
	if gotAvail := resolveGuestLocaleEnv(isolated, func(k string) string { return envMap[k] }); len(gotAvail) != 0 {
		t.Fatalf("expected zh_CN.UTF-8 preserved when present, got %v", gotAvail)
	}

	// Isolated runtime must ignore host GTK_IM_MODULE_FILE and read only guest immodules.cache.
	hostCache := filepath.Join(tmp, "host-immodules.cache")
	_ = os.WriteFile(hostCache, []byte("\"/usr/lib/gtk-3.0/im-fcitx5.so\"\n\"fcitx\" \"Fcitx5\" \"fcitx5\" \"\" \"*\"\n"), 0o644)
	t.Setenv("GTK_IM_MODULE_FILE", hostCache)

	guestCache := filepath.Join(rootfs, "usr", "lib", "x86_64-linux-gnu", "gtk-3.0", "3.0.0", "immodules.cache")
	_ = os.MkdirAll(filepath.Dir(guestCache), 0o755)
	_ = os.WriteFile(guestCache, []byte("\"/usr/lib/gtk-3.0/im-xim.so\"\n\"xim\" \"X Input Method\" \"gtk30\" \"\" \"*\"\n"), 0o644)

	isoMods := readAvailableGTK3IMModules(isolated)
	if isoMods["fcitx"] || !isoMods["xim"] {
		t.Fatalf("expected isolated runtime to ignore host GTK_IM_MODULE_FILE, got %v", isoMods)
	}
}

func TestNestedFontMountsAndAppendFontconfigEnv(t *testing.T) {
	isDir := func(p string) bool {
		return p == "/usr/share/fonts" || p == "/usr/local/share/fonts"
	}
	hasNested := func(p string) bool {
		return p == "/run/apt-local-fonts/host" || p == "/run/apt-local-fonts/host-local"
	}

	// Nested host-aware launch (e.g. default app launched from isolated runtime) preserves /run/apt-local-fonts/*.
	nestedHostAware := collectHostFontMountsWithProbe(config.ModeHostAware, isDir, hasNested)
	if len(nestedHostAware) != 2 ||
		nestedHostAware[0].HostPath != "/run/apt-local-fonts/host" || nestedHostAware[0].GuestPath != "/run/apt-local-fonts/host" ||
		nestedHostAware[1].HostPath != "/run/apt-local-fonts/host-local" || nestedHostAware[1].GuestPath != "/run/apt-local-fonts/host-local" {
		t.Fatalf("unexpected nested host-aware mounts: %+v", nestedHostAware)
	}

	// Nested isolated launch reuses /run/apt-local-fonts/* rather than overwriting with guest /usr/share/fonts.
	nestedIso := collectHostFontMountsWithProbe(config.ModeIsolated, isDir, hasNested)
	if len(nestedIso) != 2 ||
		nestedIso[0].HostPath != "/run/apt-local-fonts/host" ||
		nestedIso[1].HostPath != "/run/apt-local-fonts/host-local" {
		t.Fatalf("unexpected nested isolated mounts: %+v", nestedIso)
	}

	tmp := t.TempDir()
	runDir := filepath.Join(tmp, "run")
	layout := config.EnvLayout{
		Config: config.EnvConfig{Name: "default", Mode: config.ModeHostAware},
		RunDir: runDir,
	}

	// Inherited managed FONTCONFIG_FILE=/run/apt-local-fonts.conf must still regenerate <runDir>/apt-local-fonts.conf.
	t.Setenv("FONTCONFIG_FILE", managedFontconfigGuestPath)
	gotManaged := appendFontconfigEnv(layout, nil, "/run", false, nestedHostAware)
	if len(gotManaged) != 1 || gotManaged[0] != "FONTCONFIG_FILE=/run/apt-local-fonts.conf" {
		t.Fatalf("appendFontconfigEnv(managed) = %v", gotManaged)
	}
	confBytes, err := os.ReadFile(filepath.Join(runDir, "apt-local-fonts.conf"))
	if err != nil {
		t.Fatalf("expected regenerated apt-local-fonts.conf: %v", err)
	}
	if !strings.Contains(string(confBytes), "<dir>/run/apt-local-fonts/host</dir>") {
		t.Fatalf("expected host font dir in regenerated conf:\n%s", string(confBytes))
	}

	// Inherited managed FONTCONFIG_FILE with empty mounts resets to /etc/fonts/fonts.conf instead of dangling.
	gotEmpty := appendFontconfigEnv(layout, nil, "/run", false, []HostFontMount{})
	if len(gotEmpty) != 1 || gotEmpty[0] != "FONTCONFIG_FILE=/etc/fonts/fonts.conf" {
		t.Fatalf("appendFontconfigEnv(managed, empty) = %v", gotEmpty)
	}

	// Custom user FONTCONFIG_FILE must remain untouched.
	t.Setenv("FONTCONFIG_FILE", "/custom/fonts.conf")
	if gotCustom := appendFontconfigEnv(layout, nil, "/run", false, nestedHostAware); len(gotCustom) != 0 {
		t.Fatalf("expected custom FONTCONFIG_FILE untouched, got %v", gotCustom)
	}
}
