package runtime

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/apt-local/apt-local/internal/config"
)

func TestHostBridgeArgBuildersAndValidation(t *testing.T) {
	runArgs := BuildBridgeRunArgs(false, "", true, "winc", []string{"/tmp/a.sql"})
	wantRun := []string{"run", "--gui", "--", "winc", "/tmp/a.sql"}
	if !slices.Equal(runArgs, wantRun) {
		t.Fatalf("BuildBridgeRunArgs(local) = %v, want %v", runArgs, wantRun)
	}

	rtArgs := BuildBridgeRunArgs(true, "userns", true, "utools", []string{"--flag"})
	wantRT := []string{"run", "--runtime", "--backend", "userns", "--gui", "--", "utools", "--flag"}
	if !slices.Equal(rtArgs, wantRT) {
		t.Fatalf("BuildBridgeRunArgs(runtime) = %v, want %v", rtArgs, wantRT)
	}

	shellArgs := BuildBridgeShellArgs(false, "auto", true)
	wantShell := []string{"shell", "--backend", "auto", "--gui"}
	if !slices.Equal(shellArgs, wantShell) {
		t.Fatalf("BuildBridgeShellArgs = %v, want %v", shellArgs, wantShell)
	}

	if err := validateBridgeExecArgs(runArgs); err != nil {
		t.Fatalf("validateBridgeExecArgs(run) unexpected error: %v", err)
	}
	if err := validateBridgeExecArgs(shellArgs); err != nil {
		t.Fatalf("validateBridgeExecArgs(shell) unexpected error: %v", err)
	}
	if err := validateBridgeExecArgs([]string{"install", "foo.deb"}); err == nil {
		t.Fatalf("expected error for non-exec bridge subcommand")
	}
	if err := validateBridgeExecArgs(nil); err == nil {
		t.Fatalf("expected error for empty bridge args")
	}
}

func TestHostBridgeEnvSanitizationAndForwarding(t *testing.T) {
	hostEnv := []string{
		"DISPLAY=:0",
		"PATH=/usr/bin:/bin",
		"APT_LOCAL_ACTIVE_ENV=runtime",
		"APT_LOCAL_MODE=isolated",
		HostBridgeEnv + "=/run/user/1000/apt-local-host-bridge.sock",
		"FONTCONFIG_FILE=/run/apt-local-fonts.conf",
		"USER=tester",
	}
	callerExtra := []string{
		"APT_LOCAL_DEBUG=1",
		"APT_LOCAL_GUI_NO_SANDBOX=1",
		"DISPLAY=:99", // must not override existing host DISPLAY
		"WAYLAND_DISPLAY=wayland-0",
		"FONTCONFIG_FILE=/run/apt-local-fonts.conf",
		"LD_LIBRARY_PATH=/bad/guest/lib",
	}

	got := buildBridgeExecEnv(hostEnv, callerExtra)
	envMap := make(map[string]string, len(got))
	for _, kv := range got {
		k, v, ok := strings.Cut(kv, "=")
		if ok {
			envMap[k] = v
		}
	}

	for _, forbidden := range []string{"APT_LOCAL_ACTIVE_ENV", "APT_LOCAL_MODE", HostBridgeEnv, "FONTCONFIG_FILE", "LD_LIBRARY_PATH"} {
		if _, exists := envMap[forbidden]; exists {
			t.Fatalf("expected %s stripped from bridge exec env, got %v", forbidden, got)
		}
	}
	if envMap["DISPLAY"] != ":0" {
		t.Fatalf("DISPLAY = %q, want :0 (preserve host DISPLAY)", envMap["DISPLAY"])
	}
	if envMap["WAYLAND_DISPLAY"] != "wayland-0" {
		t.Fatalf("WAYLAND_DISPLAY = %q, want wayland-0 (backfill missing display var)", envMap["WAYLAND_DISPLAY"])
	}
	if envMap["APT_LOCAL_DEBUG"] != "1" || envMap["APT_LOCAL_GUI_NO_SANDBOX"] != "1" {
		t.Fatalf("expected safe debug flags forwarded, got %v", envMap)
	}

	// Custom user FONTCONFIG_FILE must be preserved.
	custom := sanitizeHostBridgeEnv([]string{"FONTCONFIG_FILE=/home/u/.config/custom-fonts.conf"})
	if !slices.Equal(custom, []string{"FONTCONFIG_FILE=/home/u/.config/custom-fonts.conf"}) {
		t.Fatalf("expected custom FONTCONFIG_FILE preserved, got %v", custom)
	}
}

func TestShouldForwardToHostBridge(t *testing.T) {
	t.Setenv("APT_LOCAL_MODE", config.ModeIsolated)
	t.Setenv("APT_LOCAL_ACTIVE_ENV", config.RuntimeEnvName)
	t.Setenv(HostBridgeEnv, "/run/user/1000/apt-local-host-bridge.sock")
	t.Setenv(hostBridgeDisableEnv, "")

	if !ShouldForwardToHostBridge() {
		t.Fatalf("expected ShouldForwardToHostBridge true inside isolated runtime with bridge socket")
	}

	t.Setenv(hostBridgeDisableEnv, "1")
	if ShouldForwardToHostBridge() {
		t.Fatalf("expected ShouldForwardToHostBridge false when disabled")
	}

	t.Setenv(hostBridgeDisableEnv, "")
	t.Setenv("APT_LOCAL_MODE", config.ModeHostAware)
	t.Setenv("APT_LOCAL_ACTIVE_ENV", config.LocalEnvName)
	if !ShouldForwardToHostBridge() {
		t.Fatalf("expected ShouldForwardToHostBridge true inside default/host-aware env with bridge socket")
	}

	t.Setenv("APT_LOCAL_MODE", "")
	t.Setenv("APT_LOCAL_ACTIVE_ENV", "")
	if ShouldForwardToHostBridge() {
		t.Fatalf("expected ShouldForwardToHostBridge false on real host outside apt-local")
	}
}

func TestDetectHostFontRenderPrefsAndPrepareFontconfigWithPrefs(t *testing.T) {
	// Kylin/Debian host conf.d with slight hinting and no sub-pixel rule -> rgba=none, hintstyle=hintslight.
	kylinConfD := filepath.Join(t.TempDir(), "conf.d")
	_ = os.MkdirAll(kylinConfD, 0o755)
	_ = os.WriteFile(filepath.Join(kylinConfD, "10-hinting-slight.conf"), []byte("<fontconfig/>"), 0o644)
	_ = os.WriteFile(filepath.Join(kylinConfD, "70-no-bitmaps.conf"), []byte("<fontconfig/>"), 0o644)

	kylinPrefs := DetectHostFontRenderPrefs(kylinConfD)
	if kylinPrefs.RGBA != "none" || kylinPrefs.HintStyle != "hintslight" {
		t.Fatalf("DetectHostFontRenderPrefs(kylin) = %+v, want {RGBA:none HintStyle:hintslight}", kylinPrefs)
	}

	// Ubuntu host conf.d with sub-pixel RGB and medium hinting.
	ubuntuConfD := filepath.Join(t.TempDir(), "ubuntu-conf.d")
	_ = os.MkdirAll(ubuntuConfD, 0o755)
	_ = os.WriteFile(filepath.Join(ubuntuConfD, "10-sub-pixel-rgb.conf"), []byte("<fontconfig/>"), 0o644)
	_ = os.WriteFile(filepath.Join(ubuntuConfD, "10-hinting-medium.conf"), []byte("<fontconfig/>"), 0o644)

	ubuntuPrefs := DetectHostFontRenderPrefs(ubuntuConfD)
	if ubuntuPrefs.RGBA != "rgb" || ubuntuPrefs.HintStyle != "hintmedium" {
		t.Fatalf("DetectHostFontRenderPrefs(ubuntu) = %+v, want {RGBA:rgb HintStyle:hintmedium}", ubuntuPrefs)
	}

	runDir := filepath.Join(t.TempDir(), "run")
	mounts := []HostFontMount{{HostPath: "/usr/share/fonts", GuestPath: "/run/apt-local-fonts/host"}}
	confPath, err := PrepareFontconfigWithPrefs(runDir, "/run", mounts, kylinPrefs)
	if err != nil {
		t.Fatalf("PrepareFontconfigWithPrefs: %v", err)
	}
	if confPath != "/run/apt-local-fonts.conf" {
		t.Fatalf("confPath = %q, want /run/apt-local-fonts.conf", confPath)
	}
	raw, err := os.ReadFile(filepath.Join(runDir, "apt-local-fonts.conf"))
	if err != nil {
		t.Fatalf("read apt-local-fonts.conf: %v", err)
	}
	xml := string(raw)
	hostIdx := strings.Index(xml, `<dir>/run/apt-local-fonts/host</dir>`)
	etcIdx := strings.Index(xml, `<include ignore_missing="yes">/etc/fonts/fonts.conf</include>`)
	if hostIdx < 0 || etcIdx < 0 || hostIdx > etcIdx {
		t.Fatalf("expected host font dir before /etc/fonts/fonts.conf:\n%s", xml)
	}
	if !strings.Contains(xml, `<edit name="rgba" mode="assign"><const>none</const></edit>`) ||
		!strings.Contains(xml, `<edit name="hintstyle" mode="assign"><const>hintslight</const></edit>`) ||
		!strings.Contains(xml, `<include ignore_missing="yes" prefix="xdg">fontconfig/fonts.conf</include>`) {
		t.Fatalf("expected host font render prefs and user config override in XML:\n%s", xml)
	}
}

func TestParseHostExecArgsAndPrepareHostDesktopProxies(t *testing.T) {
	envVars, cmd, args, err := ParseHostExecArgs([]string{"--", "/home/u/app/idea/bin/idea", "/tmp/a.sql"})
	if err != nil {
		t.Fatalf("ParseHostExecArgs(basic): %v", err)
	}
	if len(envVars) != 0 || cmd != "/home/u/app/idea/bin/idea" || !slices.Equal(args, []string{"/tmp/a.sql"}) {
		t.Fatalf("ParseHostExecArgs(basic) = (%v, %q, %v)", envVars, cmd, args)
	}

	envVars2, cmd2, args2, err := ParseHostExecArgs([]string{"--", "env", "FOO=bar", "BAZ=1", "/usr/bin/app", "--flag"})
	if err != nil {
		t.Fatalf("ParseHostExecArgs(env): %v", err)
	}
	if !slices.Equal(envVars2, []string{"FOO=bar", "BAZ=1"}) || cmd2 != "/usr/bin/app" || !slices.Equal(args2, []string{"--flag"}) {
		t.Fatalf("ParseHostExecArgs(env) = (%v, %q, %v)", envVars2, cmd2, args2)
	}

	// `env` with flags like `-u` must keep `env` as the command so host /usr/bin/env handles them.
	envVars3, cmd3, args3, err := ParseHostExecArgs([]string{"--", "env", "-u", "FOO", "/usr/bin/app"})
	if err != nil {
		t.Fatalf("ParseHostExecArgs(env -u): %v", err)
	}
	if len(envVars3) != 0 || cmd3 != "env" || !slices.Equal(args3, []string{"-u", "FOO", "/usr/bin/app"}) {
		t.Fatalf("ParseHostExecArgs(env -u) = (%v, %q, %v)", envVars3, cmd3, args3)
	}

	if _, _, _, err := ParseHostExecArgs([]string{"--"}); err == nil {
		t.Fatalf("expected error for missing command")
	}

	tmp := t.TempDir()
	appsDir := filepath.Join(tmp, "applications")
	skipDir := filepath.Join(tmp, "default-apps")
	proxyDir := filepath.Join(tmp, "proxy")
	_ = os.MkdirAll(appsDir, 0o755)
	_ = os.MkdirAll(skipDir, 0o755)
	selfExe := "/home/u/.local/bin/apt-local"

	// Host user app (like JetBrains IDEA) must be proxied.
	ideaDesktop := `[Desktop Entry]
Name=IntelliJ IDEA
TryExec=/home/u/app/idea/bin/idea
Exec="/home/u/app/idea/bin/idea" %f
Icon=/home/u/app/idea/bin/idea.svg
`
	_ = os.WriteFile(filepath.Join(appsDir, "jetbrains-idea.desktop"), []byte(ideaDesktop), 0o644)

	// Entry owned by default/rootfs/usr/share/applications must be skipped when skipDir is set.
	_ = os.WriteFile(filepath.Join(appsDir, "winc.desktop"), []byte("[Desktop Entry]\nExec=/usr/bin/winc %F\n"), 0o644)
	_ = os.WriteFile(filepath.Join(skipDir, "winc.desktop"), []byte("[Desktop Entry]\nExec=/usr/bin/winc %F\n"), 0o644)

	// apt-local exported desktop (by filename prefix) must be skipped.
	_ = os.WriteFile(filepath.Join(appsDir, "apt-local-default-winc.desktop"), []byte("[Desktop Entry]\nExec=/home/u/.local/bin/apt-local run --gui -- winc %F\n"), 0o644)

	// Custom desktop already calling apt-local must be skipped.
	_ = os.WriteFile(filepath.Join(appsDir, "custom-winc.desktop"), []byte("[Desktop Entry]\nExec=/home/u/.local/bin/apt-local run --gui -- winc %F\n"), 0o644)

	mounts := PrepareHostDesktopProxies(appsDir, skipDir, proxyDir, selfExe)
	if len(mounts) != 1 {
		t.Fatalf("expected 1 proxied host desktop, got %+v", mounts)
	}
	if mounts[0].GuestPath != filepath.Join(appsDir, "jetbrains-idea.desktop") {
		t.Fatalf("unexpected GuestPath: %s", mounts[0].GuestPath)
	}
	proxiedBytes, err := os.ReadFile(mounts[0].ProxyPath)
	if err != nil {
		t.Fatalf("read proxy desktop: %v", err)
	}
	proxied := string(proxiedBytes)
	wantExec := `Exec=/home/u/.local/bin/apt-local __internal-host-exec -- "/home/u/app/idea/bin/idea" %f`
	if !strings.Contains(proxied, wantExec) {
		t.Fatalf("expected rewritten Exec line %q in:\n%s", wantExec, proxied)
	}
	if strings.Contains(proxied, "TryExec=") {
		t.Fatalf("expected TryExec stripped from proxied desktop:\n%s", proxied)
	}
	// Original host file must remain completely untouched.
	origBytes, err := os.ReadFile(filepath.Join(appsDir, "jetbrains-idea.desktop"))
	if err != nil || string(origBytes) != ideaDesktop {
		t.Fatalf("host desktop file was modified unexpectedly")
	}
}
