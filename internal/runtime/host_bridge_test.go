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
	if ShouldForwardToHostBridge() {
		t.Fatalf("expected ShouldForwardToHostBridge false outside isolated runtime")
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
