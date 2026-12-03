package runtime

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// DBusUnixSocketPath extracts the local unix socket path from DBUS_SESSION_BUS_ADDRESS,
// e.g. "unix:path=/run/user/1000/bus,guid=..." -> "/run/user/1000/bus".
func DBusUnixSocketPath(addr string) string {
	for _, entry := range strings.Split(addr, ";") {
		if !strings.HasPrefix(entry, "unix:") {
			continue
		}
		fields := strings.Split(strings.TrimPrefix(entry, "unix:"), ",")
		for _, f := range fields {
			if strings.HasPrefix(f, "path=") {
				return strings.TrimPrefix(f, "path=")
			}
		}
	}
	return ""
}

// GUIEnvVars collects display, audio, and session bus environment variables from the host.
func GUIEnvVars() []string {
	keys := []string{
		"DISPLAY",
		"WAYLAND_DISPLAY",
		"XDG_RUNTIME_DIR",
		"DBUS_SESSION_BUS_ADDRESS",
		"XAUTHORITY",
		"XDG_SESSION_TYPE",
		"QT_QPA_PLATFORM",
		"GDK_BACKEND",
		"PULSE_SERVER",
	}
	var out []string
	for _, k := range keys {
		if v := os.Getenv(k); v != "" {
			out = append(out, k+"="+v)
		}
	}
	return out
}

// AdjustGUIArgs appends --no-sandbox for Chromium/Electron apps when running under backends
// that cannot execute SUID chrome-sandbox (e.g. PRoot or APT_LOCAL_GUI_NO_SANDBOX=1).
func AdjustGUIArgs(command string, args []string, backendName string) []string {
	if backendName != "proot" && os.Getenv("APT_LOCAL_GUI_NO_SANDBOX") != "1" {
		return args
	}
	base := strings.ToLower(filepath.Base(command))
	chromiumLike := []string{
		"chromium", "chromium-browser", "google-chrome", "google-chrome-stable",
		"code", "electron", "microsoft-edge", "brave-browser",
	}
	if !slices.Contains(chromiumLike, base) {
		return args
	}
	if slices.Contains(args, "--no-sandbox") {
		return args
	}
	return append([]string{"--no-sandbox"}, args...)
}
