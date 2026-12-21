package runtime

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/apt-local/apt-local/internal/config"
)

const (
	// HostBridgeEnv holds the Unix socket path of the host-side launch bridge
	// exposed to isolated runtime processes so nested `apt-local` invocations
	// escape back to the real host mount/user namespace.
	HostBridgeEnv        = "APT_LOCAL_HOST_BRIDGE"
	hostBridgeDisableEnv = "APT_LOCAL_NO_HOST_BRIDGE"
	hostBridgeSockEnv    = "_APT_LOCAL_BRIDGE_SOCK"
	hostBridgeReadyFDEnv = "_APT_LOCAL_BRIDGE_READY_FD"
)

type bridgeRequest struct {
	Op       string   `json:"op"`
	Args     []string `json:"args,omitempty"`
	Cwd      string   `json:"cwd,omitempty"`
	ExtraEnv []string `json:"extra_env,omitempty"`
}

type bridgeResponse struct {
	OK              bool   `json:"ok"`
	ExitCode        int    `json:"exit_code,omitempty"`
	Error           string `json:"error,omitempty"`
	Exe             string `json:"exe,omitempty"`
	ModTimeUnixNano int64  `json:"mod_time_unix_nano,omitempty"`
	PID             int    `json:"pid,omitempty"`
}

// HostBridgeDisabled reports whether host-bridge forwarding is explicitly disabled.
func HostBridgeDisabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(hostBridgeDisableEnv)))
	return v == "1" || v == "true" || v == "yes"
}

// IsNestedIsolatedEnv reports whether the current process is running inside an isolated apt-local runtime.
func IsNestedIsolatedEnv() bool {
	return os.Getenv("APT_LOCAL_MODE") == config.ModeIsolated ||
		os.Getenv("APT_LOCAL_ACTIVE_ENV") == config.RuntimeEnvName
}

// ShouldForwardToHostBridge reports whether the current apt-local invocation should
// delegate execution back to the host launch bridge instead of nesting inside runtime.
func ShouldForwardToHostBridge() bool {
	return !HostBridgeDisabled() && IsNestedIsolatedEnv() && strings.TrimSpace(os.Getenv(HostBridgeEnv)) != ""
}

// BuildBridgeRunArgs reconstructs canonical `apt-local run ...` CLI arguments for host-bridge forwarding.
func BuildBridgeRunArgs(useRuntime bool, backendOverride string, gui bool, command string, args []string) []string {
	out := make([]string, 0, len(args)+7)
	out = append(out, "run")
	if useRuntime {
		out = append(out, "--runtime")
	}
	if backendOverride != "" {
		out = append(out, "--backend", backendOverride)
	}
	if gui {
		out = append(out, "--gui")
	}
	out = append(out, "--", command)
	out = append(out, args...)
	return out
}

// BuildBridgeShellArgs reconstructs canonical `apt-local shell ...` CLI arguments for host-bridge forwarding.
func BuildBridgeShellArgs(useRuntime bool, backendOverride string, gui bool) []string {
	out := []string{"shell"}
	if useRuntime {
		out = append(out, "--runtime")
	}
	if backendOverride != "" {
		out = append(out, "--backend", backendOverride)
	}
	if gui {
		out = append(out, "--gui")
	}
	return out
}

func validateBridgeExecArgs(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("missing command arguments")
	}
	switch args[0] {
	case "run", "shell":
		return nil
	default:
		return fmt.Errorf("unsupported host-bridge subcommand %q", args[0])
	}
}

func resolveHostBridgeSocketPath(stateDir string) string {
	const maxSockPathLen = 95
	if xdg := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR")); xdg != "" {
		if info, err := os.Stat(xdg); err == nil && info.IsDir() {
			cand := filepath.Join(xdg, "apt-local-host-bridge.sock")
			if len(cand) <= maxSockPathLen {
				return cand
			}
		}
	}
	if stateDir != "" {
		cand := filepath.Join(stateDir, "host-bridge.sock")
		if len(cand) <= maxSockPathLen {
			return cand
		}
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("apt-local-host-bridge-%d.sock", os.Getuid()))
}

func sanitizeHostBridgeEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, entry := range env {
		idx := strings.IndexByte(entry, '=')
		if idx <= 0 {
			continue
		}
		k := entry[:idx]
		v := entry[idx+1:]
		switch k {
		case "APT_LOCAL_ACTIVE_ENV",
			"APT_LOCAL_MODE",
			HostBridgeEnv,
			"_APT_LOCAL_INTERNAL_SPEC",
			hostBridgeSockEnv,
			hostBridgeReadyFDEnv,
			"_APT_LOCAL_SECRET_DIR",
			"_APT_LOCAL_SECRET_READY_FD":
			continue
		case "FONTCONFIG_FILE":
			if isManagedFontconfigPath(v) {
				continue
			}
		}
		out = append(out, entry)
	}
	return out
}

func collectSafeBridgeCallerEnv() []string {
	keys := []string{
		"APT_LOCAL_DEBUG",
		"APT_LOCAL_GUI_NO_SANDBOX",
		"APT_LOCAL_NO_SECRET_FALLBACK",
		"DISPLAY",
		"WAYLAND_DISPLAY",
		"XAUTHORITY",
		"DBUS_SESSION_BUS_ADDRESS",
	}
	var out []string
	for _, k := range keys {
		if v := os.Getenv(k); v != "" {
			out = append(out, k+"="+v)
		}
	}
	return out
}

func buildBridgeExecEnv(hostEnv, callerExtra []string) []string {
	cleanHost := sanitizeHostBridgeEnv(hostEnv)
	if len(callerExtra) == 0 {
		return cleanHost
	}
	var overrides []string
	for _, entry := range callerExtra {
		idx := strings.IndexByte(entry, '=')
		if idx <= 0 {
			continue
		}
		k := entry[:idx]
		v := entry[idx+1:]
		if v == "" {
			continue
		}
		switch k {
		case "APT_LOCAL_DEBUG", "APT_LOCAL_GUI_NO_SANDBOX", "APT_LOCAL_NO_SECRET_FALLBACK":
			overrides = append(overrides, entry)
		case "DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS":
			// Only backfill display/bus vars if the host bridge did not already have them.
			if !hasEnvKey(cleanHost, k) {
				overrides = append(overrides, entry)
			}
		}
	}
	if len(overrides) == 0 {
		return cleanHost
	}
	return mergeEnv(cleanHost, overrides)
}

func resolveHostWorkDir(requested string) string {
	if requested != "" {
		if info, err := os.Stat(requested); err == nil && info.IsDir() {
			return requested
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		if info, err := os.Stat(home); err == nil && info.IsDir() {
			return home
		}
	}
	return "/"
}
