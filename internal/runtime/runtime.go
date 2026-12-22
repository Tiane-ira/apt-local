package runtime

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/apt-local/apt-local/internal/config"
)

// Capabilities describes Linux namespace & overlay capabilities on the host.
type Capabilities struct {
	GOOS            string `json:"goos"`
	UserNS          bool   `json:"userns"`
	UserNSNote      string `json:"userns_note,omitempty"`
	KernelOverlayFS bool   `json:"kernel_overlayfs"`
	OverlayNote     string `json:"overlay_note,omitempty"`
}

// ExecSpec describes a command execution inside an apt-local environment.
type ExecSpec struct {
	Layout         config.EnvLayout `json:"layout"`
	Command        string           `json:"command"`
	Args           []string         `json:"args"`
	Cwd            string           `json:"cwd"`
	EnvVars        []string         `json:"env_vars,omitempty"`
	Interactive    bool             `json:"interactive"`
	GUIPassthrough bool             `json:"gui_passthrough"`
	FakeRoot       bool             `json:"fake_root,omitempty"`
	UseKernelOvl   bool             `json:"use_kernel_ovl"`
	OvlWorkDir     string           `json:"ovl_work_dir,omitempty"`
	HostPasswdLine    string             `json:"host_passwd_line,omitempty"`
	HostGroupLine     string             `json:"host_group_line,omitempty"`
	HostFontMounts    []HostFontMount    `json:"host_font_mounts,omitempty"`
	HostBridgeSocket  string             `json:"host_bridge_socket,omitempty"`
	HostDesktopMounts []HostDesktopMount `json:"host_desktop_mounts,omitempty"`
}

// Backend executes commands inside a virtualized or prefixed environment.
type Backend interface {
	Name() string
	Exec(ctx context.Context, spec ExecSpec) (int, error)
}

// DebugEnabled reports whether verbose runtime diagnostics are enabled via APT_LOCAL_DEBUG.
func DebugEnabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("APT_LOCAL_DEBUG")))
	return v == "1" || v == "true" || v == "yes"
}

// Debugf writes runtime diagnostics to stderr when APT_LOCAL_DEBUG is enabled.
func Debugf(format string, args ...any) {
	if DebugEnabled() {
		fmt.Fprintf(os.Stderr, "[runtime] "+format+"\n", args...)
	}
}

// SelectBackend chooses between UserNS (with Kernel OverlayFS) and Prefix fallback.
func SelectBackend(preferred string, caps Capabilities) (Backend, error) {
	if preferred == "" || preferred == config.BackendAuto {
		if caps.UserNS {
			return &UserNSBackend{UseKernelOverlay: caps.KernelOverlayFS}, nil
		}
		return &PrefixBackend{}, nil
	}

	switch preferred {
	case config.BackendUserNS:
		if !caps.UserNS {
			return nil, fmt.Errorf("userns backend requested but unavailable: %s", caps.UserNSNote)
		}
		return &UserNSBackend{UseKernelOverlay: caps.KernelOverlayFS}, nil
	case config.BackendPrefix:
		return &PrefixBackend{}, nil
	default:
		return nil, fmt.Errorf("unknown backend %q", preferred)
	}
}

// BuildChildEnv constructs environment variables with sensible userspace defaults.
func BuildChildEnv(layout config.EnvLayout, extra []string) []string {
	base := append(os.Environ(),
		"APT_LOCAL_ACTIVE_ENV="+layout.Config.Name,
		"APT_LOCAL_MODE="+layout.Config.Mode,
		"DEBIAN_FRONTEND=noninteractive",
	)
	return mergeEnv(base, extra)
}

func hasEnvKey(envVars []string, key string) bool {
	prefix := key + "="
	for _, e := range envVars {
		if strings.HasPrefix(e, prefix) {
			return true
		}
	}
	return false
}

// ResolveCommandInRootFS finds a command inside rootfs (or returns cmd as-is for PATH lookup).
func ResolveCommandInRootFS(rootfs, cmd string) string {
	if filepath.IsAbs(cmd) {
		return cmd
	}
	candidates := []string{
		filepath.Join("usr", "bin", cmd),
		filepath.Join("usr", "local", "bin", cmd),
		filepath.Join("bin", cmd),
		filepath.Join("usr", "sbin", cmd),
		filepath.Join("sbin", cmd),
	}
	for _, rel := range candidates {
		full := filepath.Join(rootfs, rel)
		if info, err := os.Lstat(full); err == nil && !info.IsDir() {
			return "/" + filepath.ToSlash(rel)
		}
	}
	return cmd
}
