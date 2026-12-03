package runtime

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/apt-local/apt-local/internal/assets"
	"github.com/apt-local/apt-local/internal/config"
)

// Capabilities describes kernel & userspace virtualization capabilities on the host.
type Capabilities struct {
	GOOS            string `json:"goos"`
	UserNS          bool   `json:"userns"`
	UserNSNote      string `json:"userns_note,omitempty"`
	KernelOverlayFS bool   `json:"kernel_overlayfs"`
	OverlayNote     string `json:"overlay_note,omitempty"`
	FUSEDevice      bool   `json:"fuse_device"`
	PtraceAllowed   bool   `json:"ptrace_allowed"`
	EmbeddedPRoot   bool   `json:"embedded_proot"`
	EmbeddedFuseOvl bool   `json:"embedded_fuse_overlayfs"`
	PRootPath       string `json:"proot_path,omitempty"`
	FuseOverlayPath string `json:"fuse_overlay_path,omitempty"`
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
	UseKernelOvl   bool             `json:"use_kernel_ovl"`
	FuseOverlayBin string           `json:"fuse_overlay_bin,omitempty"`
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

// DetectCapabilitiesWithLibexec probes kernel capabilities and checks embedded/system proot & fuse-overlayfs.
func DetectCapabilitiesWithLibexec(libexecDir string) Capabilities {
	caps := DetectCapabilities()
	caps.EmbeddedPRoot = assets.HasEmbeddedTool("proot")
	caps.EmbeddedFuseOvl = assets.HasEmbeddedTool("fuse-overlayfs")

	if p, _, err := assets.ResolveTool("proot", libexecDir); err == nil {
		caps.PRootPath = p
	}
	if p, _, err := assets.ResolveTool("fuse-overlayfs", libexecDir); err == nil {
		caps.FuseOverlayPath = p
	}
	return caps
}

// SelectBackend chooses the appropriate runtime backend given environment preference and host capabilities.
func SelectBackend(preferred string, caps Capabilities) (Backend, error) {
	if preferred == "" || preferred == config.BackendAuto {
		if caps.UserNS {
			fuseBin := ""
			if !caps.KernelOverlayFS && caps.FUSEDevice {
				fuseBin = caps.FuseOverlayPath
			}
			return &UserNSBackend{
				UseKernelOverlay: caps.KernelOverlayFS,
				FuseOverlayBin:   fuseBin,
			}, nil
		}
		if caps.PRootPath != "" && caps.PtraceAllowed {
			return &PRootBackend{PRootBin: caps.PRootPath}, nil
		}
		return &PrefixBackend{}, nil
	}

	switch preferred {
	case config.BackendUserNS:
		if !caps.UserNS {
			return nil, fmt.Errorf("userns backend requested but unavailable: %s", caps.UserNSNote)
		}
		fuseBin := ""
		if !caps.KernelOverlayFS && caps.FUSEDevice {
			fuseBin = caps.FuseOverlayPath
		}
		return &UserNSBackend{
			UseKernelOverlay: caps.KernelOverlayFS,
			FuseOverlayBin:   fuseBin,
		}, nil
	case config.BackendPRoot:
		if caps.PRootPath == "" {
			return nil, fmt.Errorf("proot backend requested but proot binary is unavailable")
		}
		if !caps.PtraceAllowed {
			return nil, fmt.Errorf("proot backend requested but ptrace is disallowed on this host")
		}
		return &PRootBackend{PRootBin: caps.PRootPath}, nil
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
		if info, err := os.Stat(full); err == nil && !info.IsDir() {
			return "/" + filepath.ToSlash(rel)
		}
	}
	return cmd
}
