package maintainer

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/apt-local/apt-local/internal/assets"
	"github.com/apt-local/apt-local/internal/config"
	aptruntime "github.com/apt-local/apt-local/internal/runtime"
)

const (
	// MaintShimsGuestDir is placed inside rootfs so all backends (UserNS, PRoot, Prefix)
	// can invoke rootless shims without extra bind mounts.
	MaintShimsGuestDir = "/var/lib/apt-local/maint-shims"
	dpkgInfoGuestDir   = "/var/lib/dpkg/info"
)

// EnsurePolicyAndShims populates policy-rc.d and maintainer helper shims inside layout.RootFS.
func EnsurePolicyAndShims(layout config.EnvLayout) error {
	policyData, err := assets.PolicyRCD()
	if err != nil {
		return fmt.Errorf("load policy-rc.d: %w", err)
	}
	policyPath := filepath.Join(layout.RootFS, "usr", "sbin", "policy-rc.d")
	if err := os.MkdirAll(filepath.Dir(policyPath), 0o755); err != nil {
		return fmt.Errorf("mkdir usr/sbin: %w", err)
	}
	if err := os.WriteFile(policyPath, policyData, 0o755); err != nil {
		return fmt.Errorf("write policy-rc.d: %w", err)
	}

	shimHostDir := filepath.Join(layout.RootFS, filepath.FromSlash(strings.TrimPrefix(MaintShimsGuestDir, "/")))
	return assets.InstallMaintainerShims(shimHostDir)
}

// RunScript writes a maintainer script (if non-nil) into /var/lib/dpkg/info inside rootfs
// and executes it inside the virtualized environment using backend.
func RunScript(ctx context.Context, backend aptruntime.Backend, layout config.EnvLayout, pkgName, phase string, scriptBytes []byte, args ...string) error {
	guestInfoDir := filepath.Join(layout.RootFS, filepath.FromSlash(strings.TrimPrefix(dpkgInfoGuestDir, "/")))
	if err := os.MkdirAll(guestInfoDir, 0o755); err != nil {
		return fmt.Errorf("mkdir guest dpkg info dir: %w", err)
	}

	guestScriptHostPath := filepath.Join(guestInfoDir, pkgName+"."+phase)
	if len(scriptBytes) > 0 {
		if err := os.WriteFile(guestScriptHostPath, scriptBytes, 0o755); err != nil {
			return fmt.Errorf("write %s.%s: %w", pkgName, phase, err)
		}
	} else {
		info, err := os.Stat(guestScriptHostPath)
		if err != nil || info.Size() == 0 {
			return nil
		}
		_ = os.Chmod(guestScriptHostPath, 0o755)
	}

	if err := EnsurePolicyAndShims(layout); err != nil {
		return err
	}

	guestScriptPath := dpkgInfoGuestDir + "/" + pkgName + "." + phase
	envVars := []string{
		"DEBIAN_FRONTEND=noninteractive",
		"DPKG_MAINTSCRIPT_PACKAGE=" + pkgName,
		"DPKG_MAINTSCRIPT_NAME=" + phase,
		"DPKG_MAINTSCRIPT_ARCH=" + layout.Config.Arch,
		"APT_LOCAL_LOG_DIR=/var/log",
		"PATH=" + MaintShimsGuestDir + ":/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	}

	code, err := backend.Exec(ctx, aptruntime.ExecSpec{
		Layout:  layout,
		Command: guestScriptPath,
		Args:    args,
		Cwd:     "/",
		EnvVars: envVars,
	})
	if err != nil {
		return fmt.Errorf("exec %s.%s: %w", pkgName, phase, err)
	}
	if code != 0 {
		return fmt.Errorf("%s.%s exited with code %d", pkgName, phase, code)
	}
	return nil
}

// RunPostInstallTriggers executes common Debian post-install triggers when present in the environment.
func RunPostInstallTriggers(ctx context.Context, backend aptruntime.Backend, layout config.EnvLayout) {
	if backend == nil || backend.Name() == "prefix" {
		return
	}

	if layout.Config.Mode == config.ModeIsolated {
		if _, err := os.Stat(filepath.Join(layout.RootFS, "sbin", "ldconfig")); err == nil {
			_, _ = backend.Exec(ctx, aptruntime.ExecSpec{
				Layout:  layout,
				Command: "/sbin/ldconfig",
				Cwd:     "/",
			})
		}
	}

	if _, err := os.Stat(filepath.Join(layout.RootFS, "usr", "share", "glib-2.0", "schemas")); err == nil {
		if _, err := os.Stat(filepath.Join(layout.RootFS, "usr", "bin", "glib-compile-schemas")); err == nil {
			_, _ = backend.Exec(ctx, aptruntime.ExecSpec{
				Layout:  layout,
				Command: "/usr/bin/glib-compile-schemas",
				Args:    []string{"/usr/share/glib-2.0/schemas"},
				Cwd:     "/",
			})
		}
	}
}
