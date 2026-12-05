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
	if len(scriptBytes) == 0 && layout.InfoDir != "" {
		if data, err := os.ReadFile(filepath.Join(layout.InfoDir, pkgName+"."+phase)); err == nil && len(data) > 0 {
			scriptBytes = data
		}
	}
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

	// In isolated mode, mirror <env>/db/status to <rootfs>/var/lib/dpkg/status so dpkg-query
	// inside maintainer scripts (e.g. emacsen-common, ucf) sees unpacked/installed packages.
	if layout.Config.Mode == config.ModeIsolated {
		syncGuestDpkgStatus(layout)
	}

	// Copy debconf auxiliary files (.templates, .config) from layout.InfoDir into guest /var/lib/dpkg/info
	// so /usr/share/debconf/frontend finds templates and config scripts automatically.
	for _, aux := range []struct {
		ext  string
		mode os.FileMode
	}{
		{".templates", 0o644},
		{".config", 0o755},
	} {
		srcAux := filepath.Join(layout.InfoDir, pkgName+aux.ext)
		if data, err := os.ReadFile(srcAux); err == nil && len(data) > 0 {
			_ = os.WriteFile(filepath.Join(guestInfoDir, pkgName+aux.ext), data, aux.mode)
		}
	}

	guestScriptPath := dpkgInfoGuestDir + "/" + pkgName + "." + phase
	envVars := []string{
		"DEBIAN_FRONTEND=noninteractive",
		"LC_ALL=C",
		"LANG=C",
		"DPKG_MAINTSCRIPT_PACKAGE=" + pkgName,
		"DPKG_MAINTSCRIPT_NAME=" + phase,
		"DPKG_MAINTSCRIPT_ARCH=" + layout.Config.Arch,
		"APT_LOCAL_MODE=" + layout.Config.Mode,
		"APT_LOCAL_LOG_DIR=/var/log",
		"PATH=" + MaintShimsGuestDir + ":/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	}

	aptruntime.Debugf("maintainer script %s.%s args=%v backend=%s", pkgName, phase, args, backend.Name())
	code, err := backend.Exec(ctx, aptruntime.ExecSpec{
		Layout:   layout,
		Command:  guestScriptPath,
		Args:     args,
		Cwd:      "/",
		EnvVars:  envVars,
		FakeRoot: true,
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
				Layout:   layout,
				Command:  "/sbin/ldconfig",
				Cwd:      "/",
				FakeRoot: true,
			})
		}
	}

	if _, err := os.Stat(filepath.Join(layout.RootFS, "usr", "share", "glib-2.0", "schemas")); err == nil {
		if _, err := os.Stat(filepath.Join(layout.RootFS, "usr", "bin", "glib-compile-schemas")); err == nil {
			_, _ = backend.Exec(ctx, aptruntime.ExecSpec{
				Layout:   layout,
				Command:  "/usr/bin/glib-compile-schemas",
				Args:     []string{"/usr/share/glib-2.0/schemas"},
				Cwd:      "/",
				FakeRoot: true,
			})
		}
	}

	if gtkQuery := findGuestBinary(layout.RootFS,
		[]string{
			"/usr/lib/x86_64-linux-gnu/libgtk-3-0t64/gtk-query-immodules-3.0",
			"/usr/lib/x86_64-linux-gnu/libgtk-3-0/gtk-query-immodules-3.0",
			"/usr/lib/gtk-3-0/gtk-query-immodules-3.0",
			"/usr/bin/gtk-query-immodules-3.0",
		},
		[]string{filepath.Join(layout.RootFS, "usr", "lib", "*", "libgtk-3-0*", "gtk-query-immodules-3.0")},
	); gtkQuery != "" {
		if layout.Config.Mode == config.ModeIsolated ||
			hasAnyMatch(filepath.Join(layout.RootFS, "usr", "lib", "*", "gtk-3.0", "*", "immodules", "*.so")) ||
			hasAnyMatch(filepath.Join(layout.RootFS, "usr", "lib", "gtk-3.0", "*", "immodules", "*.so")) {
			_, _ = backend.Exec(ctx, aptruntime.ExecSpec{
				Layout:   layout,
				Command:  gtkQuery,
				Args:     []string{"--update-cache"},
				Cwd:      "/",
				FakeRoot: true,
			})
		}
	}

	if gioQuery := findGuestBinary(layout.RootFS,
		[]string{
			"/usr/lib/x86_64-linux-gnu/glib-2.0/gio-querymodules",
			"/usr/bin/gio-querymodules",
		},
		[]string{filepath.Join(layout.RootFS, "usr", "lib", "*", "glib-2.0", "gio-querymodules")},
	); gioQuery != "" {
		for _, pat := range []string{
			filepath.Join(layout.RootFS, "usr", "lib", "*", "gtk-4.0", "*", "immodules"),
			filepath.Join(layout.RootFS, "usr", "lib", "*", "gio", "modules"),
		} {
			matches, _ := filepath.Glob(pat)
			for _, hostDir := range matches {
				rel, err := filepath.Rel(layout.RootFS, hostDir)
				if err != nil {
					continue
				}
				guestDir := "/" + filepath.ToSlash(rel)
				_, _ = backend.Exec(ctx, aptruntime.ExecSpec{
					Layout:   layout,
					Command:  gioQuery,
					Args:     []string{guestDir},
					Cwd:      "/",
					FakeRoot: true,
				})
			}
		}
	}
}

func findGuestBinary(rootfs string, guestCandidates []string, hostGlobs []string) string {
	for _, guestPath := range guestCandidates {
		hostPath := filepath.Join(rootfs, filepath.FromSlash(strings.TrimPrefix(guestPath, "/")))
		if info, err := os.Stat(hostPath); err == nil && !info.IsDir() {
			return guestPath
		}
	}
	for _, pat := range hostGlobs {
		matches, err := filepath.Glob(pat)
		if err != nil {
			continue
		}
		for _, hostPath := range matches {
			if info, err := os.Stat(hostPath); err == nil && !info.IsDir() {
				if rel, rErr := filepath.Rel(rootfs, hostPath); rErr == nil {
					return "/" + filepath.ToSlash(rel)
				}
			}
		}
	}
	return ""
}

func hasAnyMatch(pat string) bool {
	matches, err := filepath.Glob(pat)
	return err == nil && len(matches) > 0
}

func syncGuestDpkgStatus(layout config.EnvLayout) {
	data, err := os.ReadFile(filepath.Join(layout.DBDir, "status"))
	if err != nil {
		return
	}
	guestStatus := filepath.Join(layout.RootFS, "var", "lib", "dpkg", "status")
	_ = os.MkdirAll(filepath.Dir(guestStatus), 0o755)
	_ = os.WriteFile(guestStatus, data, 0o644)
}
