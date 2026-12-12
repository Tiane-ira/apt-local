package runtime

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/apt-local/apt-local/internal/config"
)

// PrefixBackend executes commands directly on the host using userspace environment variables
// (PATH, LD_LIBRARY_PATH, XDG_DATA_DIRS, PKG_CONFIG_PATH) without namespaces or ptrace.
type PrefixBackend struct{}

func (p *PrefixBackend) Name() string {
	return "prefix"
}

func (p *PrefixBackend) Exec(ctx context.Context, spec ExecSpec) (int, error) {
	rootfs := spec.Layout.RootFS
	target := ResolveCommandInRootFS(rootfs, spec.Command)
	if strings.HasPrefix(target, "/") {
		candidate := resolveSymlinkInRootFS(rootfs, filepath.Join(rootfs, filepath.FromSlash(strings.TrimPrefix(target, "/"))))
		if _, err := os.Stat(candidate); err == nil {
			target = candidate
		} else {
			target = spec.Command
		}
	}

	adjustedArgs := AdjustGUIArgsWithLayout(spec.Layout, spec.Command, spec.Args, os.Geteuid() == 0)
	execBin, execArgs, usedGuestLinker := resolvePrefixLinkerInvocation(rootfs, spec.Command, target, adjustedArgs)
	if usedGuestLinker {
		Debugf("prefix exec via guest linker=%s target=%s", execBin, target)
	} else {
		Debugf("prefix exec direct target=%s args=%v", execBin, execArgs)
	}

	cmd := exec.CommandContext(ctx, execBin, execArgs...)
	if spec.Cwd != "" {
		cmd.Dir = spec.Cwd
	}
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	extraEnv := PrefixEnvVars(rootfs, "", true)
	hasGuestLinker := config.FindGuestLinker(rootfs) != ""
	if usedGuestLinker || hasGuestLinker {
		// Never expose guest libc.so.6 via global LD_LIBRARY_PATH; dynamic ELFs receive
		// guest library paths safely via ld-linux --library-path without breaking host /bin/sh.
		extraEnv = stripEnvKey(extraEnv, "LD_LIBRARY_PATH")
	}
	if spec.GUIPassthrough {
		extraEnv = append(extraEnv, GUIEnvVars()...)
		extraEnv = appendFontconfigEnv(spec.Layout, extraEnv, "", true, nil)
		extraEnv = appendIMEnv(spec.Layout, extraEnv)
	}
	extraEnv = append(extraEnv, spec.EnvVars...)
	merged := mergeEnv(BuildChildEnv(spec.Layout, nil), extraEnv)
	if (usedGuestLinker || hasGuestLinker) && !hasEnvKey(spec.EnvVars, "LD_LIBRARY_PATH") {
		merged = stripEnvKey(merged, "LD_LIBRARY_PATH")
	}
	cmd.Env = merged

	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return exitErr.ExitCode(), nil
		}
		return 1, fmt.Errorf("prefix exec %s: %w", spec.Command, err)
	}
	return 0, nil
}

// resolveSymlinkInRootFS resolves an absolute symlink inside rootfs (e.g., /usr/bin/app -> /opt/app/bin/app)
// to <rootfs>/opt/app/bin/app when running under PrefixBackend without chroot.
func resolveSymlinkInRootFS(rootfs, hostCandidate string) string {
	cur := hostCandidate
	for depth := 0; depth < 8; depth++ {
		info, err := os.Lstat(cur)
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			return cur
		}
		linkTarget, err := os.Readlink(cur)
		if err != nil {
			return cur
		}
		if filepath.IsAbs(linkTarget) {
			cur = filepath.Join(rootfs, filepath.FromSlash(strings.TrimPrefix(linkTarget, "/")))
		} else {
			cur = filepath.Join(filepath.Dir(cur), linkTarget)
		}
	}
	return cur
}

// PrefixEnvVars returns shell environment assignments pointing into rootfs and optional shim binDir.
func PrefixEnvVars(rootfs, binDir string, includeDev bool) []string {
	sep := string(os.PathListSeparator)

	var pathDirs []string
	if binDir != "" {
		pathDirs = append(pathDirs, binDir)
	}
	pathDirs = append(pathDirs,
		filepath.Join(rootfs, "usr", "local", "bin"),
		filepath.Join(rootfs, "usr", "bin"),
		filepath.Join(rootfs, "bin"),
		filepath.Join(rootfs, "usr", "sbin"),
		filepath.Join(rootfs, "sbin"),
	)
	libDirs := []string{
		filepath.Join(rootfs, "usr", "lib", "x86_64-linux-gnu"),
		filepath.Join(rootfs, "lib", "x86_64-linux-gnu"),
		filepath.Join(rootfs, "usr", "lib"),
		filepath.Join(rootfs, "lib"),
	}
	dataDirs := []string{
		filepath.Join(rootfs, "usr", "local", "share"),
		filepath.Join(rootfs, "usr", "share"),
	}

	vars := []string{
		"PATH=" + prependEnv("PATH", strings.Join(pathDirs, sep), sep),
		"LD_LIBRARY_PATH=" + prependEnv("LD_LIBRARY_PATH", strings.Join(libDirs, sep), sep),
		"XDG_DATA_DIRS=" + prependEnv("XDG_DATA_DIRS", strings.Join(dataDirs, sep), sep),
	}

	if includeDev {
		pkgConfigDirs := []string{
			filepath.Join(rootfs, "usr", "lib", "x86_64-linux-gnu", "pkgconfig"),
			filepath.Join(rootfs, "usr", "lib", "pkgconfig"),
			filepath.Join(rootfs, "usr", "share", "pkgconfig"),
		}
		includeDirs := []string{
			filepath.Join(rootfs, "usr", "include", "x86_64-linux-gnu"),
			filepath.Join(rootfs, "usr", "include"),
		}
		vars = append(vars,
			"PKG_CONFIG_PATH="+prependEnv("PKG_CONFIG_PATH", strings.Join(pkgConfigDirs, sep), sep),
			"CPATH="+prependEnv("CPATH", strings.Join(includeDirs, sep), sep),
			"LIBRARY_PATH="+prependEnv("LIBRARY_PATH", strings.Join(libDirs, sep), sep),
			"CMAKE_PREFIX_PATH="+prependEnv("CMAKE_PREFIX_PATH", filepath.Join(rootfs, "usr"), sep),
		)
	}

	return vars
}

func prependEnv(key, prefix, sep string) string {
	cur := os.Getenv(key)
	if cur == "" {
		return prefix
	}
	return prefix + sep + cur
}

func mergeEnv(base, overrides []string) []string {
	kv := make(map[string]string, len(base)+len(overrides))
	order := make([]string, 0, len(base)+len(overrides))
	add := func(entry string) {
		idx := strings.IndexByte(entry, '=')
		if idx <= 0 {
			return
		}
		k := entry[:idx]
		if _, exists := kv[k]; !exists {
			order = append(order, k)
		}
		kv[k] = entry[idx+1:]
	}
	for _, e := range base {
		add(e)
	}
	for _, e := range overrides {
		add(e)
	}
	out := make([]string, 0, len(order))
	for _, k := range order {
		out = append(out, k+"="+kv[k])
	}
	return out
}
