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

// PRootBackend executes commands using ptrace-based syscall translation (PRoot) with faked uid=0.
// Serves as the automatic fallback when unprivileged user namespaces are disabled.
type PRootBackend struct {
	PRootBin string
}

func (p *PRootBackend) Name() string {
	return "proot"
}

func (p *PRootBackend) Exec(ctx context.Context, spec ExecSpec) (int, error) {
	if p.PRootBin == "" {
		return 1, fmt.Errorf("proot binary path is empty")
	}

	extraEnv := append([]string(nil), spec.EnvVars...)
	if spec.GUIPassthrough {
		extraEnv = append(GUIEnvVars(), extraEnv...)
		extraEnv = appendFontconfigEnv(spec.Layout, extraEnv, "/run", false)
	}
	if !hasEnvKey(extraEnv, "PATH") {
		extraEnv = append(extraEnv, "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
	}

	args, err := buildPRootArgs(spec)
	if err != nil {
		return 1, err
	}

	cmd := exec.CommandContext(ctx, p.PRootBin, args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = BuildChildEnv(spec.Layout, extraEnv)
	Debugf("proot exec bin=%s rootfs=%s cmd=%q args=%v", p.PRootBin, spec.Layout.RootFS, spec.Command, spec.Args)

	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return exitErr.ExitCode(), nil
		}
		return 1, fmt.Errorf("proot exec %s: %w", spec.Command, err)
	}
	return 0, nil
}

func buildPRootArgs(spec ExecSpec) ([]string, error) {
	cwd := spec.Cwd
	if cwd == "" {
		if wd, err := os.Getwd(); err == nil {
			cwd = wd
		} else {
			cwd = "/"
		}
	}

	rootDir := spec.Layout.RootFS
	var extraBinds []string

	if spec.Layout.Config.Mode != config.ModeIsolated {
		stage := filepath.Join(spec.Layout.WorkDir, "proot-stage")
		binds, err := preparePRootHostAwareStage(stage, spec.Layout.RootFS)
		if err != nil {
			return nil, fmt.Errorf("prepare proot host-aware stage: %w", err)
		}
		rootDir = stage
		extraBinds = binds
	}

	args := []string{
		"-0",
		"-r", rootDir,
		"-w", cwd,
	}
	args = append(args, extraBinds...)

	// Runtime / device / state binds.
	args = appendBindIfExists(args, "/proc", "/proc")
	args = appendBindIfExists(args, "/dev", "/dev")
	args = appendBindIfExists(args, "/tmp", "/tmp")
	args = appendBindIfExists(args, spec.Layout.RunDir, "/run")
	args = appendBindIfExists(args, spec.Layout.LogsDir, "/var/log")

	if home, err := os.UserHomeDir(); err == nil && home != "" {
		args = appendBindIfExists(args, home, home)
	}

	if spec.Layout.Config.Mode == config.ModeIsolated {
		args = appendBindIfExists(args, "/etc/resolv.conf", "/etc/resolv.conf")
		args = appendBindIfExists(args, "/etc/hosts", "/etc/hosts")
	}

	if spec.GUIPassthrough {
		if xdg := os.Getenv("XDG_RUNTIME_DIR"); xdg != "" {
			args = appendBindIfExists(args, xdg, xdg)
		}
		if xauth := os.Getenv("XAUTHORITY"); xauth != "" {
			args = appendBindIfExists(args, xauth, xauth)
		}
		if dbusSock := DBusUnixSocketPath(os.Getenv("DBUS_SESSION_BUS_ADDRESS")); dbusSock != "" {
			args = appendBindIfExists(args, dbusSock, dbusSock)
		}
		if spec.Layout.Config.Mode == config.ModeIsolated {
			args = appendBindIfExists(args, "/etc/machine-id", "/etc/machine-id")
		}
		for _, fm := range CollectHostFontMounts(spec.Layout.Config.Mode) {
			args = appendBindIfExists(args, fm.HostPath, fm.GuestPath)
		}
		args = appendBindIfExists(args, "/mnt/c/Windows/Fonts", "/mnt/c/Windows/Fonts")
	}

	target := spec.Command
	if target == "" {
		target = "/bin/bash"
	}
	cmdArgs := AdjustGUIArgsWithLayout(spec.Layout, target, spec.Args, "proot")
	args = append(args, target)
	args = append(args, cmdArgs...)
	return args, nil
}

// preparePRootHostAwareStage builds a clean staging directory with symlinks to host root
// (via /_host_root) for untouched entries and binds user rootfs entries on top.
func preparePRootHostAwareStage(stage, userRootFS string) ([]string, error) {
	if err := os.RemoveAll(stage); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(stage, 0o755); err != nil {
		return nil, err
	}

	binds := []string{"-b", "/:/_host_root"}
	topDirs := []string{"usr", "lib", "lib64", "lib32", "libx32", "bin", "sbin", "etc", "opt", "var"}

	for _, name := range topDirs {
		hostPath := "/" + name
		userPath := filepath.Join(userRootFS, name)
		stagePath := filepath.Join(stage, name)

		_, hostErr := os.Lstat(hostPath)
		_, userErr := os.Lstat(userPath)
		if hostErr != nil && userErr != nil {
			continue
		}

		if userErr != nil {
			// Untouched on user side: bind host directory directly.
			if err := os.MkdirAll(stagePath, 0o755); err != nil {
				return nil, err
			}
			binds = append(binds, "-b", hostPath+":"+hostPath)
			continue
		}

		if hostErr != nil {
			if err := os.MkdirAll(stagePath, 0o755); err != nil {
				return nil, err
			}
			binds = append(binds, "-b", userPath+":"+hostPath)
			continue
		}

		if err := mergePRootDir(hostPath, userPath, stagePath, "/"+name, &binds); err != nil {
			return nil, err
		}
	}
	return binds, nil
}

func mergePRootDir(hostDir, userDir, stageDir, guestPrefix string, binds *[]string) error {
	if err := os.MkdirAll(stageDir, 0o755); err != nil {
		return err
	}

	userEntries, err := os.ReadDir(userDir)
	if err != nil || len(userEntries) == 0 {
		*binds = append(*binds, "-b", hostDir+":"+guestPrefix)
		return nil
	}

	userSet := make(map[string]os.DirEntry, len(userEntries))
	for _, e := range userEntries {
		userSet[e.Name()] = e
	}

	if hostEntries, err := os.ReadDir(hostDir); err == nil {
		for _, he := range hostEntries {
			name := he.Name()
			if _, overridden := userSet[name]; overridden {
				continue
			}
			guestPath := guestPrefix + "/" + name
			stageChild := filepath.Join(stageDir, name)
			if he.IsDir() {
				if err := os.MkdirAll(stageChild, 0o755); err != nil {
					return err
				}
				*binds = append(*binds, "-b", filepath.Join(hostDir, name)+":"+guestPath)
			} else {
				_ = os.Symlink("/_host_root"+guestPath, stageChild)
			}
		}
	}

	for _, ue := range userEntries {
		name := ue.Name()
		uChild := filepath.Join(userDir, name)
		hChild := filepath.Join(hostDir, name)
		sChild := filepath.Join(stageDir, name)
		guestPath := guestPrefix + "/" + name

		hInfo, hErr := os.Lstat(hChild)
		if ue.IsDir() && hErr == nil && hInfo.IsDir() {
			if err := mergePRootDir(hChild, uChild, sChild, guestPath, binds); err != nil {
				return err
			}
			continue
		}
		if ue.IsDir() {
			if err := os.MkdirAll(sChild, 0o755); err != nil {
				return err
			}
			*binds = append(*binds, "-b", uChild+":"+guestPath)
			continue
		}
		if err := copyOrSymlinkFileForPRoot(uChild, sChild, guestPath, binds); err != nil {
			return err
		}
	}
	return nil
}

func copyOrSymlinkFileForPRoot(src, stageDst, guestPath string, binds *[]string) error {
	info, err := os.Lstat(src)
	if err != nil {
		return nil
	}
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(src)
		if err != nil {
			return nil
		}
		return os.Symlink(target, stageDst)
	}
	// Create empty mountpoint stub in stage and bind-map real user file onto guestPath.
	f, err := os.OpenFile(stageDst, os.O_CREATE|os.O_WRONLY, info.Mode().Perm())
	if err != nil {
		return err
	}
	_ = f.Close()
	*binds = append(*binds, "-b", src+":"+guestPath)
	return nil
}

func appendBindIfExists(args []string, hostSrc, guestDst string) []string {
	if strings.TrimSpace(hostSrc) == "" {
		return args
	}
	if _, err := os.Stat(hostSrc); err != nil {
		return args
	}
	return append(args, "-b", hostSrc+":"+guestDst)
}
