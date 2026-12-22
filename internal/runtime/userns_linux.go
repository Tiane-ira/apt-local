//go:build linux

package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/apt-local/apt-local/internal/config"
)

const internalSpecEnv = "_APT_LOCAL_INTERNAL_SPEC"

// UserNSBackend executes commands inside an unprivileged Linux user+mount namespace.
type UserNSBackend struct {
	UseKernelOverlay bool
}

func (u *UserNSBackend) Name() string {
	if u.UseKernelOverlay {
		return "userns+overlayfs"
	}
	return "userns+bind-merge"
}

func (u *UserNSBackend) Exec(ctx context.Context, spec ExecSpec) (int, error) {
	spec.UseKernelOvl = u.UseKernelOverlay
	if spec.Cwd == "" {
		if cwd, err := os.Getwd(); err == nil {
			spec.Cwd = cwd
		} else {
			spec.Cwd = "/"
		}
	}

	extraEnv := append([]string(nil), spec.EnvVars...)
	if spec.GUIPassthrough {
		spec.HostFontMounts = CollectHostFontMounts(spec.Layout.Config.Mode)
		extraEnv = append(GUIEnvVars(), extraEnv...)
		extraEnv = appendFontconfigEnv(spec.Layout, extraEnv, "/run", false, spec.HostFontMounts)
		extraEnv = appendIMEnv(spec.Layout, extraEnv)
	}
	exe, err := os.Executable()
	if err != nil {
		return 1, fmt.Errorf("resolve executable: %w", err)
	}

	extraEnv = appendLocaleEnv(spec.Layout, extraEnv)
	if !spec.FakeRoot {
		stateDir := ""
		if spec.Layout.RunDir != "" {
			stateDir = filepath.Dir(filepath.Dir(filepath.Dir(spec.Layout.RunDir)))
		}
		if bridgeSock := EnsureHostBridge(stateDir); bridgeSock != "" {
			spec.HostBridgeSocket = bridgeSock
			extraEnv = append(extraEnv, HostBridgeEnv+"="+bridgeSock)
			if spec.GUIPassthrough && spec.Layout.WorkDir != "" && !IsInsideAptLocalEnv() {
				spec.HostDesktopMounts = append(spec.HostDesktopMounts, PrepareHostDesktopProxies(
					resolveHostUserApplicationsDir(),
					"",
					filepath.Join(spec.Layout.WorkDir, "host-desktops"),
					exe,
				)...)
				if spec.Layout.Config.Mode == config.ModeHostAware {
					spec.HostDesktopMounts = append(spec.HostDesktopMounts, PrepareHostDesktopProxies(
						"/usr/share/applications",
						filepath.Join(spec.Layout.RootFS, "usr", "share", "applications"),
						filepath.Join(spec.Layout.WorkDir, "host-sys-desktops"),
						exe,
					)...)
				}
			}
		}
	}
	spec.Args = AdjustGUIArgsWithLayout(spec.Layout, spec.Command, spec.Args, spec.FakeRoot || os.Getuid() == 0)

	if spec.Layout.Config.Mode != config.ModeIsolated && u.UseKernelOverlay && spec.Layout.WorkDir != "" && spec.OvlWorkDir == "" {
		if mkErr := os.MkdirAll(spec.Layout.WorkDir, 0o755); mkErr == nil {
			if ovlDir, tmpErr := os.MkdirTemp(spec.Layout.WorkDir, "ovl-run-*"); tmpErr == nil {
				spec.OvlWorkDir = ovlDir
				defer os.RemoveAll(ovlDir)
			}
		}
	}

	hostUID := os.Getuid()
	hostGID := os.Getgid()
	if spec.Layout.Config.Mode == config.ModeIsolated && !spec.FakeRoot {
		spec.HostPasswdLine, spec.HostGroupLine = resolveHostIdentityLines(hostUID, hostGID)
	}

	payload, err := json.Marshal(spec)
	if err != nil {
		return 1, fmt.Errorf("marshal exec spec: %w", err)
	}

	// Pin this goroutine to its OS thread so Pdeathsig fires only when this Exec invocation dies,
	// not when an arbitrary Go scheduler M thread exits.
	goruntime.LockOSThread()
	defer goruntime.UnlockOSThread()

	cmd := exec.CommandContext(ctx, exe, "__internal-exec")
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = append(BuildChildEnv(spec.Layout, extraEnv), internalSpecEnv+"="+string(payload))
	Debugf("userns (%s) exec cmd=%q args=%v env=%s mode=%s fake_root=%v", u.Name(), spec.Command, spec.Args, spec.Layout.Config.Name, spec.Layout.Config.Mode, spec.FakeRoot)

	containerUID := hostUID
	containerGID := hostGID
	if spec.FakeRoot {
		containerUID = 0
		containerGID = 0
	}
	sysProcAttr := &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
		UidMappings: []syscall.SysProcIDMap{
			{ContainerID: containerUID, HostID: hostUID, Size: 1},
		},
		GidMappings: []syscall.SysProcIDMap{
			{ContainerID: containerGID, HostID: hostGID, Size: 1},
		},
		GidMappingsEnableSetgroups: false,
		Pdeathsig:                  syscall.SIGTERM,
	}
	if containerUID != 0 {
		sysProcAttr.AmbientCaps = []uintptr{
			unix.CAP_SYS_ADMIN,
			unix.CAP_SYS_CHROOT,
			unix.CAP_DAC_OVERRIDE,
			unix.CAP_DAC_READ_SEARCH,
		}
	}
	cmd.SysProcAttr = sysProcAttr

	if err := cmd.Start(); err != nil {
		return 1, fmt.Errorf("userns exec %s: %w", spec.Command, err)
	}

	// Trap SIGINT so Ctrl+C in interactive shells doesn't kill the wrapper before the child,
	// and forward SIGTERM/SIGHUP so desktop/session termination shuts down the child cleanly.
	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	stopSig := make(chan struct{})
	sigDone := make(chan struct{})
	go func() {
		defer close(sigDone)
		for {
			select {
			case sig := <-sigCh:
				if sig == syscall.SIGINT {
					continue
				}
				if cmd.Process != nil {
					_ = cmd.Process.Signal(sig)
				}
			case <-stopSig:
				return
			}
		}
	}()

	err = cmd.Wait()
	signal.Stop(sigCh)
	close(stopSig)
	<-sigDone

	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return exitErr.ExitCode(), nil
		}
		return 1, fmt.Errorf("userns exec %s: %w", spec.Command, err)
	}
	return 0, nil
}

// RunInternalExec runs inside the child UserNS+MountNS process, constructs the virtual rootfs,
// pivots root, and execs the target binary.
func RunInternalExec() error {
	goruntime.LockOSThread()
	raw := os.Getenv(internalSpecEnv)
	if raw == "" {
		return fmt.Errorf("missing %s", internalSpecEnv)
	}
	_ = os.Unsetenv(internalSpecEnv)

	var spec ExecSpec
	if err := json.Unmarshal([]byte(raw), &spec); err != nil {
		return fmt.Errorf("unmarshal exec spec: %w", err)
	}

	if err := syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("make / private: %w", err)
	}

	stage := filepath.Join(spec.Layout.WorkDir, "stage")
	if err := os.MkdirAll(stage, 0o755); err != nil {
		return fmt.Errorf("mkdir stage: %w", err)
	}
	if err := syscall.Mount("tmpfs", stage, "tmpfs", 0, "mode=0755"); err != nil {
		return fmt.Errorf("mount tmpfs stage: %w", err)
	}

	if spec.Layout.Config.Mode == config.ModeIsolated {
		if err := setupIsolatedRoot(stage, spec.Layout.RootFS); err != nil {
			return err
		}
	} else {
		ovlWorkRoot := spec.OvlWorkDir
		if ovlWorkRoot == "" {
			ovlWorkRoot = spec.Layout.WorkDir
		}
		if err := setupHostAwareRoot(stage, spec.Layout, ovlWorkRoot, spec.UseKernelOvl); err != nil {
			return err
		}
	}

	if err := mountRuntimeDirs(stage, spec); err != nil {
		return err
	}

	if err := switchRoot(stage); err != nil {
		return err
	}

	// Ensure standard Debian PATH inside virtual root unless caller explicitly overrode PATH.
	if !hasEnvKey(spec.EnvVars, "PATH") {
		_ = os.Setenv("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
	}

	if spec.Cwd != "" {
		if err := os.Chdir(spec.Cwd); err != nil {
			_ = os.Chdir("/")
		}
	}

	target := spec.Command
	if target == "" {
		target = "/bin/bash"
		if _, err := os.Stat(target); err != nil {
			target = "/bin/sh"
		}
	}
	resolved, err := exec.LookPath(target)
	if err != nil {
		return fmt.Errorf("command %q not found in virtual root: %w", target, err)
	}

	if !spec.FakeRoot && os.Geteuid() != 0 {
		dropAllCapabilities()
	}

	argv := append([]string{target}, spec.Args...)
	return syscall.Exec(resolved, argv, os.Environ())
}

func dropAllCapabilities() {
	_ = unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0)
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	_ = unix.Capset(&hdr, &data[0])
}

func setupIsolatedRoot(stage, rootfs string) error {
	if err := syscall.Mount(rootfs, stage, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
		return fmt.Errorf("bind isolated rootfs: %w", err)
	}
	return nil
}

func setupHostAwareRoot(stage string, layout config.EnvLayout, ovlWorkRoot string, useKernelOvl bool) error {
	topDirs := []string{"usr", "lib", "lib64", "lib32", "libx32", "bin", "sbin", "etc", "opt", "var"}
	for _, name := range topDirs {
		hostPath := "/" + name
		userPath := filepath.Join(layout.RootFS, name)
		stagePath := filepath.Join(stage, name)

		hostInfo, hostErr := os.Lstat(hostPath)
		_, userErr := os.Lstat(userPath)
		if hostErr != nil && userErr != nil {
			continue
		}

		// Preserve usrmerge symlinks like /bin -> usr/bin, /lib -> usr/lib.
		if hostErr == nil && hostInfo.Mode()&os.ModeSymlink != 0 && userErr != nil {
			linkTarget, err := os.Readlink(hostPath)
			if err == nil {
				_ = os.Symlink(linkTarget, stagePath)
				continue
			}
		}

		if err := os.MkdirAll(stagePath, 0o755); err != nil {
			return fmt.Errorf("mkdir %s: %w", stagePath, err)
		}

		if hostErr != nil {
			if err := syscall.Mount(userPath, stagePath, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
				return fmt.Errorf("bind user dir %s: %w", userPath, err)
			}
			continue
		}

		if useKernelOvl {
			if err := os.MkdirAll(userPath, 0o755); err != nil {
				return fmt.Errorf("mkdir user upper %s: %w", userPath, err)
			}
			workDir := filepath.Join(ovlWorkRoot, "ovl-"+name)
			if err := os.MkdirAll(workDir, 0o755); err != nil {
				return fmt.Errorf("mkdir ovl work %s: %w", workDir, err)
			}
			if tryKernelOverlay(hostPath, userPath, stagePath, workDir) {
				continue
			}
			Debugf("userns overlayfs failed for /%s, trying subdir overlay", name)
			if err := setupSubdirOverlay(hostPath, userPath, stagePath, ovlWorkRoot, name); err == nil {
				continue
			}
		}

		// Fallback: bind host directory, or overlay merged subtrees where userPath has files.
		if userErr != nil {
			if err := bindReadOnly(hostPath, stagePath); err != nil {
				return err
			}
			continue
		}
		if err := bindMergeDir(hostPath, userPath, stagePath); err != nil {
			return fmt.Errorf("bind-merge /%s: %w", name, err)
		}
	}
	return nil
}

func tryKernelOverlay(lowerDir, upperDir, stageDir, workDir string) bool {
	if err := os.MkdirAll(upperDir, 0o755); err != nil {
		return false
	}
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		return false
	}
	opts := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s", lowerDir, upperDir, workDir)
	if err := syscall.Mount("overlay", stageDir, "overlay", 0, opts+",userxattr"); err == nil {
		return true
	}
	return syscall.Mount("overlay", stageDir, "overlay", 0, opts) == nil
}

// setupSubdirOverlay handles host directories that contain submounts (e.g. /usr with /usr/lib/wsl/lib
// or /var with /var/lib/docker) by mounting kernel overlayfs on each submount-free subdirectory.
func setupSubdirOverlay(hostDir, userDir, stageDir, workRoot, relKey string) error {
	hostEntries, err := os.ReadDir(hostDir)
	if err != nil {
		return bindReadOnly(hostDir, stageDir)
	}

	hasNonDir := false
	for _, he := range hostEntries {
		if !he.IsDir() {
			hasNonDir = true
			break
		}
	}

	// /var/lib frequently has submounts (e.g. /var/lib/docker) and needs RW persistence
	// so maintainer scripts creating /var/lib/<pkg> persist across invocations.
	userBound := false
	if relKey == "var/lib" || (!hasNonDir && strings.HasPrefix(relKey, "var/")) {
		if err := os.MkdirAll(userDir, 0o755); err == nil {
			if err := syscall.Mount(userDir, stageDir, "", syscall.MS_BIND, ""); err == nil {
				userBound = true
			}
		}
	}

	userEntries, _ := os.ReadDir(userDir)
	seen := make(map[string]bool)

	for _, he := range hostEntries {
		name := he.Name()
		seen[name] = true
		hChild := filepath.Join(hostDir, name)
		uChild := filepath.Join(userDir, name)
		sChild := filepath.Join(stageDir, name)
		childKey := strings.ReplaceAll(relKey+"/"+name, "/", "_")

		if !he.IsDir() {
			if userBound {
				continue
			}
			if _, uErr := os.Lstat(uChild); uErr == nil {
				_ = bindOrSymlinkEntry(uChild, sChild, he.Type())
			} else {
				_ = bindOrSymlinkEntry(hChild, sChild, he.Type())
			}
			continue
		}

		// Skip unreadable root-only host submounts (e.g. /var/lib/docker).
		if _, rErr := os.ReadDir(hChild); rErr != nil {
			if _, uErr := os.Lstat(uChild); uErr == nil {
				_ = os.MkdirAll(sChild, 0o755)
				_ = syscall.Mount(uChild, sChild, "", syscall.MS_BIND|syscall.MS_REC, "")
			}
			continue
		}

		if err := os.MkdirAll(sChild, 0o755); err != nil {
			return err
		}
		wChild := filepath.Join(workRoot, "ovl-"+childKey)
		if tryKernelOverlay(hChild, uChild, sChild, wChild) {
			continue
		}
		if err := setupSubdirOverlay(hChild, uChild, sChild, workRoot, relKey+"/"+name); err != nil {
			_ = bindReadOnly(hChild, sChild)
		}
	}

	for _, ue := range userEntries {
		name := ue.Name()
		if seen[name] {
			continue
		}
		uChild := filepath.Join(userDir, name)
		sChild := filepath.Join(stageDir, name)
		if err := bindOrSymlinkEntry(uChild, sChild, ue.Type()); err != nil {
			return err
		}
	}
	return nil
}

// bindMergeDir creates a shallow merged view of hostDir (RO) and userDir (RW) inside stageDir
// without requiring OverlayFS or FUSE.
func bindMergeDir(hostDir, userDir, stageDir string) error {
	userEntries, err := os.ReadDir(userDir)
	if err != nil {
		return bindReadOnly(hostDir, stageDir)
	}
	if len(userEntries) == 0 {
		return bindReadOnly(hostDir, stageDir)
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
			hChild := filepath.Join(hostDir, name)
			sChild := filepath.Join(stageDir, name)
			if err := bindOrSymlinkEntry(hChild, sChild, he.Type()); err != nil {
				return err
			}
		}
	}

	for _, ue := range userEntries {
		name := ue.Name()
		uChild := filepath.Join(userDir, name)
		hChild := filepath.Join(hostDir, name)
		sChild := filepath.Join(stageDir, name)

		hInfo, hErr := os.Lstat(hChild)
		if ue.IsDir() && hErr == nil && hInfo.IsDir() {
			if err := os.MkdirAll(sChild, 0o755); err != nil {
				return err
			}
			if err := bindMergeDir(hChild, uChild, sChild); err != nil {
				return err
			}
			continue
		}
		if err := bindOrSymlinkEntry(uChild, sChild, ue.Type()); err != nil {
			return err
		}
	}
	return nil
}

func bindOrSymlinkEntry(src, dst string, mode os.FileMode) error {
	info, err := os.Lstat(src)
	if err != nil {
		return nil
	}
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(src)
		if err != nil {
			return nil
		}
		return os.Symlink(target, dst)
	}
	if info.IsDir() || mode.IsDir() {
		if err := os.MkdirAll(dst, 0o755); err != nil {
			return err
		}
		return syscall.Mount(src, dst, "", syscall.MS_BIND|syscall.MS_REC, "")
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY, info.Mode().Perm())
	if err != nil {
		return err
	}
	_ = f.Close()
	return syscall.Mount(src, dst, "", syscall.MS_BIND, "")
}

func bindReadOnly(src, dst string) error {
	if err := syscall.Mount(src, dst, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
		return fmt.Errorf("bind %s -> %s: %w", src, dst, err)
	}
	// Best-effort read-only remount (may return EPERM on nested mounts inside userns).
	_ = syscall.Mount("", dst, "", syscall.MS_BIND|syscall.MS_REMOUNT|syscall.MS_RDONLY|syscall.MS_REC, "")
	return nil
}

func mountRuntimeDirs(stage string, spec ExecSpec) error {
	procDir := filepath.Join(stage, "proc")
	_ = os.MkdirAll(procDir, 0o755)
	if err := syscall.Mount("proc", procDir, "proc", 0, ""); err != nil {
		// Fallback to binding host /proc when mounting new procfs is disallowed.
		if bErr := syscall.Mount("/proc", procDir, "", syscall.MS_BIND|syscall.MS_REC, ""); bErr != nil {
			return fmt.Errorf("mount /proc (%v) and bind fallback (%v) failed", err, bErr)
		}
	}

	if err := mountDevices(stage, spec.GUIPassthrough); err != nil {
		return err
	}

	// Redirect /run and /var/log to user state dirs.
	bindDirIfPresent(spec.Layout.RunDir, filepath.Join(stage, "run"))
	bindDirIfPresent(spec.Layout.LogsDir, filepath.Join(stage, "var", "log"))
	bindDirIfPresent("/tmp", filepath.Join(stage, "tmp"))

	home, _ := os.UserHomeDir()
	homeMounted := false
	if home != "" {
		homeMounted = bindDirIfPresent(home, filepath.Join(stage, strings.TrimPrefix(home, "/")))
	}

	if spec.Layout.Config.Mode == config.ModeIsolated {
		bindFileIfPresent("/etc/resolv.conf", filepath.Join(stage, "etc", "resolv.conf"))
		bindFileIfPresent("/etc/hosts", filepath.Join(stage, "etc", "hosts"))
		if !spec.FakeRoot {
			mountIsolatedIdentityFile(stage, spec.Layout.WorkDir, "passwd", os.Getuid(), 7, spec.HostPasswdLine)
			mountIsolatedIdentityFile(stage, spec.Layout.WorkDir, "group", os.Getgid(), 4, spec.HostGroupLine)
		}
	}

	xdg := os.Getenv("XDG_RUNTIME_DIR")
	xdgMounted := false
	if spec.GUIPassthrough {
		if xdg != "" {
			xdgMounted = bindDirIfPresent(xdg, filepath.Join(stage, strings.TrimPrefix(xdg, "/")))
		}
		if xauth := os.Getenv("XAUTHORITY"); xauth != "" && (!xdgMounted || !isPathWithin(xauth, xdg)) {
			bindFileIfPresent(xauth, filepath.Join(stage, strings.TrimPrefix(xauth, "/")))
		}
		if dbusSock := DBusUnixSocketPath(EffectiveDBusSessionAddress()); dbusSock != "" && (!xdgMounted || !isPathWithin(dbusSock, xdg)) {
			bindFileIfPresent(dbusSock, filepath.Join(stage, strings.TrimPrefix(dbusSock, "/")))
		}
		bindFileIfPresent("/run/dbus/system_bus_socket", filepath.Join(stage, "run", "dbus", "system_bus_socket"))
		if spec.Layout.Config.Mode == config.ModeIsolated {
			if _, err := os.Stat("/etc/machine-id"); err == nil {
				bindFileIfPresent("/etc/machine-id", filepath.Join(stage, "etc", "machine-id"))
				if _, err := os.Stat(filepath.Join(stage, "var", "lib", "dbus", "machine-id")); err == nil {
					bindFileIfPresent("/etc/machine-id", filepath.Join(stage, "var", "lib", "dbus", "machine-id"))
				}
			}
		}
		fontMounts := spec.HostFontMounts
		if len(fontMounts) == 0 {
			fontMounts = CollectHostFontMounts(spec.Layout.Config.Mode)
		}
		for _, fm := range fontMounts {
			bindDirReadOnlyIfPresent(fm.HostPath, filepath.Join(stage, strings.TrimPrefix(fm.GuestPath, "/")))
		}
		bindDirReadOnlyIfPresent("/mnt/c/Windows/Fonts", filepath.Join(stage, "mnt", "c", "Windows", "Fonts"))
	}

	if spec.HostBridgeSocket != "" &&
		(!xdgMounted || !isPathWithin(spec.HostBridgeSocket, xdg)) &&
		(!homeMounted || !isPathWithin(spec.HostBridgeSocket, home)) {
		bindFileIfPresent(spec.HostBridgeSocket, filepath.Join(stage, strings.TrimPrefix(spec.HostBridgeSocket, "/")))
	}
	for _, dm := range spec.HostDesktopMounts {
		guestPath := filepath.Join(stage, strings.TrimPrefix(dm.GuestPath, "/"))
		if info, err := os.Stat(guestPath); err == nil && !info.IsDir() {
			bindFileReadOnlyIfPresent(dm.ProxyPath, guestPath)
		}
	}

	return nil
}

func mountDevices(stage string, gui bool) error {
	devDir := filepath.Join(stage, "dev")
	if err := os.MkdirAll(devDir, 0o755); err != nil {
		return err
	}
	if err := syscall.Mount("tmpfs", devDir, "tmpfs", syscall.MS_NOSUID|syscall.MS_STRICTATIME, "mode=0755"); err != nil {
		return fmt.Errorf("mount tmpfs /dev: %w", err)
	}

	nodes := []string{"null", "zero", "full", "random", "urandom", "tty"}
	for _, n := range nodes {
		bindFileIfPresent(filepath.Join("/dev", n), filepath.Join(devDir, n))
	}
	bindDirIfPresent("/dev/shm", filepath.Join(devDir, "shm"))

	ptsDir := filepath.Join(devDir, "pts")
	if err := os.MkdirAll(ptsDir, 0o755); err == nil {
		if err := syscall.Mount("devpts", ptsDir, "devpts", syscall.MS_NOSUID|syscall.MS_NOEXEC, "newinstance,ptmxmode=0666,mode=0620"); err == nil {
			_ = os.Symlink("pts/ptmx", filepath.Join(devDir, "ptmx"))
		} else {
			bindDirIfPresent("/dev/pts", ptsDir)
			bindFileIfPresent("/dev/ptmx", filepath.Join(devDir, "ptmx"))
		}
	}

	devSymlinks := [][2]string{
		{"/proc/self/fd", "fd"},
		{"/proc/self/fd/0", "stdin"},
		{"/proc/self/fd/1", "stdout"},
		{"/proc/self/fd/2", "stderr"},
	}
	for _, link := range devSymlinks {
		_ = os.Symlink(link[0], filepath.Join(devDir, link[1]))
	}

	if gui {
		bindDirIfPresent("/dev/dri", filepath.Join(devDir, "dri"))
		bindDirIfPresent("/dev/snd", filepath.Join(devDir, "snd"))
	}
	return nil
}

func bindDirIfPresent(src, dst string) bool {
	info, err := os.Stat(src)
	if err != nil || !info.IsDir() {
		return false
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return false
	}
	return syscall.Mount(src, dst, "", syscall.MS_BIND|syscall.MS_REC, "") == nil
}

func isPathWithin(target, base string) bool {
	if target == "" || base == "" {
		return false
	}
	cleanTarget := filepath.Clean(target)
	cleanBase := filepath.Clean(base)
	if cleanTarget == cleanBase {
		return true
	}
	rel, err := filepath.Rel(cleanBase, cleanTarget)
	return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func bindDirReadOnlyIfPresent(src, dst string) {
	info, err := os.Stat(src)
	if err != nil || !info.IsDir() {
		return
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return
	}
	_ = bindReadOnly(src, dst)
}

func bindFileIfPresent(src, dst string) {
	info, err := os.Stat(src)
	if err != nil || info.IsDir() {
		return
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return
	}
	if _, lerr := os.Lstat(dst); lerr != nil {
		f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			return
		}
		_ = f.Close()
	}
	_ = syscall.Mount(src, dst, "", syscall.MS_BIND, "")
}

func bindFileReadOnlyIfPresent(src, dst string) {
	bindFileIfPresent(src, dst)
	_ = syscall.Mount("", dst, "", syscall.MS_BIND|syscall.MS_REMOUNT|syscall.MS_RDONLY, "")
}

func mountIsolatedIdentityFile(stage, workDir, filename string, id, minFields int, hostLine string) {
	if hostLine == "" || workDir == "" {
		return
	}
	guestPath := filepath.Join(stage, "etc", filename)
	guestData, err := os.ReadFile(guestPath)
	if err != nil && !os.IsNotExist(err) {
		return
	}
	merged, changed := mergeIdentityFile(guestData, id, minFields, hostLine)
	if !changed {
		return
	}
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		return
	}
	cachePath := filepath.Join(workDir, "isolated-"+filename)
	if existing, err := os.ReadFile(cachePath); err != nil || !bytes.Equal(existing, merged) {
		tmpFile, err := os.CreateTemp(workDir, "isolated-"+filename+"-*")
		if err != nil {
			return
		}
		tmpPath := tmpFile.Name()
		if err := tmpFile.Chmod(0o644); err != nil {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
			return
		}
		if _, err := tmpFile.Write(merged); err != nil {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
			return
		}
		if err := tmpFile.Close(); err != nil {
			_ = os.Remove(tmpPath)
			return
		}
		if err := os.Rename(tmpPath, cachePath); err != nil {
			_ = os.Remove(tmpPath)
			return
		}
	}
	bindFileReadOnlyIfPresent(cachePath, guestPath)
}

func switchRoot(stage string) error {
	oldRoot := filepath.Join(stage, ".pivot_old")
	if err := os.MkdirAll(oldRoot, 0o755); err == nil {
		if err := syscall.PivotRoot(stage, oldRoot); err == nil {
			if err := os.Chdir("/"); err != nil {
				return err
			}
			_ = syscall.Unmount("/.pivot_old", syscall.MNT_DETACH)
			_ = os.Remove("/.pivot_old")
			return nil
		}
		_ = os.Remove(oldRoot)
	}

	if err := syscall.Chroot(stage); err != nil && !errors.Is(err, syscall.EPERM) {
		return fmt.Errorf("chroot %s: %w", stage, err)
	}
	return os.Chdir("/")
}
