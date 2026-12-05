//go:build linux

package runtime

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

// DetectCapabilities probes Linux user namespaces and kernel overlayfs support.
func DetectCapabilities() Capabilities {
	caps := Capabilities{
		GOOS: runtime.GOOS,
	}

	caps.UserNS, caps.UserNSNote = probeUserNS()
	if caps.UserNS {
		caps.KernelOverlayFS, caps.OverlayNote = probeKernelOverlay()
	} else {
		caps.OverlayNote = "skipped (userns unavailable)"
	}

	return caps
}

func probeUserNS() (bool, string) {
	if data, err := os.ReadFile("/proc/sys/user/max_user_namespaces"); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil && n <= 0 {
			return false, "user.max_user_namespaces=0"
		}
	}
	if data, err := os.ReadFile("/proc/sys/kernel/unprivileged_userns_clone"); err == nil {
		if strings.TrimSpace(string(data)) == "0" {
			return false, "kernel.unprivileged_userns_clone=0"
		}
	}

	// Actually spawn a self-probe inside CLONE_NEWUSER | CLONE_NEWNS so AppArmor/seccomp blocks are caught.
	exe, err := os.Executable()
	if err != nil {
		return false, fmt.Sprintf("resolve executable: %v", err)
	}
	cmd := exec.Command(exe, "__internal-probe-userns")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
		UidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getuid(), Size: 1},
		},
		GidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getgid(), Size: 1},
		},
		GidMappingsEnableSetgroups: false,
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return false, fmt.Sprintf("clone(CLONE_NEWUSER) failed: %s", msg)
	}
	return true, "ok"
}

func probeKernelOverlay() (bool, string) {
	// Unprivileged overlayfs in userns requires Linux >= 5.11.
	var uts syscall.Utsname
	if err := syscall.Uname(&uts); err == nil {
		rel := int8SliceToString(uts.Release[:])
		if major, minor, ok := parseKernelMajorMinor(rel); ok {
			if major < 5 || (major == 5 && minor < 11) {
				return false, fmt.Sprintf("kernel %s < 5.11 (using bind-merge fallback)", rel)
			}
			return true, fmt.Sprintf("kernel %s >= 5.11", rel)
		}
	}
	return false, "unable to parse kernel version"
}

func int8SliceToString(s []int8) string {
	b := make([]byte, 0, len(s))
	for _, c := range s {
		if c == 0 {
			break
		}
		b = append(b, byte(c))
	}
	return string(b)
}

func parseKernelMajorMinor(rel string) (int, int, bool) {
	parts := strings.SplitN(rel, ".", 3)
	if len(parts) < 2 {
		return 0, 0, false
	}
	maj, err1 := strconv.Atoi(parts[0])
	minStr := parts[1]
	if idx := strings.IndexAny(minStr, "-_+"); idx >= 0 {
		minStr = minStr[:idx]
	}
	min, err2 := strconv.Atoi(minStr)
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return maj, min, true
}
