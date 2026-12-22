package runtime

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// HostDesktopMount maps a rewritten proxy .desktop file onto a host user .desktop file
// inside an isolated runtime's private mount namespace (without modifying the host file).
type HostDesktopMount struct {
	ProxyPath string `json:"proxy_path"`
	GuestPath string `json:"guest_path"`
}

func resolveHostUserApplicationsDir() string {
	if v := strings.TrimSpace(os.Getenv("APT_LOCAL_HOST_XDG_DATA_HOME")); v != "" {
		return filepath.Join(v, "applications")
	}
	if v := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); v != "" {
		return filepath.Join(v, "applications")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".local", "share", "applications")
	}
	return ""
}

// PrepareHostDesktopProxies scans host .desktop files in appsDir (skipping any entry whose
// filename exists in skipDir, e.g. default/rootfs/usr/share/applications) and writes rewritten
// copies into proxyDir whose Exec= lines invoke `<selfExe> __internal-host-exec -- <orig>`,
// allowing launchers running inside default or runtime to launch host apps on the real host.
func PrepareHostDesktopProxies(appsDir, skipDir, proxyDir, selfExe string) []HostDesktopMount {
	if appsDir == "" || proxyDir == "" || selfExe == "" {
		return nil
	}
	entries, err := os.ReadDir(appsDir)
	if err != nil || len(entries) == 0 {
		return nil
	}

	var mounts []HostDesktopMount
	dirReady := false

	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".desktop") || strings.HasPrefix(name, "apt-local-") {
			continue
		}
		if skipDir != "" {
			if _, err := os.Lstat(filepath.Join(skipDir, name)); err == nil {
				continue
			}
		}
		srcPath := filepath.Join(appsDir, name)
		info, err := os.Stat(srcPath)
		if err != nil || info.IsDir() || info.Size() > 256*1024 {
			continue
		}
		raw, err := os.ReadFile(srcPath)
		if err != nil {
			continue
		}
		if !shouldProxyHostDesktop(name, string(raw), selfExe) {
			continue
		}
		rewritten, changed := rewriteHostDesktopForBridge(string(raw), selfExe)
		if !changed {
			continue
		}

		if !dirReady {
			if err := os.MkdirAll(proxyDir, 0o755); err != nil {
				return nil
			}
			dirReady = true
		}

		dstPath := filepath.Join(proxyDir, name)
		if err := writeFileIfChanged(dstPath, []byte(rewritten), 0o644); err != nil {
			continue
		}
		mounts = append(mounts, HostDesktopMount{
			ProxyPath: dstPath,
			GuestPath: srcPath,
		})
	}
	return mounts
}

func shouldProxyHostDesktop(fileName, content, selfExe string) bool {
	if !strings.HasSuffix(fileName, ".desktop") || strings.HasPrefix(fileName, "apt-local-") {
		return false
	}
	hasExec := false
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(strings.TrimSuffix(scanner.Text(), "\r"))
		if !strings.HasPrefix(line, "Exec=") {
			continue
		}
		execVal := strings.TrimSpace(strings.TrimPrefix(line, "Exec="))
		if execVal == "" {
			continue
		}
		hasExec = true
		if execInvokesAptLocal(execVal, selfExe) {
			return false
		}
	}
	return hasExec
}

func execInvokesAptLocal(execVal, selfExe string) bool {
	for _, tok := range strings.Fields(execVal) {
		clean := strings.Trim(tok, `"'`)
		if clean == "" || clean == "env" {
			continue
		}
		if isLeadingEnvAssignment(clean) {
			continue
		}
		return clean == selfExe || filepath.Base(clean) == "apt-local"
	}
	return false
}

func rewriteHostDesktopForBridge(content, selfExe string) (string, bool) {
	var out bytes.Buffer
	changed := false
	quotedExe := quoteDesktopToken(selfExe)

	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		trimmed := strings.TrimSpace(line)

		if strings.HasPrefix(trimmed, "TryExec=") {
			// Host TryExec paths (e.g. /opt/...) do not exist inside isolated runtime.
			changed = true
			continue
		}
		if strings.HasPrefix(trimmed, "Exec=") {
			orig := strings.TrimSpace(strings.TrimPrefix(trimmed, "Exec="))
			if orig != "" {
				out.WriteString(fmt.Sprintf("Exec=%s __internal-host-exec -- %s\n", quotedExe, orig))
				changed = true
				continue
			}
		}
		out.WriteString(line)
		out.WriteByte('\n')
	}
	return out.String(), changed
}

func quoteDesktopToken(s string) string {
	if strings.ContainsAny(s, " \t\"'\\") {
		escaped := strings.ReplaceAll(s, `\`, `\\`)
		escaped = strings.ReplaceAll(escaped, `"`, `\"`)
		return `"` + escaped + `"`
	}
	return s
}

func writeFileIfChanged(path string, data []byte, perm os.FileMode) error {
	if existing, err := os.ReadFile(path); err == nil && bytes.Equal(existing, data) {
		return nil
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".desktop-proxy-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}
