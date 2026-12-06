package desktop

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/apt-local/apt-local/internal/config"
)

// ResolveXDGDataHome returns the host user's XDG_DATA_HOME (~/.local/share by default)
// where desktop environments (GNOME/KDE/XFCE) discover .desktop files and icons.
func ResolveXDGDataHome() (string, error) {
	if v := os.Getenv("APT_LOCAL_HOST_XDG_DATA_HOME"); v != "" {
		return v, nil
	}
	if v := os.Getenv("XDG_DATA_HOME"); v != "" {
		return v, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home dir: %w", err)
	}
	return filepath.Join(home, ".local", "share"), nil
}

// ExportFromFiles scans installedFiles inside layout.RootFS for .desktop entries and icons,
// rewrites Exec= lines to launch via apt-local --gui, copies them to XDG_DATA_HOME,
// and tracks all exported files in db/info/<pkg>.desktop-exports.
func ExportFromFiles(layout config.EnvLayout, selfExe, pkgName string, installedFiles []string) ([]string, error) {
	xdgData, err := ResolveXDGDataHome()
	if err != nil {
		return nil, err
	}

	appsDir := filepath.Join(xdgData, "applications")
	iconsDir := filepath.Join(xdgData, "icons")
	pkgIconsFallback := filepath.Join(iconsDir, "apt-local", layout.Config.Name)

	var exportedDesktops []string
	var trackedAll []string

	// First pass: export icon files under /usr/share/icons/ and /usr/share/pixmaps/.
	for _, dpkgPath := range installedFiles {
		src := filepath.Join(layout.RootFS, filepath.FromSlash(strings.TrimPrefix(dpkgPath, "/")))
		info, err := os.Stat(src)
		if err != nil || info.IsDir() {
			continue
		}
		var dst string
		switch {
		case strings.HasPrefix(dpkgPath, "/usr/share/icons/"):
			rel := strings.TrimPrefix(dpkgPath, "/usr/share/icons/")
			dst = filepath.Join(iconsDir, filepath.FromSlash(rel))
		case strings.HasPrefix(dpkgPath, "/usr/share/pixmaps/"):
			rel := strings.TrimPrefix(dpkgPath, "/usr/share/pixmaps/")
			dst = filepath.Join(pkgIconsFallback, filepath.FromSlash(rel))
		}
		if dst == "" {
			continue
		}
		if err := copyFile(src, dst); err == nil {
			trackedAll = append(trackedAll, dst)
		}
	}

	// Second pass: rewrite and export /usr/share/applications/*.desktop files.
	for _, dpkgPath := range installedFiles {
		if !strings.HasPrefix(dpkgPath, "/usr/share/applications/") || !strings.HasSuffix(dpkgPath, ".desktop") {
			continue
		}
		src := filepath.Join(layout.RootFS, filepath.FromSlash(strings.TrimPrefix(dpkgPath, "/")))
		raw, err := os.ReadFile(src)
		if err != nil {
			continue
		}

		rewritten, extraIcons := rewriteDesktopEntry(string(raw), selfExe, layout, pkgIconsFallback)
		trackedAll = append(trackedAll, extraIcons...)

		baseName := filepath.Base(dpkgPath)
		outName := fmt.Sprintf("apt-local-%s-%s", layout.Config.Name, baseName)
		dstDesktop := filepath.Join(appsDir, outName)
		if err := os.MkdirAll(appsDir, 0o755); err != nil {
			return exportedDesktops, fmt.Errorf("create host applications dir: %w", err)
		}
		if err := os.WriteFile(dstDesktop, []byte(rewritten), 0o644); err != nil {
			return exportedDesktops, fmt.Errorf("write desktop file %s: %w", dstDesktop, err)
		}
		exportedDesktops = append(exportedDesktops, dstDesktop)
		trackedAll = append(trackedAll, dstDesktop)
	}

	if len(trackedAll) > 0 {
		manifestPath := exportsManifestPath(layout.InfoDir, pkgName)
		if err := os.MkdirAll(layout.InfoDir, 0o755); err != nil {
			return exportedDesktops, err
		}
		if err := os.WriteFile(manifestPath, []byte(strings.Join(trackedAll, "\n")+"\n"), 0o644); err != nil {
			return exportedDesktops, err
		}
		refreshDesktopDatabase(appsDir)
	}

	return exportedDesktops, nil
}

func rewriteDesktopEntry(content, selfExe string, layout config.EnvLayout, iconFallbackDir string) (string, []string) {
	var out bytes.Buffer
	var extraIcons []string

	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		trimmed := strings.TrimSpace(line)

		if strings.HasPrefix(trimmed, "TryExec=") || strings.HasPrefix(trimmed, "DBusActivatable=") {
			// Host desktop launcher checks TryExec on host FS or bypasses Exec via D-Bus activation.
			continue
		}
		if strings.HasPrefix(trimmed, "Exec=") {
			orig := strings.TrimPrefix(trimmed, "Exec=")
			if layout.Config.Name == config.RuntimeEnvName || layout.Config.Mode == config.ModeIsolated {
				out.WriteString(fmt.Sprintf("Exec=%s run --runtime --gui -- %s\n",
					quoteDesktopArg(selfExe), orig))
			} else {
				out.WriteString(fmt.Sprintf("Exec=%s run --gui -- %s\n",
					quoteDesktopArg(selfExe), orig))
			}
			continue
		}
		if strings.HasPrefix(trimmed, "Icon=") {
			iconVal := strings.TrimSpace(strings.TrimPrefix(trimmed, "Icon="))
			if strings.HasPrefix(iconVal, "/") {
				srcIcon := filepath.Join(layout.RootFS, filepath.FromSlash(strings.TrimPrefix(iconVal, "/")))
				if _, err := os.Stat(srcIcon); err == nil {
					dstIcon := filepath.Join(iconFallbackDir, filepath.Base(iconVal))
					if copyFile(srcIcon, dstIcon) == nil {
						extraIcons = append(extraIcons, dstIcon)
						out.WriteString("Icon=" + dstIcon + "\n")
						continue
					}
				}
			}
		}
		out.WriteString(line)
		out.WriteByte('\n')
	}
	return out.String(), extraIcons
}

// RemovePackageExports deletes all .desktop and icon files exported for pkgName.
func RemovePackageExports(infoDir, pkgName string) {
	manifestPath := exportsManifestPath(infoDir, pkgName)
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		return
	}
	var appsDir string
	for _, line := range strings.Split(string(data), "\n") {
		p := strings.TrimSpace(line)
		if p == "" {
			continue
		}
		if strings.HasSuffix(p, ".desktop") {
			appsDir = filepath.Dir(p)
		}
		_ = os.Remove(p)
	}
	_ = os.Remove(manifestPath)
	if appsDir != "" {
		refreshDesktopDatabase(appsDir)
	}
}

// ListExports returns all exported .desktop file paths recorded across packages in infoDir.
func ListExports(infoDir string) ([]string, error) {
	matches, err := filepath.Glob(filepath.Join(infoDir, "*.desktop-exports"))
	if err != nil {
		return nil, err
	}
	var desktops []string
	for _, m := range matches {
		data, err := os.ReadFile(m)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			p := strings.TrimSpace(line)
			if strings.HasSuffix(p, ".desktop") {
				desktops = append(desktops, p)
			}
		}
	}
	sort.Strings(desktops)
	return desktops, nil
}

func exportsManifestPath(infoDir, pkgName string) string {
	return filepath.Join(infoDir, pkgName+".desktop-exports")
}

func quoteDesktopArg(s string) string {
	if strings.ContainsAny(s, " \t\"'\\") {
		escaped := strings.ReplaceAll(s, `\`, `\\`)
		escaped = strings.ReplaceAll(escaped, `"`, `\"`)
		return `"` + escaped + `"`
	}
	return s
}

func copyFile(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func refreshDesktopDatabase(appsDir string) {
	if bin, err := exec.LookPath("update-desktop-database"); err == nil && bin != "" {
		_ = exec.Command(bin, appsDir).Run()
	}
	_ = errors.New // keep errors import clean if unused
}
