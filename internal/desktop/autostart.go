package desktop

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/apt-local/apt-local/internal/config"
)

const (
	// DefaultAutostartDelay is the default login settling delay (in seconds) for autostart entries
	// so session D-Bus activation environments and desktop portals finish initializing first.
	DefaultAutostartDelay = 5
)

// AutostartSpec configures enabling a user autostart entry under XDG_CONFIG_HOME/autostart.
type AutostartSpec struct {
	Layout      config.EnvLayout
	SelfExe     string
	Target      string
	PackageName string
	ExtraArgs   []string
	DelaySec    int
	DisplayName string
}

// AutostartEntry describes an apt-local managed entry in XDG_CONFIG_HOME/autostart.
type AutostartEntry struct {
	ID          string
	Env         string
	Name        string
	Command     string
	PackageName string
	Exec        string
	Path        string
}

// ResolveXDGConfigHome returns the host user's XDG_CONFIG_HOME (~/.config by default).
func ResolveXDGConfigHome() (string, error) {
	if v := os.Getenv("APT_LOCAL_HOST_XDG_CONFIG_HOME"); v != "" {
		return v, nil
	}
	if v := os.Getenv("XDG_CONFIG_HOME"); v != "" {
		return v, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home dir: %w", err)
	}
	return filepath.Join(home, ".config"), nil
}

// ResolveAutostartDir returns the host user's XDG autostart directory (~/.config/autostart).
func ResolveAutostartDir() (string, error) {
	cfgHome, err := ResolveXDGConfigHome()
	if err != nil {
		return "", err
	}
	return filepath.Join(cfgHome, "autostart"), nil
}

// EnableAutostart resolves Target inside spec.Layout and writes a managed .desktop entry
// into ~/.config/autostart invoking `apt-local run --gui --delay <N> -- ...`.
func EnableAutostart(spec AutostartSpec) (AutostartEntry, error) {
	if spec.SelfExe == "" {
		return AutostartEntry{}, fmt.Errorf("missing apt-local executable path")
	}
	target := strings.TrimSpace(spec.Target)
	if target == "" {
		return AutostartEntry{}, fmt.Errorf("missing application or command target")
	}
	if spec.DelaySec < 0 {
		spec.DelaySec = 0
	}

	resolved, err := resolveAutostartTarget(spec.Layout, target)
	if err != nil {
		return AutostartEntry{}, err
	}

	displayName := strings.TrimSpace(spec.DisplayName)
	if displayName == "" {
		displayName = resolved.Name
	}
	if displayName == "" {
		displayName = filepath.Base(resolved.ExecCmd)
	}

	iconVal := resolveAutostartIcon(spec.Layout, resolved.Icon)
	cmdArgs := append([]string(nil), resolved.ExecArgs...)
	cmdArgs = append(cmdArgs, spec.ExtraArgs...)

	var execParts []string
	execParts = append(execParts, quoteDesktopArg(spec.SelfExe), "run")
	if spec.Layout.Config.Name == config.RuntimeEnvName || spec.Layout.Config.Mode == config.ModeIsolated {
		execParts = append(execParts, "--runtime")
	}
	execParts = append(execParts, "--gui")
	if spec.DelaySec > 0 {
		execParts = append(execParts, "--delay", fmt.Sprintf("%d", spec.DelaySec))
	}
	execParts = append(execParts, "--", quoteDesktopArg(resolved.ExecCmd))
	for _, a := range cmdArgs {
		execParts = append(execParts, quoteDesktopArg(a))
	}
	execLine := strings.Join(execParts, " ")

	entryID := sanitizeDesktopID(resolved.ID)
	if entryID == "" {
		entryID = sanitizeDesktopID(filepath.Base(resolved.ExecCmd))
	}
	fileName := fmt.Sprintf("apt-local-%s-%s.desktop", spec.Layout.Config.Name, entryID)

	autostartDir, err := ResolveAutostartDir()
	if err != nil {
		return AutostartEntry{}, err
	}
	if err := os.MkdirAll(autostartDir, 0o755); err != nil {
		return AutostartEntry{}, fmt.Errorf("create autostart dir: %w", err)
	}
	dstPath := filepath.Join(autostartDir, fileName)

	var buf bytes.Buffer
	buf.WriteString("[Desktop Entry]\n")
	buf.WriteString("Type=Application\n")
	buf.WriteString("Name=" + displayName + "\n")
	if resolved.Comment != "" {
		buf.WriteString("Comment=" + resolved.Comment + "\n")
	}
	buf.WriteString("Exec=" + execLine + "\n")
	if iconVal != "" {
		buf.WriteString("Icon=" + iconVal + "\n")
	}
	buf.WriteString("Terminal=false\n")
	buf.WriteString("X-GNOME-Autostart-enabled=true\n")
	buf.WriteString("X-AptLocal-Env=" + spec.Layout.Config.Name + "\n")
	buf.WriteString("X-AptLocal-Command=" + filepath.Base(resolved.ExecCmd) + "\n")
	if spec.PackageName != "" {
		buf.WriteString("X-AptLocal-Package=" + spec.PackageName + "\n")
	}

	if err := os.WriteFile(dstPath, buf.Bytes(), 0o755); err != nil {
		return AutostartEntry{}, fmt.Errorf("write autostart file %s: %w", dstPath, err)
	}
	_ = os.Chmod(dstPath, 0o755)
	if os.Getenv("APT_LOCAL_HOST_XDG_CONFIG_HOME") == "" {
		markDesktopTrusted(dstPath)
	}

	return AutostartEntry{
		ID:          entryID,
		Env:         spec.Layout.Config.Name,
		Name:        displayName,
		Command:     filepath.Base(resolved.ExecCmd),
		PackageName: spec.PackageName,
		Exec:        execLine,
		Path:        dstPath,
	}, nil
}

// ListAutostarts returns all apt-local managed autostart entries (optionally filtered by envName).
func ListAutostarts(envName string) ([]AutostartEntry, error) {
	autostartDir, err := ResolveAutostartDir()
	if err != nil {
		return nil, err
	}
	matches, err := filepath.Glob(filepath.Join(autostartDir, "apt-local-*.desktop"))
	if err != nil {
		return nil, err
	}
	sort.Strings(matches)

	var out []AutostartEntry
	for _, p := range matches {
		entry, ok := parseAutostartFile(p)
		if !ok {
			continue
		}
		if envName != "" && entry.Env != envName {
			continue
		}
		out = append(out, entry)
	}
	return out, nil
}

// DisableAutostart removes apt-local autostart entries matching target (by ID, command, or filename).
func DisableAutostart(envName, target string) ([]AutostartEntry, error) {
	entries, err := ListAutostarts(envName)
	if err != nil {
		return nil, err
	}
	cleanTarget := strings.TrimSuffix(filepath.Base(strings.TrimSpace(target)), ".desktop")
	if cleanTarget == "" {
		return nil, fmt.Errorf("missing autostart target")
	}

	var removed []AutostartEntry
	for _, e := range entries {
		baseNoExt := strings.TrimSuffix(filepath.Base(e.Path), ".desktop")
		if e.ID == cleanTarget ||
			e.Command == cleanTarget ||
			strings.EqualFold(e.Name, cleanTarget) ||
			baseNoExt == cleanTarget ||
			strings.TrimPrefix(baseNoExt, "apt-local-"+e.Env+"-") == cleanTarget {
			if err := os.Remove(e.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return removed, err
			}
			removed = append(removed, e)
		}
	}
	if len(removed) == 0 {
		return nil, fmt.Errorf("no autostart entry matching %q found", target)
	}
	return removed, nil
}

// RemovePackageAutostarts deletes any apt-local autostart entries associated with pkgName or its files.
func RemovePackageAutostarts(envName, pkgName string, pkgFiles []string) []string {
	entries, err := ListAutostarts(envName)
	if err != nil || len(entries) == 0 {
		return nil
	}

	cmdSet := make(map[string]bool)
	desktopSet := make(map[string]bool)
	for _, f := range pkgFiles {
		if strings.HasPrefix(f, "/usr/share/applications/") && strings.HasSuffix(f, ".desktop") {
			desktopSet[sanitizeDesktopID(strings.TrimSuffix(filepath.Base(f), ".desktop"))] = true
		}
		if strings.HasPrefix(f, "/usr/bin/") || strings.HasPrefix(f, "/usr/local/bin/") || strings.HasPrefix(f, "/bin/") {
			cmdSet[filepath.Base(f)] = true
		}
	}

	var removed []string
	for _, e := range entries {
		match := (pkgName != "" && e.PackageName == pkgName) ||
			(e.PackageName == "" && (cmdSet[e.Command] || desktopSet[e.ID]))
		if !match {
			continue
		}
		if err := os.Remove(e.Path); err == nil {
			removed = append(removed, e.Path)
		}
	}
	return removed
}

// TargetExistsInEnv reports whether target matches an installed .desktop file or executable command in layout.RootFS.
func TargetExistsInEnv(layout config.EnvLayout, target string) bool {
	_, err := resolveAutostartTarget(layout, target)
	return err == nil
}

type resolvedAutostartTarget struct {
	ID          string
	Name        string
	Comment     string
	Icon        string
	ExecCmd     string
	ExecArgs    []string
	DesktopFile string
}

func resolveAutostartTarget(layout config.EnvLayout, target string) (resolvedAutostartTarget, error) {
	appsDir := filepath.Join(layout.RootFS, "usr", "share", "applications")
	cleanBase := filepath.Base(target)
	wantDesktop := strings.TrimSuffix(cleanBase, ".desktop") + ".desktop"

	if entries, err := os.ReadDir(appsDir); err == nil {
		// Pass 1: exact .desktop filename match.
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".desktop") {
				continue
			}
			if entry.Name() == wantDesktop {
				if res, ok := loadDesktopAsAutostartTarget(filepath.Join(appsDir, entry.Name())); ok {
					return res, nil
				}
			}
		}
		// Pass 2: match Exec= command basename or Name=.
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".desktop") {
				continue
			}
			if res, ok := loadDesktopAsAutostartTarget(filepath.Join(appsDir, entry.Name())); ok {
				if filepath.Base(res.ExecCmd) == cleanBase || strings.EqualFold(res.Name, target) {
					return res, nil
				}
			}
		}
	}

	// Pass 3: direct executable inside layout.RootFS.
	if cmdPath := findCommandInRootFS(layout.RootFS, target); cmdPath != "" {
		return resolvedAutostartTarget{
			ID:      filepath.Base(cmdPath),
			Name:    filepath.Base(cmdPath),
			ExecCmd: cmdPath,
		}, nil
	}

	return resolvedAutostartTarget{}, fmt.Errorf("application or command %q not found in environment %q", target, layout.Config.Name)
}

func loadDesktopAsAutostartTarget(desktopPath string) (resolvedAutostartTarget, bool) {
	data, err := os.ReadFile(desktopPath)
	if err != nil {
		return resolvedAutostartTarget{}, false
	}

	res := resolvedAutostartTarget{
		ID:          strings.TrimSuffix(filepath.Base(desktopPath), ".desktop"),
		DesktopFile: "/usr/share/applications/" + filepath.Base(desktopPath),
	}

	inMainSection := false
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(strings.TrimSuffix(scanner.Text(), "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inMainSection = line == "[Desktop Entry]"
			continue
		}
		if !inMainSection {
			continue
		}
		switch {
		case strings.HasPrefix(line, "Name=") && res.Name == "":
			res.Name = strings.TrimSpace(strings.TrimPrefix(line, "Name="))
		case strings.HasPrefix(line, "Comment=") && res.Comment == "":
			res.Comment = strings.TrimSpace(strings.TrimPrefix(line, "Comment="))
		case strings.HasPrefix(line, "Icon=") && res.Icon == "":
			res.Icon = strings.TrimSpace(strings.TrimPrefix(line, "Icon="))
		case strings.HasPrefix(line, "Exec=") && res.ExecCmd == "":
			cmd, args := parseDesktopExec(strings.TrimPrefix(line, "Exec="))
			res.ExecCmd = cmd
			res.ExecArgs = args
		}
	}

	if res.ExecCmd == "" {
		return resolvedAutostartTarget{}, false
	}
	return res, true
}

func parseDesktopExec(raw string) (string, []string) {
	tokens := splitDesktopExecTokens(raw)
	var cmd string
	var args []string
	skipEnv := true

	for _, tok := range tokens {
		if tok == "" || isDesktopFieldCode(tok) {
			continue
		}
		if cmd == "" {
			if skipEnv && (tok == "env" || (strings.Contains(tok, "=") && !strings.HasPrefix(tok, "/"))) {
				continue
			}
			skipEnv = false
			cmd = tok
			continue
		}
		args = append(args, tok)
	}
	return cmd, args
}

func splitDesktopExecTokens(raw string) []string {
	var tokens []string
	var cur strings.Builder
	inToken := false
	var quote byte
	escaped := false

	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			inToken = true
			continue
		}
		if ch == '\\' && quote != '\'' {
			escaped = true
			inToken = true
			continue
		}
		if quote != 0 {
			if ch == quote {
				quote = 0
			} else {
				cur.WriteByte(ch)
			}
			inToken = true
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			inToken = true
			continue
		}
		if ch == ' ' || ch == '\t' {
			if inToken {
				tokens = append(tokens, cur.String())
				cur.Reset()
				inToken = false
			}
			continue
		}
		cur.WriteByte(ch)
		inToken = true
	}
	if inToken {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

func isDesktopFieldCode(tok string) bool {
	if len(tok) != 2 || tok[0] != '%' {
		return false
	}
	switch tok[1] {
	case 'f', 'F', 'u', 'U', 'd', 'D', 'n', 'N', 'i', 'c', 'k', 'v', 'm':
		return true
	default:
		return false
	}
}

func findCommandInRootFS(rootfs, target string) string {
	if target == "" {
		return ""
	}
	if strings.HasPrefix(target, "/") {
		rel := strings.TrimPrefix(target, "/")
		if info, err := os.Lstat(filepath.Join(rootfs, filepath.FromSlash(rel))); err == nil && !info.IsDir() {
			return target
		}
		return ""
	}
	base := filepath.Base(target)
	for _, dir := range []string{"/usr/bin", "/usr/local/bin", "/bin", "/usr/games"} {
		rel := strings.TrimPrefix(dir+"/"+base, "/")
		if info, err := os.Lstat(filepath.Join(rootfs, filepath.FromSlash(rel))); err == nil && !info.IsDir() {
			return dir + "/" + base
		}
	}
	return ""
}

func resolveAutostartIcon(layout config.EnvLayout, iconVal string) string {
	if iconVal == "" || !strings.HasPrefix(iconVal, "/") {
		return iconVal
	}
	src := filepath.Join(layout.RootFS, filepath.FromSlash(strings.TrimPrefix(iconVal, "/")))
	if _, err := os.Stat(src); err != nil {
		return iconVal
	}
	xdgData, err := ResolveXDGDataHome()
	if err != nil {
		return iconVal
	}
	dst := filepath.Join(xdgData, "icons", "apt-local", layout.Config.Name, filepath.Base(iconVal))
	if _, err := os.Stat(dst); err == nil {
		return dst
	}
	if err := copyFile(src, dst); err == nil {
		return dst
	}
	return iconVal
}

func sanitizeDesktopID(id string) string {
	id = strings.TrimSpace(id)
	id = strings.TrimSuffix(id, ".desktop")
	var b strings.Builder
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

func parseAutostartFile(path string) (AutostartEntry, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return AutostartEntry{}, false
	}
	entry := AutostartEntry{
		Path: path,
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(strings.TrimSuffix(scanner.Text(), "\r"))
		switch {
		case strings.HasPrefix(line, "Name="):
			entry.Name = strings.TrimSpace(strings.TrimPrefix(line, "Name="))
		case strings.HasPrefix(line, "Exec="):
			entry.Exec = strings.TrimSpace(strings.TrimPrefix(line, "Exec="))
		case strings.HasPrefix(line, "X-AptLocal-Env="):
			entry.Env = strings.TrimSpace(strings.TrimPrefix(line, "X-AptLocal-Env="))
		case strings.HasPrefix(line, "X-AptLocal-Command="):
			entry.Command = strings.TrimSpace(strings.TrimPrefix(line, "X-AptLocal-Command="))
		case strings.HasPrefix(line, "X-AptLocal-Package="):
			entry.PackageName = strings.TrimSpace(strings.TrimPrefix(line, "X-AptLocal-Package="))
		}
	}
	if entry.Env == "" {
		base := strings.TrimSuffix(filepath.Base(path), ".desktop")
		rest := strings.TrimPrefix(base, "apt-local-")
		if idx := strings.IndexByte(rest, '-'); idx > 0 {
			entry.Env = rest[:idx]
			entry.ID = rest[idx+1:]
		}
	} else {
		base := strings.TrimSuffix(filepath.Base(path), ".desktop")
		entry.ID = strings.TrimPrefix(base, "apt-local-"+entry.Env+"-")
	}
	if entry.Env == "" {
		return AutostartEntry{}, false
	}
	return entry, true
}

func markDesktopTrusted(desktopPath string) {
	if gio, err := exec.LookPath("gio"); err == nil && gio != "" {
		_ = exec.Command(gio, "set", desktopPath, "metadata::trusted", "true").Run()
	}
}
