package appimage

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// DesktopMetadata holds parsed fields from an AppImage's bundled .desktop file.
type DesktopMetadata struct {
	RelPath          string
	Name             string
	Comment          string
	Icon             string
	XAppImageName    string
	XAppImageVersion string
	RawContent       string
}

// FindDesktopMetadata locates the primary .desktop entry inside an extracted AppDir
// (checking root *.desktop first, then usr/share/applications/*.desktop).
func FindDesktopMetadata(appDir string) (DesktopMetadata, bool, error) {
	candidates := findDesktopRelCandidates(appDir)
	for _, rel := range candidates {
		resolved, ok := resolveInDir(appDir, rel, 16)
		if !ok {
			continue
		}
		info, err := os.Stat(resolved)
		if err != nil || info.IsDir() {
			continue
		}
		data, err := os.ReadFile(resolved)
		if err != nil {
			continue
		}
		meta := parseDesktopMetadata(rel, string(data))
		return meta, true, nil
	}
	return DesktopMetadata{}, false, nil
}

func findDesktopRelCandidates(appDir string) []string {
	var rootMatches []string
	if entries, err := os.ReadDir(appDir); err == nil {
		for _, e := range entries {
			if strings.HasSuffix(strings.ToLower(e.Name()), ".desktop") {
				rootMatches = append(rootMatches, e.Name())
			}
		}
	}
	sort.Strings(rootMatches)

	var subMatches []string
	appsDir := filepath.Join(appDir, "usr", "share", "applications")
	if entries, err := os.ReadDir(appsDir); err == nil {
		for _, e := range entries {
			if strings.HasSuffix(strings.ToLower(e.Name()), ".desktop") {
				subMatches = append(subMatches, "usr/share/applications/"+e.Name())
			}
		}
	}
	sort.Strings(subMatches)

	return append(rootMatches, subMatches...)
}

func parseDesktopMetadata(relPath, content string) DesktopMetadata {
	meta := DesktopMetadata{
		RelPath:    relPath,
		RawContent: content,
	}
	inMain := false
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(strings.TrimSuffix(scanner.Text(), "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inMain = line == "[Desktop Entry]"
			continue
		}
		if !inMain {
			continue
		}
		switch {
		case strings.HasPrefix(line, "Name=") && meta.Name == "":
			meta.Name = strings.TrimSpace(strings.TrimPrefix(line, "Name="))
		case strings.HasPrefix(line, "Comment=") && meta.Comment == "":
			meta.Comment = strings.TrimSpace(strings.TrimPrefix(line, "Comment="))
		case strings.HasPrefix(line, "Icon=") && meta.Icon == "":
			meta.Icon = strings.TrimSpace(strings.TrimPrefix(line, "Icon="))
		case strings.HasPrefix(line, "X-AppImage-Name=") && meta.XAppImageName == "":
			meta.XAppImageName = strings.TrimSpace(strings.TrimPrefix(line, "X-AppImage-Name="))
		case strings.HasPrefix(line, "X-AppImage-Version=") && meta.XAppImageVersion == "":
			meta.XAppImageVersion = strings.TrimSpace(strings.TrimPrefix(line, "X-AppImage-Version="))
		}
	}
	return meta
}

// InstallDesktopAndIcons copies icons from appDirHost into rootfsDir and writes a normalized
// /usr/share/applications/<pkgName>.desktop file pointing Exec= to /usr/bin/<cmdName>.
// Returns all created/updated dpkg-style paths under /usr/share/... for tracking.
func InstallDesktopAndIcons(rootfsDir, appDirHost, pkgName, cmdName string, meta DesktopMetadata) ([]string, error) {
	var tracked []string

	// 1. Copy theme icons from <appDir>/usr/share/icons/ into <rootfs>/usr/share/icons/.
	srcIconsRoot := filepath.Join(appDirHost, "usr", "share", "icons")
	var copiedThemeIcons []string
	if info, err := os.Stat(srcIconsRoot); err == nil && info.IsDir() {
		dstIconsRoot := filepath.Join(rootfsDir, "usr", "share", "icons")
		copied, err := copyDirTree(srcIconsRoot, dstIconsRoot, "/usr/share/icons", appDirHost)
		if err != nil {
			return tracked, fmt.Errorf("copy AppImage theme icons: %w", err)
		}
		tracked = append(tracked, copied...)
		copiedThemeIcons = copied
	}

	// 2. Resolve root/pixmap fallback icon (<meta.Icon>.* or .DirIcon) to /usr/share/pixmaps/<pkgName>.<ext>.
	var pixmapGuestPath string
	if srcIcon, ext, ok := findAppImageIcon(appDirHost, meta.Icon); ok {
		pixmapGuestPath = "/usr/share/pixmaps/" + pkgName + ext
		dstPixmap := filepath.Join(rootfsDir, "usr", "share", "pixmaps", pkgName+ext)
		if err := copyRegularFile(srcIcon, dstPixmap, 0o644); err != nil {
			return tracked, fmt.Errorf("copy AppImage pixmap icon: %w", err)
		}
		tracked = append(tracked, "/usr/share/pixmaps", pixmapGuestPath)
	}

	// 3. Choose Icon= value: prefer theme icon if present in copied usr/share/icons, else pixmap path.
	iconOverride := ""
	if meta.Icon == "" || !themeIconsContainName(copiedThemeIcons, meta.Icon) {
		if pixmapGuestPath != "" {
			iconOverride = pixmapGuestPath
		}
	}

	// 4. Normalize and write /usr/share/applications/<pkgName>.desktop.
	cmdGuestPath := "/usr/bin/" + cmdName
	normalized := NormalizeDesktopEntry(meta.RawContent, cmdGuestPath, iconOverride)
	appsDir := filepath.Join(rootfsDir, "usr", "share", "applications")
	if err := os.MkdirAll(appsDir, 0o755); err != nil {
		return tracked, fmt.Errorf("create applications dir: %w", err)
	}
	desktopGuestPath := "/usr/share/applications/" + pkgName + ".desktop"
	desktopHostPath := filepath.Join(appsDir, pkgName+".desktop")
	if err := os.WriteFile(desktopHostPath, []byte(normalized), 0o644); err != nil {
		return tracked, fmt.Errorf("write desktop file %s: %w", desktopHostPath, err)
	}
	tracked = append(tracked, "/usr/share/applications", desktopGuestPath)

	return tracked, nil
}

// NormalizeDesktopEntry rewrites Exec= lines across [Desktop Entry] and [Desktop Action ...]
// to invoke cmdGuestPath while preserving leading env assignments, flags, and field codes (%U/%F),
// strips TryExec= and DBusActivatable=, and optionally overrides Icon=.
func NormalizeDesktopEntry(content, cmdGuestPath, iconOverride string) string {
	var out bytes.Buffer
	hasIcon := false

	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		trimmed := strings.TrimSpace(line)

		if strings.HasPrefix(trimmed, "TryExec=") || strings.HasPrefix(trimmed, "DBusActivatable=") {
			continue
		}
		if strings.HasPrefix(trimmed, "Exec=") {
			orig := strings.TrimPrefix(trimmed, "Exec=")
			out.WriteString("Exec=" + rewriteExecLine(orig, cmdGuestPath) + "\n")
			continue
		}
		if strings.HasPrefix(trimmed, "Icon=") {
			hasIcon = true
			if iconOverride != "" {
				out.WriteString("Icon=" + iconOverride + "\n")
				continue
			}
		}
		out.WriteString(line)
		out.WriteByte('\n')
	}

	if !hasIcon && iconOverride != "" {
		// Append Icon= inside the output if the source desktop lacked an Icon= key.
		res := out.String()
		if !strings.HasSuffix(res, "\n") {
			res += "\n"
		}
		return res + "Icon=" + iconOverride + "\n"
	}
	return out.String()
}

func rewriteExecLine(origExec, cmdGuestPath string) string {
	tokens := splitExecTokens(origExec)
	if len(tokens) == 0 {
		return quoteExecToken(cmdGuestPath)
	}

	var prefix []string
	var rest []string
	replaced := false

	for _, tok := range tokens {
		if !replaced {
			if tok == "env" || (strings.Contains(tok, "=") && !strings.HasPrefix(tok, "/")) {
				prefix = append(prefix, tok)
				continue
			}
			replaced = true
			continue
		}
		rest = append(rest, tok)
	}

	var rebuilt []string
	for _, p := range prefix {
		rebuilt = append(rebuilt, quoteExecToken(p))
	}
	rebuilt = append(rebuilt, quoteExecToken(cmdGuestPath))
	for _, r := range rest {
		rebuilt = append(rebuilt, quoteExecToken(r))
	}
	return strings.Join(rebuilt, " ")
}

func splitExecTokens(raw string) []string {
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

func quoteExecToken(tok string) string {
	if tok == "" {
		return `""`
	}
	if strings.ContainsAny(tok, " \t\"'\\") {
		escaped := strings.ReplaceAll(tok, `\`, `\\`)
		escaped = strings.ReplaceAll(escaped, `"`, `\"`)
		return `"` + escaped + `"`
	}
	return tok
}

func findAppImageIcon(appDirHost, iconName string) (string, string, bool) {
	var candidates []string
	if iconName != "" {
		cleanIcon := strings.TrimPrefix(filepath.ToSlash(iconName), "/")
		candidates = append(candidates,
			cleanIcon,
			cleanIcon+".png",
			cleanIcon+".svg",
			cleanIcon+".xpm",
		)
	}
	candidates = append(candidates, ".DirIcon")

	for _, rel := range candidates {
		resolved, ok := resolveInDir(appDirHost, rel, 16)
		if !ok {
			continue
		}
		info, err := os.Stat(resolved)
		if err != nil || info.IsDir() {
			continue
		}
		ext := detectIconExtension(resolved)
		return resolved, ext, true
	}
	return "", "", false
}

func detectIconExtension(path string) string {
	lower := strings.ToLower(path)
	for _, ext := range []string{".svg", ".png", ".xpm", ".ico"} {
		if strings.HasSuffix(lower, ext) {
			return ext
		}
	}
	f, err := os.Open(path)
	if err == nil {
		defer f.Close()
		var buf [256]byte
		n, _ := io.ReadFull(f, buf[:])
		head := strings.ToLower(strings.TrimSpace(string(buf[:n])))
		if strings.HasPrefix(head, "<svg") || strings.HasPrefix(head, "<?xml") {
			return ".svg"
		}
		if strings.HasPrefix(head, "/* xpm") {
			return ".xpm"
		}
	}
	return ".png"
}

func themeIconsContainName(copiedPaths []string, iconName string) bool {
	if iconName == "" {
		return false
	}
	targetBase := filepath.Base(iconName)
	for _, p := range copiedPaths {
		base := filepath.Base(p)
		stem := strings.TrimSuffix(base, filepath.Ext(base))
		if base == targetBase || stem == targetBase {
			return true
		}
	}
	return false
}

func copyDirTree(srcRoot, dstRoot, guestPrefix, appDirHost string) ([]string, error) {
	var tracked []string
	err := filepath.WalkDir(srcRoot, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(srcRoot, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return os.MkdirAll(dstRoot, 0o755)
		}
		dst := filepath.Join(dstRoot, rel)
		guestPath := guestPrefix + "/" + filepath.ToSlash(rel)

		if d.IsDir() {
			if err := os.MkdirAll(dst, 0o755); err != nil {
				return err
			}
			tracked = append(tracked, guestPath)
			return nil
		}

		srcFile := p
		if d.Type()&os.ModeSymlink != 0 {
			relToApp, rErr := filepath.Rel(appDirHost, p)
			if rErr != nil {
				return nil
			}
			resolved, ok := resolveInDir(appDirHost, filepath.ToSlash(relToApp), 16)
			if !ok {
				return nil
			}
			info, sErr := os.Stat(resolved)
			if sErr != nil || info.IsDir() {
				return nil
			}
			srcFile = resolved
		}

		if err := copyRegularFile(srcFile, dst, 0o644); err != nil {
			return err
		}
		tracked = append(tracked, guestPath)
		return nil
	})
	return tracked, err
}

func copyRegularFile(src, dst string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
