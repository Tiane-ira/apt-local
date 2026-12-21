package runtime

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/apt-local/apt-local/internal/config"
)

// HostFontMount describes a host font directory exposed inside the virtual runtime.
type HostFontMount struct {
	HostPath  string
	GuestPath string
}

// DBusUnixSocketPath extracts the local unix socket path from DBUS_SESSION_BUS_ADDRESS,
// e.g. "unix:path=/run/user/1000/bus,guid=..." -> "/run/user/1000/bus".
func DBusUnixSocketPath(addr string) string {
	for _, entry := range strings.Split(addr, ";") {
		if !strings.HasPrefix(entry, "unix:") {
			continue
		}
		fields := strings.Split(strings.TrimPrefix(entry, "unix:"), ",")
		for _, f := range fields {
			if strings.HasPrefix(f, "path=") {
				return strings.TrimPrefix(f, "path=")
			}
		}
	}
	return ""
}

// EffectiveDBusSessionAddress returns DBUS_SESSION_BUS_ADDRESS, or falls back to
// unix:path=$XDG_RUNTIME_DIR/bus when that socket exists on the host.
func EffectiveDBusSessionAddress() string {
	if addr := os.Getenv("DBUS_SESSION_BUS_ADDRESS"); addr != "" {
		return addr
	}
	if xdg := os.Getenv("XDG_RUNTIME_DIR"); xdg != "" {
		busPath := filepath.Join(xdg, "bus")
		if info, err := os.Stat(busPath); err == nil && !info.IsDir() {
			return "unix:path=" + busPath
		}
	}
	return ""
}

// GUIEnvVars collects display, audio, input-method, locale, and session bus environment variables from the host.
func GUIEnvVars() []string {
	keys := []string{
		"DISPLAY",
		"WAYLAND_DISPLAY",
		"XDG_RUNTIME_DIR",
		"DBUS_SESSION_BUS_ADDRESS",
		"XAUTHORITY",
		"XDG_SESSION_TYPE",
		"XDG_CURRENT_DESKTOP",
		"XDG_SESSION_DESKTOP",
		"XDG_CONFIG_HOME",
		"XDG_DATA_HOME",
		"QT_QPA_PLATFORM",
		"GDK_BACKEND",
		"PULSE_SERVER",
		"GTK_IM_MODULE",
		"QT_IM_MODULE",
		"QT4_IM_MODULE",
		"XMODIFIERS",
		"CLUTTER_IM_MODULE",
		"SDL_IM_MODULE",
		"GLFW_IM_MODULE",
		"ECORE_IMF_MODULE",
		"LANG",
		"LC_ALL",
		"LC_CTYPE",
	}
	var out []string
	for _, k := range keys {
		if v := os.Getenv(k); v != "" {
			out = append(out, k+"="+v)
		}
	}
	if os.Getenv("DBUS_SESSION_BUS_ADDRESS") == "" {
		if eff := EffectiveDBusSessionAddress(); eff != "" {
			out = append(out, "DBUS_SESSION_BUS_ADDRESS="+eff)
		}
	}
	return out
}

// HasDisplaySession reports whether an X11 or Wayland display session is active in the environment.
func HasDisplaySession() bool {
	return os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != ""
}

func isKnownChromiumBasename(command string) bool {
	base := strings.ToLower(filepath.Base(command))
	chromiumLike := []string{
		"chromium", "chromium-browser", "ungoogled-chromium", "google-chrome", "google-chrome-stable", "chrome",
		"code", "code-insiders", "codium", "electron", "microsoft-edge", "microsoft-edge-stable",
		"brave-browser", "utools", "obsidian", "qq", "linuxqq", "wechat", "feishu",
		"discord", "slack", "postman", "dingtalk",
	}
	return slices.Contains(chromiumLike, base)
}

// AdjustGUIArgs appends --no-sandbox for known Chromium/Electron apps when running as
// effective root (uid=0 / FakeRoot) or when APT_LOCAL_GUI_NO_SANDBOX=1.
func AdjustGUIArgs(command string, args []string, effectiveRoot bool) []string {
	return AdjustGUIArgsWithLayout(config.EnvLayout{}, command, args, effectiveRoot)
}

// AdjustGUIArgsWithLayout appends --no-sandbox for Chromium/Electron apps (detected by name
// or bundle layout inside rootfs) when running as effective root (uid=0 / FakeRoot) or when
// APT_LOCAL_GUI_NO_SANDBOX=1.
func AdjustGUIArgsWithLayout(layout config.EnvLayout, command string, args []string, effectiveRoot bool) []string {
	override := strings.TrimSpace(os.Getenv("APT_LOCAL_GUI_NO_SANDBOX"))
	if override == "0" {
		return args
	}
	if !effectiveRoot && override != "1" {
		return args
	}
	if !IsChromiumOrElectronCommand(layout, command) {
		return args
	}
	if slices.Contains(args, "--no-sandbox") {
		return args
	}
	return append([]string{"--no-sandbox"}, args...)
}

// IsChromiumOrElectronCommand reports whether command resolves to a Chromium or Electron binary.
func IsChromiumOrElectronCommand(layout config.EnvLayout, command string) bool {
	if command == "" {
		return false
	}
	if isKnownChromiumBasename(command) {
		return true
	}
	if layout.RootFS == "" {
		return false
	}

	resolved := resolveCommandPathForInspect(layout, command)
	if resolved == "" {
		return false
	}
	if dirHasChromiumMarkers(filepath.Dir(resolved)) {
		return true
	}
	if wrapped := extractWrappedAbsExec(resolved); wrapped != "" {
		wrappedHost := resolveVirtualPathForInspect(layout, wrapped)
		if wrappedHost != "" {
			if dirHasChromiumMarkers(filepath.Dir(wrappedHost)) {
				return true
			}
			if filepath.Base(wrappedHost) == "AppRun" && appDirHasChromiumMarkers(filepath.Dir(wrappedHost)) {
				return true
			}
		}
	}
	return false
}

func appDirHasChromiumMarkers(appDir string) bool {
	// Follow AppRun one hop if it is a shell wrapper referencing a relative binary inside appDir.
	appRun := filepath.Join(appDir, "AppRun")
	if info, err := os.Stat(appRun); err == nil && !info.IsDir() {
		if inner := extractRelativeOrHereExec(appRun, appDir); inner != "" {
			if dirHasChromiumMarkers(filepath.Dir(inner)) {
				return true
			}
		}
	}
	return dirTreeHasChromiumMarkers(appDir, 0, 3)
}

func dirTreeHasChromiumMarkers(dir string, depth, maxDepth int) bool {
	if dirHasChromiumMarkers(dir) {
		return true
	}
	if depth >= maxDepth {
		return false
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		if name == "locales" || name == "resources" || name == "node_modules" {
			continue
		}
		if dirTreeHasChromiumMarkers(filepath.Join(dir, name), depth+1, maxDepth) {
			return true
		}
	}
	return false
}

func extractRelativeOrHereExec(scriptPath, appDir string) string {
	info, err := os.Stat(scriptPath)
	if err != nil || info.IsDir() || info.Size() > 8192 {
		return ""
	}
	data, err := os.ReadFile(scriptPath)
	if err != nil || !bytes.HasPrefix(data, []byte("#!")) {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		for _, tok := range strings.Fields(line) {
			clean := strings.Trim(tok, `"'`)
			for _, prefix := range []string{"$HERE/", "${HERE}/", "$APPDIR/", "${APPDIR}/"} {
				if strings.HasPrefix(clean, prefix) {
					rel := strings.TrimPrefix(clean, prefix)
					cand := filepath.Join(appDir, filepath.FromSlash(rel))
					if _, err := os.Stat(cand); err == nil {
						return cand
					}
				}
			}
		}
	}
	return ""
}

// ShouldAutoEnableGUI reports whether launching command should automatically enable GUI passthrough.
func ShouldAutoEnableGUI(layout config.EnvLayout, command string) bool {
	if IsChromiumOrElectronCommand(layout, command) {
		return true
	}
	if layout.RootFS == "" || command == "" {
		return false
	}
	appsDir := filepath.Join(layout.RootFS, "usr", "share", "applications")
	entries, err := os.ReadDir(appsDir)
	if err != nil {
		return false
	}
	cmdBase := filepath.Base(command)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".desktop") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(appsDir, entry.Name()))
		if err != nil {
			continue
		}
		if desktopReferencesCommand(string(data), command, cmdBase) {
			return true
		}
	}
	return false
}

func desktopReferencesCommand(content, command, cmdBase string) bool {
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "Exec=") {
			continue
		}
		execVal := strings.TrimSpace(strings.TrimPrefix(line, "Exec="))
		fields := strings.Fields(execVal)
		for _, f := range fields {
			clean := strings.Trim(f, `"'`)
			if clean == "" || strings.HasPrefix(clean, "%") {
				continue
			}
			if strings.Contains(clean, "=") && !strings.HasPrefix(clean, "/") {
				continue
			}
			if clean == "env" {
				continue
			}
			return clean == command || filepath.Base(clean) == cmdBase
		}
	}
	return false
}

func resolveCommandPathForInspect(layout config.EnvLayout, command string) string {
	allowHost := layout.Config.Mode != config.ModeIsolated
	if strings.HasPrefix(command, "/") {
		return resolveVirtualPathForInspect(layout, command)
	}
	searchDirs := []string{"/usr/bin", "/usr/local/bin", "/bin", "/usr/games"}
	for _, dir := range searchDirs {
		guest := dir + "/" + command
		if p := resolveVirtualPathForInspect(layout, guest); p != "" {
			return p
		}
	}
	if allowHost {
		for _, dir := range searchDirs {
			candidate := filepath.Join(dir, command)
			if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
				return candidate
			}
		}
	}
	return ""
}

func resolveVirtualPathForInspect(layout config.EnvLayout, guestPath string) string {
	allowHost := layout.Config.Mode != config.ModeIsolated
	cur := guestPath
	for depth := 0; depth < 8; depth++ {
		var hostPath string
		if strings.HasPrefix(cur, "/") {
			inRoot := filepath.Join(layout.RootFS, filepath.FromSlash(strings.TrimPrefix(cur, "/")))
			if _, err := os.Lstat(inRoot); err == nil {
				hostPath = inRoot
			} else if allowHost {
				if _, err := os.Lstat(cur); err == nil {
					hostPath = cur
				}
			}
		} else {
			hostPath = cur
		}
		if hostPath == "" {
			return ""
		}
		info, err := os.Lstat(hostPath)
		if err != nil {
			return ""
		}
		if info.Mode()&os.ModeSymlink == 0 {
			return hostPath
		}
		target, err := os.Readlink(hostPath)
		if err != nil {
			return hostPath
		}
		if strings.HasPrefix(target, "/") {
			cur = target
		} else {
			cur = filepath.ToSlash(filepath.Join(filepath.Dir(cur), target))
		}
	}
	return ""
}

func dirHasChromiumMarkers(dir string) bool {
	markers := []string{
		"chrome-sandbox",
		"icudtl.dat",
		"v8_context_snapshot.bin",
		"snapshot_blob.bin",
		"chrome_100_percent.pak",
		"resources.pak",
		filepath.Join("resources", "app.asar"),
		filepath.Join("resources", "app"),
	}
	for _, m := range markers {
		if _, err := os.Stat(filepath.Join(dir, m)); err == nil {
			return true
		}
	}
	return false
}

func extractWrappedAbsExec(scriptPath string) string {
	info, err := os.Stat(scriptPath)
	if err != nil || info.IsDir() || info.Size() > 8192 {
		return ""
	}
	data, err := os.ReadFile(scriptPath)
	if err != nil || !bytes.HasPrefix(data, []byte("#!")) {
		return ""
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		for _, tok := range strings.Fields(line) {
			clean := strings.Trim(tok, `"'`)
			if strings.HasPrefix(clean, "/opt/") || strings.HasPrefix(clean, "/usr/lib/") || strings.HasPrefix(clean, "/usr/share/") {
				return clean
			}
		}
	}
	return ""
}

const managedFontconfigGuestPath = "/run/apt-local-fonts.conf"

func isManagedFontconfigPath(p string) bool {
	return filepath.ToSlash(strings.TrimSpace(p)) == managedFontconfigGuestPath
}

func isExistingDir(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}

func dirHasEntries(p string) bool {
	entries, err := os.ReadDir(p)
	return err == nil && len(entries) > 0
}

// CollectHostFontMounts returns host font directories that should be mounted into the environment
// so isolated runtimes and WSL2 sessions can render CJK/system fonts cleanly.
func CollectHostFontMounts(mode string) []HostFontMount {
	return collectHostFontMountsWithProbe(mode, isExistingDir, dirHasEntries)
}

func collectHostFontMountsWithStat(mode string, isDir func(string) bool) []HostFontMount {
	return collectHostFontMountsWithProbe(mode, isDir, func(string) bool { return false })
}

func collectHostFontMountsWithProbe(mode string, isDir, hasEntries func(string) bool) []HostFontMount {
	var mounts []HostFontMount
	nestedHostFonts := hasEntries("/run/apt-local-fonts/host")
	nestedHostLocalFonts := hasEntries("/run/apt-local-fonts/host-local")
	nestedWindowsFonts := hasEntries("/run/apt-local-fonts/windows")

	if mode == config.ModeIsolated || nestedHostFonts || nestedHostLocalFonts {
		if nestedHostFonts {
			mounts = append(mounts, HostFontMount{
				HostPath:  "/run/apt-local-fonts/host",
				GuestPath: "/run/apt-local-fonts/host",
			})
		} else if mode == config.ModeIsolated && isDir("/usr/share/fonts") {
			mounts = append(mounts, HostFontMount{
				HostPath:  "/usr/share/fonts",
				GuestPath: "/run/apt-local-fonts/host",
			})
		}

		if nestedHostLocalFonts {
			mounts = append(mounts, HostFontMount{
				HostPath:  "/run/apt-local-fonts/host-local",
				GuestPath: "/run/apt-local-fonts/host-local",
			})
		} else if mode == config.ModeIsolated && isDir("/usr/local/share/fonts") {
			mounts = append(mounts, HostFontMount{
				HostPath:  "/usr/local/share/fonts",
				GuestPath: "/run/apt-local-fonts/host-local",
			})
		}
	}

	if nestedWindowsFonts {
		mounts = append(mounts, HostFontMount{
			HostPath:  "/run/apt-local-fonts/windows",
			GuestPath: "/run/apt-local-fonts/windows",
		})
	} else if isDir("/mnt/c/Windows/Fonts") {
		mounts = append(mounts, HostFontMount{
			HostPath:  "/mnt/c/Windows/Fonts",
			GuestPath: "/run/apt-local-fonts/windows",
		})
	}
	return mounts
}

// HostFontRenderPrefs captures key host fontconfig rendering settings (subpixel layout and hinting)
// so isolated runtimes do not override the host desktop's font rendering profile.
type HostFontRenderPrefs struct {
	RGBA      string
	HintStyle string
}

// DetectHostFontRenderPrefs inspects a fontconfig conf.d directory (default /etc/fonts/conf.d)
// to mirror the host's subpixel (rgba) and hintstyle settings inside isolated runtimes.
func DetectHostFontRenderPrefs(confDir string) HostFontRenderPrefs {
	if confDir == "" {
		confDir = "/etc/fonts/conf.d"
	}
	entries, err := os.ReadDir(confDir)
	if err != nil || len(entries) == 0 {
		return HostFontRenderPrefs{}
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	slices.Sort(names)

	var prefs HostFontRenderPrefs
	for _, name := range names {
		lower := strings.ToLower(name)
		if !strings.HasSuffix(lower, ".conf") {
			continue
		}
		switch {
		case strings.Contains(lower, "sub-pixel-vrgb"):
			prefs.RGBA = "vrgb"
		case strings.Contains(lower, "sub-pixel-vbgr"):
			prefs.RGBA = "vbgr"
		case strings.Contains(lower, "sub-pixel-rgb"):
			prefs.RGBA = "rgb"
		case strings.Contains(lower, "sub-pixel-bgr"):
			prefs.RGBA = "bgr"
		case strings.Contains(lower, "sub-pixel-none"):
			prefs.RGBA = "none"
		}
		switch {
		case strings.Contains(lower, "hinting-none"):
			prefs.HintStyle = "hintnone"
		case strings.Contains(lower, "hinting-slight"):
			prefs.HintStyle = "hintslight"
		case strings.Contains(lower, "hinting-medium"):
			prefs.HintStyle = "hintmedium"
		case strings.Contains(lower, "hinting-full"):
			prefs.HintStyle = "hintfull"
		}
	}
	// If the host has an active conf.d without any sub-pixel rule enabled (e.g. Kylin/Debian default),
	// explicitly set rgba=none so Ubuntu runtime's 10-sub-pixel-rgb.conf does not force subpixel RGB.
	if prefs.RGBA == "" {
		prefs.RGBA = "none"
	}
	return prefs
}

// PrepareFontconfig creates mountpoint stubs in runDir and writes apt-local-fonts.conf
// referencing both standard system fontconfig rules and mounted host/Windows font paths.
func PrepareFontconfig(runDir, guestRunDir string, mounts []HostFontMount) (string, error) {
	return PrepareFontconfigWithPrefs(runDir, guestRunDir, mounts, HostFontRenderPrefs{})
}

// PrepareFontconfigWithPrefs creates mountpoint stubs in runDir and writes apt-local-fonts.conf
// prioritizing mounted host font directories and aligning rendering properties with host prefs.
func PrepareFontconfigWithPrefs(runDir, guestRunDir string, mounts []HostFontMount, prefs HostFontRenderPrefs) (string, error) {
	if runDir == "" || len(mounts) == 0 {
		return "", nil
	}
	if guestRunDir == "" {
		guestRunDir = "/run"
	}

	var buf strings.Builder
	buf.WriteString("<?xml version=\"1.0\"?>\n")
	buf.WriteString("<!DOCTYPE fontconfig SYSTEM \"urn:fontconfig:fonts.dtd\">\n")
	buf.WriteString("<fontconfig>\n")
	for _, m := range mounts {
		rel := strings.TrimPrefix(m.GuestPath, "/run/")
		if rel != m.GuestPath {
			_ = os.MkdirAll(filepath.Join(runDir, filepath.FromSlash(rel)), 0o755)
		}
		buf.WriteString(fmt.Sprintf("  <dir>%s</dir>\n", xmlEscapeText(m.GuestPath)))
	}
	buf.WriteString("  <include ignore_missing=\"yes\">/etc/fonts/fonts.conf</include>\n")
	buf.WriteString("  <dir>/usr/share/fonts</dir>\n")
	buf.WriteString("  <dir>/usr/local/share/fonts</dir>\n")
	buf.WriteString("  <dir prefix=\"xdg\">fonts</dir>\n")
	buf.WriteString("  <cachedir>/var/cache/fontconfig</cachedir>\n")
	buf.WriteString("  <cachedir prefix=\"xdg\">fontconfig</cachedir>\n")
	if prefs.RGBA != "" || prefs.HintStyle != "" {
		buf.WriteString("  <match target=\"font\">\n")
		if prefs.RGBA != "" {
			buf.WriteString(fmt.Sprintf("    <edit name=\"rgba\" mode=\"assign\"><const>%s</const></edit>\n", xmlEscapeText(prefs.RGBA)))
		}
		if prefs.HintStyle != "" {
			buf.WriteString(fmt.Sprintf("    <edit name=\"hintstyle\" mode=\"assign\"><const>%s</const></edit>\n", xmlEscapeText(prefs.HintStyle)))
		}
		buf.WriteString("  </match>\n")
		buf.WriteString("  <include ignore_missing=\"yes\" prefix=\"xdg\">fontconfig/fonts.conf</include>\n")
	}
	buf.WriteString("</fontconfig>\n")

	if err := os.MkdirAll(runDir, 0o755); err != nil {
		return "", fmt.Errorf("create run dir for fontconfig: %w", err)
	}
	hostConf := filepath.Join(runDir, "apt-local-fonts.conf")
	if err := os.WriteFile(hostConf, []byte(buf.String()), 0o644); err != nil {
		return "", fmt.Errorf("write fontconfig file: %w", err)
	}
	return filepath.ToSlash(filepath.Join(guestRunDir, "apt-local-fonts.conf")), nil
}

func appendFontconfigEnv(layout config.EnvLayout, extraEnv []string, guestRunDir string, isPrefix bool, mounts []HostFontMount) []string {
	if hasEnvKey(extraEnv, "FONTCONFIG_FILE") {
		return extraEnv
	}
	curEnv := os.Getenv("FONTCONFIG_FILE")
	if curEnv != "" && (isPrefix || !isManagedFontconfigPath(curEnv)) {
		return extraEnv
	}
	var prefs HostFontRenderPrefs
	if isPrefix {
		if info, err := os.Stat("/mnt/c/Windows/Fonts"); err == nil && info.IsDir() {
			mounts = []HostFontMount{{
				HostPath:  "/mnt/c/Windows/Fonts",
				GuestPath: "/mnt/c/Windows/Fonts",
			}}
		}
		guestRunDir = layout.RunDir
	} else {
		if mounts == nil {
			mounts = CollectHostFontMounts(layout.Config.Mode)
		}
		if !IsNestedIsolatedEnv() {
			prefs = DetectHostFontRenderPrefs("/etc/fonts/conf.d")
		}
	}
	confPath, err := PrepareFontconfigWithPrefs(layout.RunDir, guestRunDir, mounts, prefs)
	if err != nil || confPath == "" {
		if !isPrefix && isManagedFontconfigPath(curEnv) {
			return append(extraEnv, "FONTCONFIG_FILE=/etc/fonts/fonts.conf")
		}
		return extraEnv
	}
	return append(extraEnv, "FONTCONFIG_FILE="+confPath)
}

func xmlEscapeText(s string) string {
	r := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		"\"", "&quot;",
		"'", "&apos;",
	)
	return r.Replace(s)
}

func envLookupWithOverrides(extraEnv []string) func(string) string {
	return func(key string) string {
		prefix := key + "="
		for i := len(extraEnv) - 1; i >= 0; i-- {
			if strings.HasPrefix(extraEnv[i], prefix) {
				return strings.TrimPrefix(extraEnv[i], prefix)
			}
		}
		return os.Getenv(key)
	}
}

func appendIMEnv(layout config.EnvLayout, extraEnv []string) []string {
	getEnv := envLookupWithOverrides(extraEnv)
	gtkModules := readAvailableGTK3IMModules(layout)
	qtHasFcitx := hasQtIMPlugin(layout, "fcitx")
	qtHasIBus := hasQtIMPlugin(layout, "ibus")
	runningIM := detectRunningUserIMProcess()
	resolved := resolveIMEnv(layout, getEnv, runningIM, gtkModules, qtHasFcitx, qtHasIBus)
	return append(extraEnv, resolved...)
}

func appendLocaleEnv(layout config.EnvLayout, extraEnv []string) []string {
	resolved := resolveGuestLocaleEnv(layout, envLookupWithOverrides(extraEnv))
	return append(extraEnv, resolved...)
}

func resolveGuestLocaleEnv(layout config.EnvLayout, getEnv func(string) string) []string {
	if layout.Config.Mode != config.ModeIsolated || layout.RootFS == "" {
		return nil
	}
	if !guestLocaleExists(layout.RootFS, "C.UTF-8") {
		return nil
	}

	keys := []string{
		"LC_ALL",
		"LC_CTYPE",
		"LANG",
		"LC_COLLATE",
		"LC_MESSAGES",
		"LC_MONETARY",
		"LC_NUMERIC",
		"LC_TIME",
		"LC_ADDRESS",
		"LC_IDENTIFICATION",
		"LC_MEASUREMENT",
		"LC_NAME",
		"LC_PAPER",
		"LC_TELEPHONE",
	}
	var out []string
	for _, k := range keys {
		val := strings.TrimSpace(getEnv(k))
		if val == "" || isBuiltinLocale(val) {
			continue
		}
		if !guestLocaleExists(layout.RootFS, val) {
			out = append(out, k+"=C.UTF-8")
		}
	}
	return out
}

func isBuiltinLocale(loc string) bool {
	return loc == "C" || loc == "POSIX"
}

func guestLocaleExists(rootfs, loc string) bool {
	if isBuiltinLocale(loc) {
		return true
	}
	localeDir := filepath.Join(rootfs, "usr", "lib", "locale")
	candidates := normalizeLocaleCandidates(loc)
	for _, cand := range candidates {
		if info, err := os.Stat(filepath.Join(localeDir, cand)); err == nil && info.IsDir() {
			return true
		}
	}
	archivePath := filepath.Join(localeDir, "locale-archive")
	return localeArchiveContainsAny(archivePath, candidates)
}

func normalizeLocaleCandidates(loc string) []string {
	var out []string
	add := func(s string) {
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	add(loc)

	base, modifier, hasMod := strings.Cut(loc, "@")
	langPart, codeset, hasCodeset := strings.Cut(base, ".")
	if hasCodeset {
		normCodeset := strings.ToLower(codeset)
		normCodeset = strings.ReplaceAll(normCodeset, "-", "")
		normCodeset = strings.ReplaceAll(normCodeset, "_", "")
		if normCodeset != "" {
			norm := langPart + "." + normCodeset
			if hasMod {
				norm += "@" + modifier
			}
			add(norm)
		}
	}
	return out
}

func localeArchiveContainsAny(archivePath string, candidates []string) bool {
	f, err := os.Open(archivePath)
	if err != nil {
		return false
	}
	defer f.Close()

	needles := make([][]byte, 0, len(candidates))
	maxLen := 0
	for _, c := range candidates {
		b := []byte(c + "\x00")
		needles = append(needles, b)
		if len(b) > maxLen {
			maxLen = len(b)
		}
	}
	if len(needles) == 0 {
		return false
	}

	const chunkSize = 64 * 1024
	buf := make([]byte, chunkSize+maxLen)
	carry := 0
	for {
		n, rErr := f.Read(buf[carry : carry+chunkSize])
		if n > 0 {
			window := buf[:carry+n]
			for _, needle := range needles {
				if bytes.Contains(window, needle) {
					return true
				}
			}
			if len(window) >= maxLen-1 {
				keep := maxLen - 1
				copy(buf[:keep], window[len(window)-keep:])
				carry = keep
			} else {
				carry = len(window)
			}
		}
		if rErr != nil {
			if rErr == io.EOF {
				break
			}
			return false
		}
	}
	return false
}

func resolveIMEnv(layout config.EnvLayout, getEnv func(string) string, runningIM string, gtkModules map[string]bool, qtHasFcitx, qtHasIBus bool) []string {
	effectiveIM := runningIM
	if effectiveIM == "" {
		effectiveIM = inferIMFromEnv(getEnv)
	}
	if effectiveIM == "" && getEnv("GTK_IM_MODULE") == "" {
		return nil
	}

	var out []string
	forceNoXIM := false
	curGTK := getEnv("GTK_IM_MODULE")
	if curGTK == "" {
		isPureWayland := strings.EqualFold(getEnv("XDG_SESSION_TYPE"), "wayland") &&
			getEnv("WAYLAND_DISPLAY") != "" &&
			!strings.EqualFold(getEnv("GDK_BACKEND"), "x11")
		var picked string
		switch effectiveIM {
		case "fcitx5", "fcitx":
			switch {
			case gtkModules["fcitx"]:
				picked = "fcitx"
			case gtkModules["fcitx5"]:
				picked = "fcitx5"
			case gtkModules["ibus"] && runningIM == "fcitx5":
				picked = "ibus"
			case len(gtkModules) == 0:
				picked = "fcitx"
			default:
				// Avoid falling back to xim (deadlocks WebKitGTK contenteditable under isolated/C locale).
				picked = "gtk-im-context-simple"
				forceNoXIM = true
			}
		case "ibus":
			if !isPureWayland {
				switch {
				case gtkModules["ibus"]:
					picked = "ibus"
				case len(gtkModules) == 0:
					picked = "ibus"
				default:
					picked = "gtk-im-context-simple"
					forceNoXIM = true
				}
			}
		}
		if picked != "" {
			out = append(out, "GTK_IM_MODULE="+picked)
		}
	} else if len(gtkModules) > 0 && !hasMatchingGTKIMModule(curGTK, gtkModules, effectiveIM) {
		updated := curGTK
		switch {
		case strings.Contains(curGTK, "fcitx5") && gtkModules["fcitx"]:
			updated += ":fcitx"
		case strings.Contains(curGTK, "fcitx") && gtkModules["fcitx5"]:
			updated += ":fcitx5"
		case (strings.Contains(curGTK, "fcitx5") || strings.Contains(curGTK, "fcitx")) && runningIM == "fcitx5" && gtkModules["ibus"]:
			updated += ":ibus"
		default:
			// Replace missing IM module with gtk-im-context-simple instead of appending :xim,
			// since xim frequently deadlocks WebKitGTK editors.
			updated = "gtk-im-context-simple"
			forceNoXIM = true
		}
		if updated != curGTK {
			out = append(out, "GTK_IM_MODULE="+updated)
		}
	}

	if forceNoXIM {
		if getEnv("XMODIFIERS") != "@im=none" {
			out = append(out, "XMODIFIERS=@im=none")
		}
	} else if getEnv("XMODIFIERS") == "" {
		switch effectiveIM {
		case "fcitx5", "fcitx":
			out = append(out, "XMODIFIERS=@im=fcitx")
		case "ibus":
			out = append(out, "XMODIFIERS=@im=ibus")
		}
	}

	curQT := getEnv("QT_IM_MODULE")
	if curQT == "" {
		switch effectiveIM {
		case "fcitx5", "fcitx":
			if qtHasFcitx || !qtHasIBus || runningIM != "fcitx5" {
				out = append(out, "QT_IM_MODULE=fcitx")
			} else {
				out = append(out, "QT_IM_MODULE=ibus")
			}
		case "ibus":
			out = append(out, "QT_IM_MODULE=ibus")
		}
	} else if layout.Config.Mode == config.ModeIsolated &&
		(curQT == "fcitx" || curQT == "fcitx5") &&
		!qtHasFcitx && qtHasIBus && runningIM == "fcitx5" {
		out = append(out, "QT_IM_MODULE=ibus")
	}

	return out
}

func inferIMFromEnv(getEnv func(string) string) string {
	xmod := strings.ToLower(getEnv("XMODIFIERS"))
	switch {
	case strings.Contains(xmod, "@im=fcitx"):
		return "fcitx"
	case strings.Contains(xmod, "@im=ibus"):
		return "ibus"
	}
	for _, k := range []string{"GTK_IM_MODULE", "QT_IM_MODULE"} {
		v := strings.ToLower(getEnv(k))
		switch {
		case strings.Contains(v, "fcitx5"):
			return "fcitx5"
		case strings.Contains(v, "fcitx"):
			return "fcitx"
		case strings.Contains(v, "ibus"):
			return "ibus"
		}
	}
	return ""
}

func hasMatchingGTKIMModule(spec string, available map[string]bool, effectiveIM string) bool {
	for _, tok := range strings.Split(spec, ":") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if tok == "wayland" || tok == "gtk-im-context-simple" || tok == "none" {
			return true
		}
		if tok == "xim" && effectiveIM != "" {
			continue
		}
		if available[tok] {
			return true
		}
	}
	return false
}

func readAvailableGTK3IMModules(layout config.EnvLayout) map[string]bool {
	var cacheFiles []string
	if layout.Config.Mode != config.ModeIsolated {
		if envCache := os.Getenv("GTK_IM_MODULE_FILE"); envCache != "" {
			cacheFiles = append(cacheFiles, envCache)
		}
	}
	if layout.RootFS != "" {
		for _, pat := range []string{
			filepath.Join(layout.RootFS, "usr", "lib", "*", "gtk-3.0", "*", "immodules.cache"),
			filepath.Join(layout.RootFS, "usr", "lib", "gtk-3.0", "*", "immodules.cache"),
		} {
			if matches, err := filepath.Glob(pat); err == nil {
				cacheFiles = append(cacheFiles, matches...)
			}
		}
	}
	if layout.Config.Mode != config.ModeIsolated {
		for _, pat := range []string{
			"/usr/lib/*/gtk-3.0/*/immodules.cache",
			"/usr/lib/gtk-3.0/*/immodules.cache",
		} {
			if matches, err := filepath.Glob(pat); err == nil {
				cacheFiles = append(cacheFiles, matches...)
			}
		}
	}
	out := make(map[string]bool)
	for _, p := range cacheFiles {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		parseGTKIMModulesCache(string(data), out)
	}
	return out
}

func parseGTKIMModulesCache(content string, out map[string]bool) {
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || !strings.HasPrefix(line, "\"") {
			continue
		}
		rest := line[1:]
		end := strings.IndexByte(rest, '"')
		if end <= 0 {
			continue
		}
		id := rest[:end]
		if strings.HasPrefix(id, "/") {
			continue
		}
		out[id] = true
	}
}

func hasQtIMPlugin(layout config.EnvLayout, nameSubstr string) bool {
	var patterns []string
	if layout.RootFS != "" {
		patterns = append(patterns,
			filepath.Join(layout.RootFS, "usr", "lib", "x86_64-linux-gnu", "qt*", "plugins", "platforminputcontexts", "*"+nameSubstr+"*"),
			filepath.Join(layout.RootFS, "usr", "lib", "qt*", "plugins", "platforminputcontexts", "*"+nameSubstr+"*"),
		)
	}
	if layout.Config.Mode != config.ModeIsolated {
		patterns = append(patterns,
			"/usr/lib/x86_64-linux-gnu/qt*/plugins/platforminputcontexts/*"+nameSubstr+"*",
			"/usr/lib/qt*/plugins/platforminputcontexts/*"+nameSubstr+"*",
		)
	}
	for _, pat := range patterns {
		if matches, err := filepath.Glob(pat); err == nil && len(matches) > 0 {
			return true
		}
	}
	return false
}
