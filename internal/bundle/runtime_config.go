package bundle

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	runtimeconfig "github.com/apt-local/apt-local/config"
)

var (
	DefaultRuntimeConfigRelPath = filepath.Join("config", "runtime-default.list")
	DeltaRuntimeConfigRelPath   = filepath.Join("config", "runtime-delta.list")
)

// PackageChoice represents a single package name or a prioritized alternative group (a|b|c).
type PackageChoice []string

// RuntimePackageList represents a parsed runtime package configuration file.
type RuntimePackageList struct {
	Entries     []PackageChoice
	ExposeShims []string
}

// ParseRuntimePackageList parses a plain-text runtime package list (.list).
func ParseRuntimePackageList(data []byte) (RuntimePackageList, error) {
	var out RuntimePackageList
	section := "packages"

	normalized := strings.ReplaceAll(string(data), "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	for idx, raw := range lines {
		lineNo := idx + 1
		if c := strings.IndexByte(raw, '#'); c >= 0 {
			raw = raw[:c]
		}
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}

		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sec := strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			switch sec {
			case "common", "base", "packages", "desktop", "expose_shims":
				section = sec
			default:
				return RuntimePackageList{}, fmt.Errorf("line %d: unknown section [%s]", lineNo, sec)
			}
			continue
		}

		if section == "expose_shims" {
			for _, field := range strings.Fields(strings.ReplaceAll(line, ",", " ")) {
				if field != "" {
					out.ExposeShims = append(out.ExposeShims, field)
				}
			}
			continue
		}

		parts := strings.Split(line, "|")
		var choice PackageChoice
		for _, p := range parts {
			alt := strings.TrimSpace(p)
			if alt == "" {
				return RuntimePackageList{}, fmt.Errorf("line %d: empty package alternative in %q", lineNo, line)
			}
			if strings.ContainsAny(alt, " \t") {
				return RuntimePackageList{}, fmt.Errorf("line %d: unexpected whitespace in package name %q (one package per line, use | for alternatives)", lineNo, alt)
			}
			choice = append(choice, alt)
		}
		out.Entries = append(out.Entries, choice)
	}

	out.ExposeShims = normalizeExposeShims(out.ExposeShims)
	return out, nil
}

// LoadRuntimePackageList loads a runtime package list from explicitPath, or searches
// the project config/ directory (CWD then executable directory), falling back to embedded data.
func LoadRuntimePackageList(explicitPath, defaultRelPath string, fallback []byte) (RuntimePackageList, string, error) {
	if explicitPath != "" {
		data, err := os.ReadFile(explicitPath)
		if err != nil {
			return RuntimePackageList{}, "", fmt.Errorf("read runtime config %s: %w", explicitPath, err)
		}
		parsed, err := ParseRuntimePackageList(data)
		if err != nil {
			return RuntimePackageList{}, "", fmt.Errorf("parse runtime config %s: %w", explicitPath, err)
		}
		return parsed, explicitPath, nil
	}

	candidates := []string{defaultRelPath}
	if exe, err := os.Executable(); err == nil && exe != "" {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), defaultRelPath))
	}
	candidates = append(candidates, filepath.Base(defaultRelPath))
	for _, cand := range candidates {
		data, err := os.ReadFile(cand)
		if err == nil {
			parsed, parseErr := ParseRuntimePackageList(data)
			if parseErr != nil {
				return RuntimePackageList{}, "", fmt.Errorf("parse runtime config %s: %w", cand, parseErr)
			}
			return parsed, cand, nil
		}
	}

	parsed, err := ParseRuntimePackageList(fallback)
	if err != nil {
		return RuntimePackageList{}, "", fmt.Errorf("parse embedded runtime config %s: %w", defaultRelPath, err)
	}
	return parsed, "embedded:" + filepath.ToSlash(defaultRelPath), nil
}

func loadDefaultAndDeltaConfigs(defaultPath, deltaPath string) (defCfg, deltaCfg RuntimePackageList, defSrc, deltaSrc string, err error) {
	defCfg, defSrc, err = LoadRuntimePackageList(defaultPath, DefaultRuntimeConfigRelPath, runtimeconfig.DefaultRuntimeList)
	if err != nil {
		return RuntimePackageList{}, RuntimePackageList{}, "", "", err
	}
	deltaCfg, deltaSrc, err = LoadRuntimePackageList(deltaPath, DeltaRuntimeConfigRelPath, runtimeconfig.DeltaRuntimeList)
	if err != nil {
		return RuntimePackageList{}, RuntimePackageList{}, "", "", err
	}
	return defCfg, deltaCfg, defSrc, deltaSrc, nil
}

// HasPackageEntries reports whether the config specifies any package entries.
func (l RuntimePackageList) HasPackageEntries() bool {
	return len(l.Entries) > 0
}

// MissingEntries returns package choices where none of the alternatives exist in availablePkgs.
func (l RuntimePackageList) MissingEntries(availablePkgs map[string]bool) []PackageChoice {
	var missing []PackageChoice
	for _, choice := range l.Entries {
		if len(choice) == 0 {
			continue
		}
		found := false
		for _, alt := range choice {
			if availablePkgs[alt] {
				found = true
				break
			}
		}
		if !found {
			missing = append(missing, choice)
		}
	}
	return missing
}

// SelectPackages resolves package names and preference groups against availablePkgs.
// When requireAll is false (default config), unavailable packages are skipped (except libc6).
// When requireAll is true (delta config), single packages and fallback choices are always returned
// so missing packages surface as solver errors.
func (l RuntimePackageList) SelectPackages(availablePkgs map[string]bool, requireAll bool) []string {
	seen := make(map[string]bool, len(l.Entries))
	out := make([]string, 0, len(l.Entries))
	add := func(name string) {
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		out = append(out, name)
	}

	for _, choice := range l.Entries {
		if len(choice) == 0 {
			continue
		}
		if len(choice) == 1 {
			pkg := choice[0]
			if requireAll || availablePkgs[pkg] || pkg == "libc6" {
				add(pkg)
			}
			continue
		}
		picked := ""
		for _, alt := range choice {
			if availablePkgs[alt] {
				picked = alt
				break
			}
		}
		if picked == "" && requireAll {
			picked = choice[0]
		}
		if picked != "" {
			add(picked)
		}
	}
	return out
}

func glibcTagFromPackageVersion(ver string) string {
	v := strings.TrimSpace(ver)
	if v == "" {
		return ""
	}
	if idx := strings.IndexByte(v, ':'); idx >= 0 {
		v = v[idx+1:]
	}
	if idx := strings.IndexAny(v, "-+~"); idx >= 0 {
		v = v[:idx]
	}
	parts := strings.Split(v, ".")
	if len(parts) < 2 {
		return ""
	}
	for _, p := range parts[:2] {
		if p == "" {
			return ""
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return ""
			}
		}
	}
	return "GLIBC_" + parts[0] + "." + parts[1]
}
