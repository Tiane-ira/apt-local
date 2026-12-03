package shim

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

var binSearchDirs = []string{
	filepath.Join("usr", "bin"),
	filepath.Join("usr", "local", "bin"),
	"bin",
	filepath.Join("usr", "games"),
}

// ResolveArgv0 inspects argv[0] to determine if apt-local was invoked via a command shim.
// Returns (commandName, true) if invoked as a shimmed command, or ("", false) when invoked as apt-local.
func ResolveArgv0(argv0 string) (string, bool) {
	base := filepath.Base(argv0)
	base = strings.TrimSuffix(base, ".exe")
	if base == "" || base == "apt-local" || base == "." || base == string(filepath.Separator) {
		return "", false
	}
	return base, true
}

// SyncPackageShims creates shims in binDir for executables found in installedFiles inside rootfsDir.
// Returns the list of created shim command names.
func SyncPackageShims(binDir, rootfsDir, selfExe string, installedFiles []string) ([]string, error) {
	return syncPackageShimsFiltered(binDir, rootfsDir, selfExe, installedFiles, nil)
}

// SyncSelectedPackageShims creates shims in binDir only for commands present in both installedFiles and allowed.
func SyncSelectedPackageShims(binDir, rootfsDir, selfExe string, installedFiles []string, allowed map[string]bool) ([]string, error) {
	if len(allowed) == 0 {
		return nil, nil
	}
	return syncPackageShimsFiltered(binDir, rootfsDir, selfExe, installedFiles, allowed)
}

func syncPackageShimsFiltered(binDir, rootfsDir, selfExe string, installedFiles []string, allowed map[string]bool) ([]string, error) {
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return nil, fmt.Errorf("create shim bin dir: %w", err)
	}

	var created []string
	seen := make(map[string]bool)

	for _, dpkgPath := range installedFiles {
		rel := strings.TrimPrefix(dpkgPath, "/")
		relOS := filepath.FromSlash(rel)
		if !isShimmableRelPath(relOS) {
			continue
		}
		cmdName := filepath.Base(relOS)
		if cmdName == "" || cmdName == "apt-local" || seen[cmdName] {
			continue
		}
		if allowed != nil && !allowed[cmdName] {
			continue
		}
		fullPath := filepath.Join(rootfsDir, relOS)
		if !isExecutableEntry(fullPath) {
			continue
		}
		seen[cmdName] = true
		if err := writeShimEntry(binDir, selfExe, cmdName); err != nil {
			return created, err
		}
		created = append(created, cmdName)
	}
	return created, nil
}

// ExposeCommandsFromRootFS creates shims in binDir for explicit command names found in rootfsDir.
func ExposeCommandsFromRootFS(binDir, rootfsDir, selfExe string, cmds []string) ([]string, error) {
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return nil, fmt.Errorf("create shim bin dir: %w", err)
	}
	var exposed []string
	seen := make(map[string]bool, len(cmds))
	for _, raw := range cmds {
		cmdName := filepath.Base(strings.TrimSpace(raw))
		if cmdName == "" || cmdName == "." || cmdName == "apt-local" || seen[cmdName] {
			continue
		}
		var foundPath string
		for _, dir := range binSearchDirs {
			cand := filepath.Join(rootfsDir, dir, cmdName)
			if isExecutableEntry(cand) {
				foundPath = cand
				break
			}
		}
		if foundPath == "" {
			return exposed, fmt.Errorf("command %q not found in runtime rootfs", cmdName)
		}
		if err := writeShimEntry(binDir, selfExe, cmdName); err != nil {
			return exposed, err
		}
		seen[cmdName] = true
		exposed = append(exposed, cmdName)
	}
	return exposed, nil
}

// UnexposeCommands removes specified command shims owned by envName from binDir and mapFile.
func UnexposeCommands(mapFile, binDir, envName string, cmds []string) ([]string, error) {
	m, err := LoadBindings(mapFile)
	if err != nil {
		return nil, err
	}
	var removed []string
	changed := false
	for _, raw := range cmds {
		cmdName := filepath.Base(strings.TrimSpace(raw))
		if cmdName == "" || cmdName == "." || cmdName == "apt-local" {
			continue
		}
		owner, bound := m[cmdName]
		if bound && envName != "" && owner != envName {
			return removed, fmt.Errorf("command %q is bound to environment %q, not %q", cmdName, owner, envName)
		}
		if bound {
			delete(m, cmdName)
			changed = true
		}
		if binDir != "" {
			shimPath := filepath.Join(binDir, cmdName)
			if _, statErr := os.Lstat(shimPath); statErr == nil {
				_ = os.Remove(shimPath)
				removed = append(removed, cmdName)
			} else if bound {
				removed = append(removed, cmdName)
			}
		}
	}
	if changed {
		if err := saveBindings(mapFile, m); err != nil {
			return removed, err
		}
	}
	return removed, nil
}

func isExecutableEntry(fullPath string) bool {
	info, err := os.Lstat(fullPath)
	if err != nil || info.IsDir() {
		return false
	}
	// On Unix, require at least one executable bit (or symlink to binary).
	return runtime.GOOS == "windows" || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o111 != 0
}

func writeShimEntry(binDir, selfExe, cmdName string) error {
	shimPath := filepath.Join(binDir, cmdName)
	_ = os.Remove(shimPath)
	if err := os.Symlink(selfExe, shimPath); err != nil {
		// Fallback to tiny shell wrapper if symlinks are disallowed (e.g., some filesystems/Windows).
		wrapper := fmt.Sprintf("#!/bin/sh\nexec %q run %q -- \"$@\"\n", selfExe, cmdName)
		if wErr := os.WriteFile(shimPath, []byte(wrapper), 0o755); wErr != nil {
			return fmt.Errorf("create shim %s: symlink (%v) and wrapper (%v) failed", shimPath, err, wErr)
		}
	}
	return nil
}

// RemovePackageShims removes shims in binDir corresponding to installedFiles.
func RemovePackageShims(binDir string, installedFiles []string) {
	for _, dpkgPath := range installedFiles {
		relOS := filepath.FromSlash(strings.TrimPrefix(dpkgPath, "/"))
		if !isShimmableRelPath(relOS) {
			continue
		}
		cmdName := filepath.Base(relOS)
		if cmdName == "" || cmdName == "apt-local" {
			continue
		}
		shimPath := filepath.Join(binDir, cmdName)
		if _, err := os.Lstat(shimPath); err == nil {
			_ = os.Remove(shimPath)
		}
	}
}

// ListShims returns all command names currently present in binDir.
func ListShims(binDir string) ([]string, error) {
	entries, err := os.ReadDir(binDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out, nil
}

func isShimmableRelPath(relOS string) bool {
	dir := filepath.Dir(relOS)
	for _, allowed := range binSearchDirs {
		if dir == allowed {
			return true
		}
	}
	return false
}

// LoadBindings reads the command -> environment mapping file (returning empty map if absent).
func LoadBindings(mapFile string) (map[string]string, error) {
	if mapFile == "" {
		return map[string]string{}, nil
	}
	data, err := os.ReadFile(mapFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]string{}, nil
		}
		return nil, fmt.Errorf("read shim bindings: %w", err)
	}
	var m map[string]string
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("parse shim bindings: %w", err)
	}
	if m == nil {
		m = map[string]string{}
	}
	return m, nil
}

func saveBindings(mapFile string, m map[string]string) error {
	if mapFile == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(mapFile), 0o755); err != nil {
		return fmt.Errorf("create shim bindings dir: %w", err)
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal shim bindings: %w", err)
	}
	return os.WriteFile(mapFile, append(data, '\n'), 0o644)
}

// SetBindings records that cmds should route to envName.
func SetBindings(mapFile, envName string, cmds []string) error {
	if mapFile == "" || envName == "" || len(cmds) == 0 {
		return nil
	}
	m, err := LoadBindings(mapFile)
	if err != nil {
		return err
	}
	for _, c := range cmds {
		if c != "" {
			m[c] = envName
		}
	}
	return saveBindings(mapFile, m)
}

// LookupBinding returns the environment bound to cmdName, or empty string if unbound.
func LookupBinding(mapFile, cmdName string) string {
	m, err := LoadBindings(mapFile)
	if err != nil {
		return ""
	}
	return m[cmdName]
}

// RemoveBindingsForFiles unregisters shims associated with installedFiles when owned by envName.
func RemoveBindingsForFiles(mapFile, envName string, installedFiles []string) error {
	if mapFile == "" {
		return nil
	}
	m, err := LoadBindings(mapFile)
	if err != nil {
		return err
	}
	changed := false
	for _, dpkgPath := range installedFiles {
		relOS := filepath.FromSlash(strings.TrimPrefix(dpkgPath, "/"))
		if !isShimmableRelPath(relOS) {
			continue
		}
		cmdName := filepath.Base(relOS)
		if owner, ok := m[cmdName]; ok && (envName == "" || owner == envName) {
			delete(m, cmdName)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return saveBindings(mapFile, m)
}

// RemoveBindingsForEnv removes all shims and bindings belonging to envName.
func RemoveBindingsForEnv(mapFile, binDir, envName string) error {
	if mapFile == "" || envName == "" {
		return nil
	}
	m, err := LoadBindings(mapFile)
	if err != nil {
		return err
	}
	changed := false
	for cmdName, owner := range m {
		if owner == envName {
			delete(m, cmdName)
			if binDir != "" {
				_ = os.Remove(filepath.Join(binDir, cmdName))
			}
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return saveBindings(mapFile, m)
}
