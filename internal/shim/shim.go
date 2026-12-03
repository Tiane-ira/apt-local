package shim

import (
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
		fullPath := filepath.Join(rootfsDir, relOS)
		info, err := os.Lstat(fullPath)
		if err != nil {
			continue
		}
		if info.IsDir() {
			continue
		}
		// On Unix, require at least one executable bit (or symlink to binary).
		if runtime.GOOS != "windows" && info.Mode()&os.ModeSymlink == 0 && info.Mode().Perm()&0o111 == 0 {
			continue
		}

		cmdName := filepath.Base(relOS)
		if cmdName == "" || cmdName == "apt-local" || seen[cmdName] {
			continue
		}
		seen[cmdName] = true

		shimPath := filepath.Join(binDir, cmdName)
		_ = os.Remove(shimPath)
		if err := os.Symlink(selfExe, shimPath); err != nil {
			// Fallback to tiny shell wrapper if symlinks are disallowed (e.g., some filesystems/Windows).
			wrapper := fmt.Sprintf("#!/bin/sh\nexec %q run %q -- \"$@\"\n", selfExe, cmdName)
			if wErr := os.WriteFile(shimPath, []byte(wrapper), 0o755); wErr != nil {
				return created, fmt.Errorf("create shim %s: symlink (%v) and wrapper (%v) failed", shimPath, err, wErr)
			}
		}
		created = append(created, cmdName)
	}
	return created, nil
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
