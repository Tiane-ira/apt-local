package maintainer

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/apt-local/apt-local/internal/config"
)

const alternativesStateGuestDir = "/var/lib/apt-local/alternatives"

var binScanRelDirs = []string{
	filepath.Join("usr", "bin"),
	filepath.Join("usr", "local", "bin"),
	"bin",
	filepath.Join("usr", "games"),
}

type altSlave struct {
	link string
	name string
	path string
}

type altCandidate struct {
	prio   int
	path   string
	pkg    string
	slaves []altSlave
}

type altRecord struct {
	name       string
	mode       string
	manualPath string
	masterLink string
	candidates []altCandidate
}

// SyncAlternatives materializes /etc/alternatives and target symlinks in layout.RootFS
// from /var/lib/apt-local/alternatives state files, and processes pending removals.
// When pkgName is non-empty, returns guest paths owned by that package.
func SyncAlternatives(layout config.EnvLayout, pkgName string) ([]string, error) {
	stateDir := filepath.Join(layout.RootFS, filepath.FromSlash(strings.TrimPrefix(alternativesStateGuestDir, "/")))
	if _, err := os.Stat(stateDir); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}

	if err := processRemovedAlternatives(layout.RootFS, stateDir); err != nil {
		return nil, err
	}

	entries, err := os.ReadDir(stateDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read alternatives state dir: %w", err)
	}

	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".db") {
			names = append(names, strings.TrimSuffix(e.Name(), ".db"))
		}
	}
	sort.Strings(names)

	var owned []string
	for _, name := range names {
		rec, err := parseAltDB(name, filepath.Join(stateDir, name+".db"))
		if err != nil || rec.masterLink == "" || len(rec.candidates) == 0 {
			continue
		}
		win := selectAltWinner(rec)
		altGuest := "/etc/alternatives/" + rec.name
		if err := ensureGuestSymlink(layout.RootFS, altGuest, win.path); err != nil {
			return owned, err
		}
		if err := ensureGuestSymlink(layout.RootFS, rec.masterLink, altGuest); err != nil {
			return owned, err
		}

		owns := pkgName == "" || win.pkg == pkgName
		if owns {
			owned = append(owned, altGuest, rec.masterLink)
		}

		for _, s := range win.slaves {
			sAltGuest := "/etc/alternatives/" + s.name
			if err := ensureGuestSymlink(layout.RootFS, sAltGuest, s.path); err != nil {
				return owned, err
			}
			if err := ensureGuestSymlink(layout.RootFS, s.link, sAltGuest); err != nil {
				return owned, err
			}
			if owns {
				owned = append(owned, sAltGuest, s.link)
			}
		}
	}
	return owned, nil
}

// RemovePackageAlternatives purges any alternative candidates owned by pkgName
// (useful when postrm was skipped or did not clean up its entries) and re-syncs links.
func RemovePackageAlternatives(layout config.EnvLayout, pkgName string) error {
	stateDir := filepath.Join(layout.RootFS, filepath.FromSlash(strings.TrimPrefix(alternativesStateGuestDir, "/")))
	entries, err := os.ReadDir(stateDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".db") {
			continue
		}
		name := strings.TrimSuffix(e.Name(), ".db")
		dbPath := filepath.Join(stateDir, e.Name())
		rec, err := parseAltDB(name, dbPath)
		if err != nil {
			continue
		}
		var kept []altCandidate
		var removedSlaves []string
		changed := false
		for _, c := range rec.candidates {
			if c.pkg == pkgName {
				changed = true
				if rec.mode == "manual" && rec.manualPath == c.path {
					rec.mode = "auto"
					rec.manualPath = ""
				}
				for _, s := range c.slaves {
					removedSlaves = append(removedSlaves, s.link+"|"+s.name+"|"+s.path)
				}
			} else {
				kept = append(kept, c)
			}
		}
		if !changed {
			continue
		}
		if len(kept) == 0 {
			rmLine := fmt.Sprintf("rm\t%s\t%s\t%s\n", name, rec.masterLink, strings.Join(removedSlaves, ";"))
			f, fErr := os.OpenFile(filepath.Join(stateDir, ".removed"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
			if fErr == nil {
				_, _ = f.WriteString(rmLine)
				_ = f.Close()
			}
			_ = os.Remove(dbPath)
		} else {
			var b strings.Builder
			fmt.Fprintf(&b, "meta\t%s\t%s\t%s\n", rec.mode, rec.manualPath, rec.masterLink)
			for _, c := range kept {
				var slv []string
				for _, s := range c.slaves {
					slv = append(slv, s.link+"|"+s.name+"|"+s.path)
				}
				fmt.Fprintf(&b, "alt\t%d\t%s\t%s\t%s\n", c.prio, c.path, c.pkg, strings.Join(slv, ";"))
			}
			_ = os.WriteFile(dbPath, []byte(b.String()), 0o644)
		}
	}
	_, err = SyncAlternatives(layout, "")
	return err
}

// SnapshotBinEntries records current filenames in standard executable directories inside rootfs.
func SnapshotBinEntries(rootfs string) map[string]bool {
	out := make(map[string]bool)
	for _, relDir := range binScanRelDirs {
		entries, err := os.ReadDir(filepath.Join(rootfs, relDir))
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			guestPath := "/" + filepath.ToSlash(filepath.Join(relDir, e.Name()))
			out[guestPath] = true
		}
	}
	return out
}

// DiffNewBinEntries returns guest executable paths present in rootfs that were not in before.
func DiffNewBinEntries(rootfs string, before map[string]bool) []string {
	var added []string
	for _, relDir := range binScanRelDirs {
		entries, err := os.ReadDir(filepath.Join(rootfs, relDir))
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			guestPath := "/" + filepath.ToSlash(filepath.Join(relDir, e.Name()))
			if !before[guestPath] {
				added = append(added, guestPath)
			}
		}
	}
	sort.Strings(added)
	return added
}

func processRemovedAlternatives(rootfs, stateDir string) error {
	rmPath := filepath.Join(stateDir, ".removed")
	data, err := os.ReadFile(rmPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 3 || parts[0] != "rm" {
			continue
		}
		name, mlink := parts[1], parts[2]
		if _, err := os.Stat(filepath.Join(stateDir, name+".db")); err == nil {
			continue
		}
		removeGuestSymlink(rootfs, "/etc/alternatives/"+name)
		if mlink != "" {
			removeGuestSymlinkIfTarget(rootfs, mlink, "/etc/alternatives/"+name)
		}
		if len(parts) >= 4 && parts[3] != "" {
			for _, s := range parseSlaves(parts[3]) {
				removeGuestSymlink(rootfs, "/etc/alternatives/"+s.name)
				removeGuestSymlinkIfTarget(rootfs, s.link, "/etc/alternatives/"+s.name)
			}
		}
	}
	_ = os.Remove(rmPath)
	return nil
}

func parseAltDB(name, path string) (altRecord, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return altRecord{}, err
	}
	rec := altRecord{name: name, mode: "auto"}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		switch parts[0] {
		case "meta":
			if len(parts) >= 4 {
				rec.mode = parts[1]
				rec.manualPath = parts[2]
				rec.masterLink = parts[3]
			}
		case "alt":
			if len(parts) >= 3 {
				prio, _ := strconv.Atoi(parts[1])
				cand := altCandidate{
					prio: prio,
					path: parts[2],
				}
				if len(parts) >= 4 {
					cand.pkg = parts[3]
				}
				if len(parts) >= 5 {
					cand.slaves = parseSlaves(parts[4])
				}
				rec.candidates = append(rec.candidates, cand)
			}
		}
	}
	return rec, nil
}

func parseSlaves(raw string) []altSlave {
	if raw == "" {
		return nil
	}
	var out []altSlave
	for _, entry := range strings.Split(raw, ";") {
		fields := strings.Split(entry, "|")
		if len(fields) == 3 && fields[0] != "" && fields[1] != "" && fields[2] != "" {
			out = append(out, altSlave{
				link: fields[0],
				name: fields[1],
				path: fields[2],
			})
		}
	}
	return out
}

func selectAltWinner(rec altRecord) altCandidate {
	if rec.mode == "manual" && rec.manualPath != "" {
		for _, c := range rec.candidates {
			if c.path == rec.manualPath {
				return c
			}
		}
	}
	best := rec.candidates[0]
	for _, c := range rec.candidates[1:] {
		if c.prio > best.prio {
			best = c
		}
	}
	return best
}

func ensureGuestSymlink(rootfs, guestLink, target string) error {
	rel := strings.TrimPrefix(filepath.ToSlash(guestLink), "/")
	if rel == "" || strings.HasPrefix(rel, "..") {
		return nil
	}
	hostPath := filepath.Join(rootfs, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(hostPath), 0o755); err != nil {
		return err
	}
	if cur, err := os.Readlink(hostPath); err == nil && cur == target {
		return nil
	}
	_ = os.Remove(hostPath)
	return os.Symlink(target, hostPath)
}

func removeGuestSymlink(rootfs, guestLink string) {
	rel := strings.TrimPrefix(filepath.ToSlash(guestLink), "/")
	if rel == "" {
		return
	}
	hostPath := filepath.Join(rootfs, filepath.FromSlash(rel))
	if info, err := os.Lstat(hostPath); err == nil && info.Mode()&os.ModeSymlink != 0 {
		_ = os.Remove(hostPath)
	}
}

func removeGuestSymlinkIfTarget(rootfs, guestLink, expectedTarget string) {
	rel := strings.TrimPrefix(filepath.ToSlash(guestLink), "/")
	if rel == "" {
		return
	}
	hostPath := filepath.Join(rootfs, filepath.FromSlash(rel))
	if cur, err := os.Readlink(hostPath); err == nil && cur == expectedTarget {
		_ = os.Remove(hostPath)
	}
}
