package db

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/apt-local/apt-local/internal/deb"
)

const HostStatusPath = "/var/lib/dpkg/status"

// InstalledPackage represents a package recorded as installed in either host or user dpkg status.
type InstalledPackage struct {
	Meta   deb.PackageMeta
	Source string // "host" or "user"
	Files  []string
}

// ReadHostStatus parses the host's /var/lib/dpkg/status (or a custom path).
// Only packages whose Status indicates installed ("install ok installed") are returned.
func ReadHostStatus(path string) (map[string]InstalledPackage, error) {
	if path == "" {
		path = HostStatusPath
	}
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]InstalledPackage{}, nil
		}
		return nil, fmt.Errorf("open host dpkg status %s: %w", path, err)
	}
	defer f.Close()

	return parseStatusStream(f, "host", true)
}

// Store manages the user environment's dpkg-compatible state under <env>/db.
type Store struct {
	DBDir   string
	InfoDir string
}

func NewStore(dbDir string) *Store {
	return &Store{
		DBDir:   dbDir,
		InfoDir: filepath.Join(dbDir, "info"),
	}
}

func (s *Store) StatusPath() string {
	return filepath.Join(s.DBDir, "status")
}

// ListInstalled reads all installed packages from the user environment's db/status.
func (s *Store) ListInstalled() (map[string]InstalledPackage, error) {
	return s.readStatus(true)
}

// ListAll reads all package entries (including unpacked/half-configured) from db/status.
func (s *Store) ListAll() (map[string]InstalledPackage, error) {
	return s.readStatus(false)
}

func (s *Store) readStatus(installedOnly bool) (map[string]InstalledPackage, error) {
	f, err := os.Open(s.StatusPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]InstalledPackage{}, nil
		}
		return nil, fmt.Errorf("open user status: %w", err)
	}
	defer f.Close()

	return parseStatusStream(f, "user", installedOnly)
}

func parseStatusStream(f *os.File, source string, installedOnly bool) (map[string]InstalledPackage, error) {
	stanzas, err := deb.ParseStanzas(f)
	if err != nil {
		return nil, fmt.Errorf("parse %s status: %w", source, err)
	}

	pkgs := make(map[string]InstalledPackage, len(stanzas))
	for _, st := range stanzas {
		meta, err := deb.MetaFromStanza(st)
		if err != nil {
			return nil, err
		}
		if meta.Package == "" {
			continue
		}
		if installedOnly && !isInstalledStatus(meta.Status) {
			continue
		}
		pkgs[meta.Package] = InstalledPackage{
			Meta:   meta,
			Source: source,
		}
	}
	return pkgs, nil
}

func isInstalledStatus(status string) bool {
	if status == "" {
		return false
	}
	fields := strings.Fields(status)
	return len(fields) >= 3 && fields[2] == "installed"
}

// RecordInstall writes package metadata with "install ok installed" status into db/.
func (s *Store) RecordInstall(ctrl deb.ControlArchive, files []string) error {
	return s.RecordInstallWithStatus(ctrl, files, "install ok installed")
}

// RecordInstallWithStatus writes package metadata, file list, conffiles, and maintainer scripts into db/.
func (s *Store) RecordInstallWithStatus(ctrl deb.ControlArchive, files []string, statusValue string) error {
	if err := os.MkdirAll(s.InfoDir, 0o755); err != nil {
		return fmt.Errorf("create info dir: %w", err)
	}

	pkgs, err := s.ListAll()
	if err != nil {
		return err
	}

	st := ctrl.Meta.Raw
	if st.Fields == nil {
		st.Fields = make(map[string]string)
	}
	if _, ok := st.Fields["status"]; !ok {
		st.Order = append(st.Order, "status")
	}
	st.Fields["status"] = statusValue
	ctrl.Meta.Status = statusValue
	ctrl.Meta.Raw = st

	pkgs[ctrl.Meta.Package] = InstalledPackage{
		Meta:   ctrl.Meta,
		Source: "user",
		Files:  files,
	}

	if err := s.writeStatus(pkgs); err != nil {
		return err
	}

	pkgName := ctrl.Meta.Package
	listContent := strings.Join(files, "\n")
	if listContent != "" {
		listContent += "\n"
	}
	if err := os.WriteFile(filepath.Join(s.InfoDir, pkgName+".list"), []byte(listContent), 0o644); err != nil {
		return fmt.Errorf("write %s.list: %w", pkgName, err)
	}

	if len(ctrl.Conffiles) > 0 {
		confContent := strings.Join(ctrl.Conffiles, "\n") + "\n"
		if err := os.WriteFile(filepath.Join(s.InfoDir, pkgName+".conffiles"), []byte(confContent), 0o644); err != nil {
			return fmt.Errorf("write %s.conffiles: %w", pkgName, err)
		}
	}

	for name, data := range ctrl.Scripts {
		mode := os.FileMode(0o644)
		switch name {
		case "preinst", "postinst", "prerm", "postrm":
			mode = 0o755
		}
		if err := os.WriteFile(filepath.Join(s.InfoDir, pkgName+"."+name), data, mode); err != nil {
			return fmt.Errorf("write %s.%s: %w", pkgName, name, err)
		}
	}

	return nil
}

// SetPackageStatus updates the Status field of an existing package in db/status.
func (s *Store) SetPackageStatus(pkgName, statusValue string) error {
	pkgs, err := s.ListAll()
	if err != nil {
		return err
	}
	pkg, ok := pkgs[pkgName]
	if !ok {
		return fmt.Errorf("package %q not found in db/status", pkgName)
	}
	if pkg.Meta.Raw.Fields == nil {
		pkg.Meta.Raw.Fields = make(map[string]string)
	}
	if _, exists := pkg.Meta.Raw.Fields["status"]; !exists {
		pkg.Meta.Raw.Order = append(pkg.Meta.Raw.Order, "status")
	}
	pkg.Meta.Raw.Fields["status"] = statusValue
	pkg.Meta.Status = statusValue
	pkgs[pkgName] = pkg
	return s.writeStatus(pkgs)
}

// ReadFilesList returns the tracked file paths installed by pkgName in this user env.
func (s *Store) ReadFilesList(pkgName string) ([]string, error) {
	return s.readLineList(pkgName + ".list")
}

// ReadConffiles returns the declared conffile paths for pkgName.
func (s *Store) ReadConffiles(pkgName string) ([]string, error) {
	return s.readLineList(pkgName + ".conffiles")
}

func (s *Store) readLineList(filename string) ([]string, error) {
	data, err := os.ReadFile(filepath.Join(s.InfoDir, filename))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read %s: %w", filename, err)
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out, nil
}

// RecordRemove updates pkgName state upon package removal.
// If keepConfigFiles is true (e.g. conffiles remain), status becomes "deinstall ok config-files".
func (s *Store) RecordRemove(pkgName string, keepConfigFiles bool) error {
	pkgs, err := s.ListAll()
	if err != nil {
		return err
	}
	if keepConfigFiles {
		if pkg, ok := pkgs[pkgName]; ok {
			if pkg.Meta.Raw.Fields == nil {
				pkg.Meta.Raw.Fields = make(map[string]string)
			}
			pkg.Meta.Raw.Fields["status"] = "deinstall ok config-files"
			pkg.Meta.Status = "deinstall ok config-files"
			pkgs[pkgName] = pkg
		}
	} else {
		delete(pkgs, pkgName)
	}
	if err := s.writeStatus(pkgs); err != nil {
		return err
	}
	if !keepConfigFiles {
		cleanPkgInfoFiles(s.InfoDir, pkgName)
	}
	_ = s.SetAutoInstalled(pkgName, false)
	return nil
}

// RecordPurge completely removes pkgName from db/status and deletes all db/info metadata.
func (s *Store) RecordPurge(pkgName string) error {
	pkgs, err := s.ListAll()
	if err != nil {
		return err
	}
	delete(pkgs, pkgName)
	if err := s.writeStatus(pkgs); err != nil {
		return err
	}
	cleanPkgInfoFiles(s.InfoDir, pkgName)
	_ = s.SetAutoInstalled(pkgName, false)
	return nil
}

func cleanPkgInfoFiles(infoDir, pkgName string) {
	matches, _ := filepath.Glob(filepath.Join(infoDir, pkgName+".*"))
	for _, m := range matches {
		_ = os.Remove(m)
	}
}

func (s *Store) AutoInstalledPath() string {
	return filepath.Join(s.DBDir, "auto-installed")
}

// LoadAutoInstalled returns the set of dependency packages marked as auto-installed.
func (s *Store) LoadAutoInstalled() (map[string]bool, error) {
	data, err := os.ReadFile(s.AutoInstalledPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]bool{}, nil
		}
		return nil, err
	}
	out := make(map[string]bool)
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			out[line] = true
		}
	}
	return out, nil
}

// SetAutoInstalled marks or unmarks pkgName as auto-installed.
func (s *Store) SetAutoInstalled(pkgName string, auto bool) error {
	if err := os.MkdirAll(s.DBDir, 0o755); err != nil {
		return err
	}
	set, err := s.LoadAutoInstalled()
	if err != nil {
		return err
	}
	if auto {
		set[pkgName] = true
	} else {
		delete(set, pkgName)
	}
	names := make([]string, 0, len(set))
	for k := range set {
		names = append(names, k)
	}
	sort.Strings(names)
	content := strings.Join(names, "\n")
	if content != "" {
		content += "\n"
	}
	return os.WriteFile(s.AutoInstalledPath(), []byte(content), 0o644)
}

// FindReverseDeps returns sorted names of installed packages in pkgs that depend on targetPkg.
func FindReverseDeps(pkgs map[string]InstalledPackage, targetPkg string) []string {
	var rdeps []string
	for name, pkg := range pkgs {
		if name == targetPkg {
			continue
		}
		if dependsOn(pkg.Meta, targetPkg) {
			rdeps = append(rdeps, name)
		}
	}
	sort.Strings(rdeps)
	return rdeps
}

// FindOrphanedAuto returns sorted names of auto-installed packages no longer reachable
// from any manually-installed package.
func FindOrphanedAuto(pkgs map[string]InstalledPackage, autoSet map[string]bool) []string {
	reachable := make(map[string]bool)
	var queue []string
	for name := range pkgs {
		if !autoSet[name] {
			reachable[name] = true
			queue = append(queue, name)
		}
	}

	// Build virtual provides map across installed packages.
	providers := make(map[string][]string)
	for name, pkg := range pkgs {
		for _, cl := range pkg.Meta.Provides {
			for _, p := range cl {
				providers[p.Name] = append(providers[p.Name], name)
			}
		}
	}

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		pkg, ok := pkgs[cur]
		if !ok {
			continue
		}
		allClauses := append(append([]deb.DepClause(nil), pkg.Meta.PreDepends...), pkg.Meta.Depends...)
		for _, cl := range allClauses {
			for _, alt := range cl {
				if _, installed := pkgs[alt.Name]; installed && !reachable[alt.Name] {
					reachable[alt.Name] = true
					queue = append(queue, alt.Name)
				}
				for _, prov := range providers[alt.Name] {
					if !reachable[prov] {
						reachable[prov] = true
						queue = append(queue, prov)
					}
				}
			}
		}
	}

	var orphans []string
	for name := range pkgs {
		if autoSet[name] && !reachable[name] {
			orphans = append(orphans, name)
		}
	}
	sort.Strings(orphans)
	return orphans
}

func dependsOn(meta deb.PackageMeta, target string) bool {
	for _, cl := range append(append([]deb.DepClause(nil), meta.PreDepends...), meta.Depends...) {
		for _, alt := range cl {
			if alt.Name == target {
				return true
			}
		}
	}
	return false
}

func (s *Store) writeStatus(pkgs map[string]InstalledPackage) error {
	names := make([]string, 0, len(pkgs))
	for name := range pkgs {
		names = append(names, name)
	}
	sort.Strings(names)

	var buf bytes.Buffer
	for i, name := range names {
		if i > 0 {
			buf.WriteByte('\n')
		}
		buf.WriteString(formatStanza(pkgs[name].Meta.Raw))
	}

	tmp := s.StatusPath() + ".tmp"
	if err := os.WriteFile(tmp, buf.Bytes(), 0o644); err != nil {
		return fmt.Errorf("write status tmp: %w", err)
	}
	if err := os.Rename(tmp, s.StatusPath()); err != nil {
		return fmt.Errorf("replace status: %w", err)
	}
	return nil
}

func formatStanza(st deb.Stanza) string {
	var buf bytes.Buffer
	written := make(map[string]bool, len(st.Fields))
	writeField := func(k, v string) {
		titleKey := canonicalHeader(k)
		lines := strings.Split(v, "\n")
		buf.WriteString(titleKey)
		buf.WriteString(": ")
		buf.WriteString(lines[0])
		buf.WriteByte('\n')
		for _, cont := range lines[1:] {
			if cont == "" {
				buf.WriteString(" .\n")
			} else {
				buf.WriteString(" ")
				buf.WriteString(cont)
				buf.WriteByte('\n')
			}
		}
	}

	for _, k := range st.Order {
		if v, ok := st.Fields[k]; ok {
			writeField(k, v)
			written[k] = true
		}
	}
	var extra []string
	for k := range st.Fields {
		if !written[k] {
			extra = append(extra, k)
		}
	}
	sort.Strings(extra)
	for _, k := range extra {
		writeField(k, st.Fields[k])
	}
	return buf.String()
}

func canonicalHeader(lower string) string {
	parts := strings.Split(lower, "-")
	for i, p := range parts {
		if len(p) > 0 {
			parts[i] = strings.ToUpper(p[:1]) + p[1:]
		}
	}
	return strings.Join(parts, "-")
}

// Snapshot captures an air-gapped target machine's installed package baseline and GLIBC version
// so an online machine can calculate exact delta dependency bundles.
type Snapshot struct {
	Version    int       `json:"version"`
	Arch       string    `json:"arch"`
	HostGlibc  string    `json:"host_glibc,omitempty"`
	ExportedAt time.Time `json:"exported_at"`
	StatusRaw  string    `json:"status_raw"`
}

// ExportSnapshot serializes host + user dpkg status into a portable snapshot file.
func ExportSnapshot(hostStatusPath string, userStore *Store, hostGlibc string) (Snapshot, error) {
	var combined bytes.Buffer
	if hostBytes, err := os.ReadFile(hostStatusPath); err == nil {
		combined.Write(hostBytes)
	}
	if userStore != nil {
		if userBytes, err := os.ReadFile(userStore.StatusPath()); err == nil && len(userBytes) > 0 {
			if combined.Len() > 0 && !bytes.HasSuffix(combined.Bytes(), []byte("\n\n")) {
				combined.WriteByte('\n')
			}
			combined.Write(userBytes)
		}
	}
	return Snapshot{
		Version:    1,
		Arch:       "amd64",
		HostGlibc:  hostGlibc,
		ExportedAt: time.Now().UTC(),
		StatusRaw:  combined.String(),
	}, nil
}

// WriteSnapshot writes a Snapshot to disk as formatted JSON.
func WriteSnapshot(path string, snap Snapshot) error {
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal snapshot: %w", err)
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
		return fmt.Errorf("write snapshot %s: %w", path, err)
	}
	return nil
}

// LoadSnapshot parses a Snapshot file and returns its installed package map.
func LoadSnapshot(path string) (Snapshot, map[string]InstalledPackage, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Snapshot{}, nil, fmt.Errorf("read snapshot %s: %w", path, err)
	}
	var snap Snapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return Snapshot{}, nil, fmt.Errorf("parse snapshot %s: %w", path, err)
	}
	stanzas, err := deb.ParseStanzas(strings.NewReader(snap.StatusRaw))
	if err != nil {
		return Snapshot{}, nil, fmt.Errorf("parse snapshot status: %w", err)
	}
	pkgs := make(map[string]InstalledPackage, len(stanzas))
	for _, st := range stanzas {
		meta, err := deb.MetaFromStanza(st)
		if err != nil {
			return Snapshot{}, nil, err
		}
		if meta.Package == "" || !isInstalledStatus(meta.Status) {
			continue
		}
		pkgs[meta.Package] = InstalledPackage{Meta: meta, Source: "host"}
	}
	return snap, pkgs, nil
}
