package bundle

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"

	runtimeconfig "github.com/apt-local/apt-local/config"
	"github.com/apt-local/apt-local/internal/config"
	"github.com/apt-local/apt-local/internal/db"
	"github.com/apt-local/apt-local/internal/deb"
	"github.com/apt-local/apt-local/internal/repo"
	"github.com/apt-local/apt-local/internal/solver"
)

const (
	FormatVersion    = 1
	KindRuntime      = "runtime"
	KindRuntimeDelta = "runtime-delta"
)

// BundledPackage describes a single .deb archive stored inside an offline bundle.
type BundledPackage struct {
	Package      string `json:"package"`
	Version      string `json:"version"`
	Architecture string `json:"architecture"`
	PoolFile     string `json:"pool_file"`
	SHA256       string `json:"sha256"`
	Size         int64  `json:"size"`
	Essential    bool   `json:"essential,omitempty"`
}

// Manifest is stored as manifest.json inside a .bundle.tar.zst file.
type Manifest struct {
	FormatVersion    int              `json:"format_version"`
	CreatedAt        time.Time        `json:"created_at"`
	Kind             string           `json:"kind,omitempty"`
	Mode             string           `json:"mode"`
	Distro           string           `json:"distro,omitempty"`
	Arch             string           `json:"arch"`
	ProvidedGlibc    string           `json:"provided_glibc,omitempty"`
	AgainstHostGlibc string           `json:"against_host_glibc,omitempty"`
	ExposeShims      []string         `json:"expose_shims,omitempty"`
	Roots            []string         `json:"roots"`
	Packages         []BundledPackage `json:"packages"`
}

// PackOptions configures online dependency resolution and runtime archive creation.
type PackOptions struct {
	Kind              string // "runtime" (default) or "runtime-delta"
	Distro            string
	Mirror            string
	IncludeUniverse   bool
	Roots             []string
	Sources           []repo.Source
	CompatSources     []repo.Source // Optional compat repository override for missing default packages (e.g. jammy for noble).
	ClientOpts        repo.ClientOptions
	DefaultConfigPath string   // Optional override path for config/runtime-default.list (--base-config)
	DeltaConfigPath   string   // Optional override path for config/runtime-delta.list (--delta-config)
	BaseRuntimePaths  []string // Existing .runtime.tar.zst / .runtime-delta.tar.zst baselines for runtime-delta
	ExposeShims       []string // Optional CLI command names recommended to expose as shims
	LockedPkgs        map[string]bool
	CacheDir          string
	OutputPath        string
	Workers           int
	Logf              func(format string, args ...any)
}

// RuntimeBaseline represents the combined package inventory reconstructed from
// one base .runtime.tar.zst and optional sequential .runtime-delta.tar.zst patches.
type RuntimeBaseline struct {
	Distro        string
	Arch          string
	ProvidedGlibc string
	Packages      map[string]db.InstalledPackage
}

// DefaultLockedRuntimeCorePackages returns the core runtime packages whose versions
// must remain locked during incremental runtime-delta packing and importing.
func DefaultLockedRuntimeCorePackages() map[string]bool {
	core := []string{
		"libc6",
		"libc-bin",
		"libgcc-s1",
		"libstdc++6",
		"base-files",
		"base-passwd",
		"dpkg",
		"bash",
		"dash",
		"perl-base",
	}
	out := make(map[string]bool, len(core))
	for _, p := range core {
		out[p] = true
	}
	return out
}

// LoadRuntimeBaseline reconstructs installed package metadata (including Provides)
// directly from existing .runtime.tar.zst / .runtime-delta.tar.zst archives by streaming
// only control.tar.* from each bundled .deb without extracting payloads to disk.
func LoadRuntimeBaseline(archivePaths ...string) (RuntimeBaseline, error) {
	if len(archivePaths) == 0 {
		return RuntimeBaseline{}, fmt.Errorf("at least one runtime archive path is required")
	}
	res := RuntimeBaseline{
		Packages: make(map[string]db.InstalledPackage),
	}
	for _, archivePath := range archivePaths {
		m, pkgs, err := readRuntimeArchiveBaseline(archivePath)
		if err != nil {
			return RuntimeBaseline{}, err
		}
		if res.Distro == "" {
			res.Distro = m.Distro
		} else if m.Distro != "" && res.Distro != m.Distro {
			return RuntimeBaseline{}, fmt.Errorf("runtime archive %s has distro %q, expected %q", archivePath, m.Distro, res.Distro)
		}
		if res.Arch == "" {
			res.Arch = m.Arch
		} else if m.Arch != "" && res.Arch != m.Arch {
			return RuntimeBaseline{}, fmt.Errorf("runtime archive %s has arch %q, expected %q", archivePath, m.Arch, res.Arch)
		}
		glibcTag := m.ProvidedGlibc
		if glibcTag == "" {
			glibcTag = m.AgainstHostGlibc
		}
		if glibcTag != "" && (res.ProvidedGlibc == "" || deb.CompareGlibcTags(glibcTag, res.ProvidedGlibc) > 0) {
			res.ProvidedGlibc = glibcTag
		}
		for name, inst := range pkgs {
			res.Packages[name] = inst
		}
	}
	return res, nil
}

func readRuntimeArchiveBaseline(archivePath string) (Manifest, map[string]db.InstalledPackage, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return Manifest{}, nil, fmt.Errorf("open runtime archive %s: %w", archivePath, err)
	}
	defer f.Close()

	zr, err := zstd.NewReader(f)
	if err != nil {
		return Manifest{}, nil, fmt.Errorf("open zstd runtime archive %s: %w", archivePath, err)
	}
	defer zr.Close()

	tr := tar.NewReader(zr)
	var manifest *Manifest
	pkgs := make(map[string]db.InstalledPackage)

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Manifest{}, nil, fmt.Errorf("read runtime archive %s: %w", archivePath, err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		clean := strings.TrimPrefix(path.Clean("/"+hdr.Name), "/")
		if clean == "manifest.json" {
			var m Manifest
			if err := json.NewDecoder(tr).Decode(&m); err != nil {
				return Manifest{}, nil, fmt.Errorf("decode manifest.json in %s: %w", archivePath, err)
			}
			manifest = &m
			continue
		}
		if strings.HasSuffix(clean, ".deb") {
			parsed, err := deb.InspectControlReader(tr)
			if err != nil {
				return Manifest{}, nil, fmt.Errorf("inspect %s in %s: %w", clean, archivePath, err)
			}
			if parsed.Control.Meta.Package != "" {
				pkgs[parsed.Control.Meta.Package] = db.InstalledPackage{
					Meta:   parsed.Control.Meta,
					Source: "host",
				}
			}
		}
	}

	if manifest == nil {
		return Manifest{}, nil, fmt.Errorf("manifest.json missing from %s", archivePath)
	}
	if manifest.Kind != KindRuntime && manifest.Kind != KindRuntimeDelta {
		return Manifest{}, nil, fmt.Errorf("archive %s has kind %q (expected %q or %q)", archivePath, manifest.Kind, KindRuntime, KindRuntimeDelta)
	}
	return *manifest, pkgs, nil
}

func normalizeExposeShims(cmds []string) []string {
	if len(cmds) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(cmds))
	var out []string
	for _, raw := range cmds {
		for _, part := range strings.Split(raw, ",") {
			name := filepath.Base(strings.TrimSpace(part))
			if name == "" || name == "." || name == "apt-local" || seen[name] {
				continue
			}
			seen[name] = true
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func logPack(opts PackOptions, format string, args ...any) {
	if opts.Logf != nil {
		opts.Logf(format, args...)
	}
}

// Pack resolves dependencies against APT repositories, downloads all required .deb files,
// and writes a zstd-compressed runtime or runtime-delta archive.
func Pack(ctx context.Context, opts PackOptions) (Manifest, error) {
	if opts.Kind == "" {
		opts.Kind = KindRuntime
	}
	if opts.Kind != KindRuntime && opts.Kind != KindRuntimeDelta {
		return Manifest{}, fmt.Errorf("unsupported archive kind %q (expected %q or %q)", opts.Kind, KindRuntime, KindRuntimeDelta)
	}

	var hostPkgs map[string]db.InstalledPackage
	var hostGlibc string

	defCfg, deltaCfg, defSrc, deltaSrc, err := loadDefaultAndDeltaConfigs(opts.DefaultConfigPath, opts.DeltaConfigPath)
	if err != nil {
		return Manifest{}, err
	}
	logPack(opts, "[runtime-config] default=%s (%d entries), delta=%s (%d entries)",
		defSrc, len(defCfg.Entries), deltaSrc, len(deltaCfg.Entries))

	if len(deltaCfg.ExposeShims) > 0 {
		opts.ExposeShims = append(append([]string(nil), opts.ExposeShims...), deltaCfg.ExposeShims...)
	}
	if opts.Kind == KindRuntime && len(defCfg.ExposeShims) > 0 {
		opts.ExposeShims = append(append([]string(nil), opts.ExposeShims...), defCfg.ExposeShims...)
	}

	if opts.Kind == KindRuntimeDelta {
		if len(opts.Roots) == 0 && !deltaCfg.HasPackageEntries() {
			return Manifest{}, fmt.Errorf("runtime-delta requires at least one package in %s or CLI arguments", DeltaRuntimeConfigRelPath)
		}
		if len(opts.BaseRuntimePaths) > 0 {
			baseline, err := LoadRuntimeBaseline(opts.BaseRuntimePaths...)
			if err != nil {
				return Manifest{}, err
			}
			if opts.Distro == "" {
				opts.Distro = baseline.Distro
			} else if baseline.Distro != "" && opts.Distro != baseline.Distro {
				return Manifest{}, fmt.Errorf("distro %q does not match base runtime distro %q", opts.Distro, baseline.Distro)
			}
			hostPkgs = baseline.Packages
			hostGlibc = baseline.ProvidedGlibc
			logPack(opts, "[runtime-delta] loaded baseline (%d packages, distro=%s, provides=%s) from %d archive(s)",
				len(hostPkgs), baseline.Distro, hostGlibc, len(opts.BaseRuntimePaths))
		}
	}

	usedPresetSources := false
	hasExtraRoots := len(opts.Roots) > 0 || deltaCfg.HasPackageEntries()
	if len(opts.Sources) == 0 {
		if opts.Distro == "" {
			return Manifest{}, fmt.Errorf("either sources or distro preset must be specified")
		}
		srcs, err := presetSourcesForPack(opts.Distro, opts.Mirror, opts.IncludeUniverse || hasExtraRoots)
		if err != nil {
			return Manifest{}, err
		}
		opts.Sources = srcs
		usedPresetSources = true
	}

	clientOpts := opts.ClientOpts
	if clientOpts.Logf == nil {
		clientOpts.Logf = opts.Logf
	}
	client, err := repo.NewClient(clientOpts)
	if err != nil {
		return Manifest{}, err
	}

	var allEntries []repo.IndexEntry
	for _, src := range opts.Sources {
		entries, err := client.FetchSourceIndexes(ctx, src)
		if err != nil {
			return Manifest{}, err
		}
		allEntries = append(allEntries, entries...)
	}

	entryByKey, availablePkgs, pool := indexPoolEntries(allEntries)

	var roots []string
	switch opts.Kind {
	case KindRuntime:
		defRoots := defCfg.SelectPackages(availablePkgs, false)
		logPack(opts, "[runtime] selected %d default runtime root packages", len(defRoots))
		deltaRoots := deltaCfg.SelectPackages(availablePkgs, true)
		if len(deltaRoots) > 0 {
			logPack(opts, "[runtime] merging %d incremental runtime root packages into full runtime", len(deltaRoots))
		}
		roots = mergeUniqueStrings(defRoots, deltaRoots, opts.Roots)
		if len(roots) == 0 {
			return Manifest{}, fmt.Errorf("runtime requires at least one package in %s, %s, or CLI arguments", DefaultRuntimeConfigRelPath, DeltaRuntimeConfigRelPath)
		}
	case KindRuntimeDelta:
		if len(opts.BaseRuntimePaths) == 0 {
			defaultRoots := defCfg.SelectPackages(availablePkgs, false)
			logPack(opts, "[runtime-delta] resolving default config baseline (%d root packages)...", len(defaultRoots))
			basePlan := solver.Resolve(defaultRoots, solver.Options{
				TargetArch: "amd64",
				Pool:       pool,
			})
			if !basePlan.OK() {
				return Manifest{}, fmt.Errorf("cannot resolve default runtime baseline:\n  %s", strings.Join(formatPlanErrors(basePlan), "\n  "))
			}
			compatOrder, _, err := resolveCompatFallback(
				ctx, client, opts, hasExtraRoots, usedPresetSources,
				defCfg.MissingEntries(availablePkgs), basePlan.InstallOrder, nil,
			)
			if err != nil {
				return Manifest{}, err
			}
			if len(compatOrder) > 0 {
				basePlan.InstallOrder = append(basePlan.InstallOrder, compatOrder...)
			}
			hostPkgs = installedMapFromCandidates(basePlan.InstallOrder)
			if libcPkg, ok := hostPkgs["libc6"]; ok {
				hostGlibc = glibcTagFromPackageVersion(libcPkg.Meta.Version)
			}
			logPack(opts, "[runtime-delta] built baseline from default config (%d packages, distro=%s, provides=%s)",
				len(hostPkgs), opts.Distro, hostGlibc)
		}

		deltaRoots := deltaCfg.SelectPackages(availablePkgs, true)
		roots = mergeUniqueStrings(deltaRoots, opts.Roots)
	}

	solverOpts := solver.Options{
		TargetArch: "amd64",
		HostGlibc:  hostGlibc,
		HostPkgs:   hostPkgs,
		Pool:       pool,
	}
	if opts.Kind == KindRuntimeDelta {
		locked := opts.LockedPkgs
		if locked == nil {
			locked = DefaultLockedRuntimeCorePackages()
		}
		solverOpts.LockedPkgs = locked
		solverOpts.SkipSameVersionRoots = true
		solverOpts.CheckHostConflicts = true
	}

	logPack(opts, "[solver] resolving dependencies for %d roots across %d package entries...", len(roots), len(pool))
	plan := solver.Resolve(roots, solverOpts)
	if !plan.OK() {
		msgs := formatPlanErrors(plan)
		if opts.Kind == KindRuntimeDelta && plan.NeedsFullRebuild() {
			return Manifest{}, fmt.Errorf("cannot build incremental runtime patch due to locked core package incompatibility:\n  %s\nPlease rebuild a full runtime instead:\n  apt-local runtime pack --distro %s %s",
				strings.Join(msgs, "\n  "), opts.Distro, strings.Join(roots, " "))
		}
		return Manifest{}, fmt.Errorf("cannot resolve runtime dependencies:\n  %s", strings.Join(msgs, "\n  "))
	}

	if opts.Kind == KindRuntime {
		compatOrder, compatRoots, err := resolveCompatFallback(
			ctx, client, opts, hasExtraRoots, usedPresetSources,
			defCfg.MissingEntries(availablePkgs), plan.InstallOrder, entryByKey,
		)
		if err != nil {
			return Manifest{}, err
		}
		if len(compatOrder) > 0 {
			plan.InstallOrder = append(plan.InstallOrder, compatOrder...)
			roots = mergeUniqueStrings(roots, compatRoots)
		}
	}

	if len(plan.InstallOrder) == 0 {
		if opts.Kind == KindRuntimeDelta {
			return Manifest{}, fmt.Errorf("all requested packages (%s) are already satisfied by the base runtime; nothing to pack",
				strings.Join(roots, ", "))
		}
		return Manifest{}, fmt.Errorf("resolved 0 packages for runtime archive")
	}
	logPack(opts, "[solver] resolved %d packages to download", len(plan.InstallOrder))

	manifestRoots := roots
	if opts.Kind == KindRuntimeDelta {
		selectedSet := make(map[string]bool, len(plan.InstallOrder))
		for _, cand := range plan.InstallOrder {
			selectedSet[cand.Meta.Package] = true
		}
		var packedRoots []string
		for _, r := range roots {
			if selectedSet[r] {
				packedRoots = append(packedRoots, r)
			}
		}
		manifestRoots = packedRoots
	}

	toDownload := make([]repo.IndexEntry, 0, len(plan.InstallOrder))
	for _, cand := range plan.InstallOrder {
		key := cand.Meta.Package + "=" + cand.Meta.Version
		e, ok := entryByKey[key]
		if !ok {
			return Manifest{}, fmt.Errorf("internal error: missing index entry for %s", key)
		}
		toDownload = append(toDownload, e)
	}

	downloaded, err := client.DownloadEntries(ctx, toDownload, opts.CacheDir, opts.Workers)
	if err != nil {
		return Manifest{}, err
	}

	manifest := Manifest{
		FormatVersion:    FormatVersion,
		CreatedAt:        time.Now().UTC(),
		Kind:             opts.Kind,
		Mode:             config.ModeIsolated,
		Distro:           opts.Distro,
		Arch:             "amd64",
		AgainstHostGlibc: hostGlibc,
		ExposeShims:      normalizeExposeShims(opts.ExposeShims),
		Roots:            manifestRoots,
	}

	// Verify GLIBC ELF compatibility of downloaded .debs and detect provided GLIBC.
	logPack(opts, "[bundle] inspecting %d packages and writing %s...", len(toDownload), opts.OutputPath)
	debPaths := make(map[string]string, len(toDownload))
	for _, e := range toDownload {
		key := e.Meta.Package + "=" + e.Meta.Version
		localPath := downloaded[key]
		if inspected, iErr := deb.InspectFile(localPath); iErr == nil {
			if hostGlibc != "" && inspected.MaxGlibc != "" && deb.CompareGlibcTags(inspected.MaxGlibc, hostGlibc) > 0 {
				return Manifest{}, fmt.Errorf("package %s requires %s > base runtime %s; rebuild a full runtime instead:\n  apt-local runtime pack --distro %s %s",
					e.Meta.Package, inspected.MaxGlibc, hostGlibc, opts.Distro, strings.Join(roots, " "))
			}
			if inspected.ProvidedGlibc != "" && deb.CompareGlibcTags(inspected.ProvidedGlibc, manifest.ProvidedGlibc) > 0 {
				manifest.ProvidedGlibc = inspected.ProvidedGlibc
			}
		}

		sum, size, err := fileSHA256AndSize(localPath)
		if err != nil {
			return Manifest{}, err
		}
		poolName := fmt.Sprintf("pool/%s_%s_%s.deb", e.Meta.Package, e.Meta.Version, e.Meta.Architecture)
		debPaths[poolName] = localPath
		manifest.Packages = append(manifest.Packages, BundledPackage{
			Package:      e.Meta.Package,
			Version:      e.Meta.Version,
			Architecture: e.Meta.Architecture,
			PoolFile:     poolName,
			SHA256:       sum,
			Size:         size,
			Essential:    e.Meta.Essential,
		})
	}

	if err := writeBundleArchive(opts.OutputPath, manifest, debPaths); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

func formatPlanErrors(plan solver.Plan) []string {
	var msgs []string
	for _, m := range plan.Missing {
		msgs = append(msgs, "missing: "+m.String())
	}
	for _, c := range plan.Conflicts {
		msgs = append(msgs, "conflict: "+c.Reason)
	}
	return msgs
}

func presetSourcesForPack(distro, mirror string, includeRestrictedMultiverse bool) ([]repo.Source, error) {
	srcs, err := repo.PresetSourcesWithOptions(distro, mirror, false)
	if err != nil {
		return nil, err
	}
	if !includeRestrictedMultiverse {
		for i := range srcs {
			var filtered []string
			for _, comp := range srcs[i].Components {
				if comp != "restricted" && comp != "multiverse" {
					filtered = append(filtered, comp)
				}
			}
			if len(filtered) > 0 {
				srcs[i].Components = filtered
			}
		}
	}
	return srcs, nil
}

func indexPoolEntries(entries []repo.IndexEntry) (map[string]repo.IndexEntry, map[string]bool, []solver.Candidate) {
	entryByKey := make(map[string]repo.IndexEntry, len(entries))
	availablePkgs := make(map[string]bool, len(entries))
	pool := make([]solver.Candidate, 0, len(entries))
	for _, e := range entries {
		key := e.Meta.Package + "=" + e.Meta.Version
		entryByKey[key] = e
		availablePkgs[e.Meta.Package] = true
		pool = append(pool, solver.Candidate{Meta: e.Meta})
	}
	return entryByKey, availablePkgs, pool
}

func installedMapFromCandidates(cands []solver.Candidate) map[string]db.InstalledPackage {
	pkgs := make(map[string]db.InstalledPackage, len(cands))
	for _, cand := range cands {
		pkgs[cand.Meta.Package] = db.InstalledPackage{
			Meta:   cand.Meta,
			Source: "host",
		}
	}
	return pkgs
}

// resolveCompatFallback supplements default packages missing from noble (such as libwebkit2gtk-4.0-37)
// from Ubuntu jammy compat sources using the resolved noble packages as the baseline.
func resolveCompatFallback(
	ctx context.Context,
	client *repo.Client,
	opts PackOptions,
	hasExtraRoots bool,
	usedPresetSources bool,
	missingChoices []PackageChoice,
	baseOrder []solver.Candidate,
	dstEntryByKey map[string]repo.IndexEntry,
) ([]solver.Candidate, []string, error) {
	if len(missingChoices) == 0 {
		return nil, nil, nil
	}

	var compatSources []repo.Source
	if len(opts.CompatSources) > 0 {
		compatSources = opts.CompatSources
	} else if usedPresetSources && strings.EqualFold(opts.Distro, "noble") {
		srcs, err := presetSourcesForPack("jammy", opts.Mirror, opts.IncludeUniverse || hasExtraRoots)
		if err != nil {
			return nil, nil, err
		}
		compatSources = srcs
	}
	if len(compatSources) == 0 {
		return nil, nil, nil
	}

	var compatEntries []repo.IndexEntry
	for _, src := range compatSources {
		entries, err := client.FetchSourceIndexes(ctx, src)
		if err != nil {
			return nil, nil, err
		}
		compatEntries = append(compatEntries, entries...)
	}

	compatEntryByKey, compatAvail, compatPool := indexPoolEntries(compatEntries)
	compatRoots := RuntimePackageList{Entries: missingChoices}.SelectPackages(compatAvail, false)
	if len(compatRoots) == 0 {
		return nil, nil, nil
	}

	logPack(opts, "[runtime-compat] resolving %d missing default package(s) from compat sources: %s",
		len(compatRoots), strings.Join(compatRoots, ", "))

	compatHostPkgs := installedMapFromCandidates(baseOrder)
	var compatHostGlibc string
	if libcPkg, ok := compatHostPkgs["libc6"]; ok {
		compatHostGlibc = glibcTagFromPackageVersion(libcPkg.Meta.Version)
	}

	compatPlan := solver.Resolve(compatRoots, solver.Options{
		TargetArch:         "amd64",
		HostGlibc:          compatHostGlibc,
		HostPkgs:           compatHostPkgs,
		Pool:               compatPool,
		LockedPkgs:         DefaultLockedRuntimeCorePackages(),
		CheckHostConflicts: true,
	})
	if !compatPlan.OK() {
		return nil, nil, fmt.Errorf("cannot resolve compat runtime dependencies (%s):\n  %s",
			strings.Join(compatRoots, ", "), strings.Join(formatPlanErrors(compatPlan), "\n  "))
	}

	var extra []solver.Candidate
	for _, cand := range compatPlan.InstallOrder {
		if _, exists := compatHostPkgs[cand.Meta.Package]; exists {
			continue
		}
		if dstEntryByKey != nil {
			key := cand.Meta.Package + "=" + cand.Meta.Version
			if e, ok := compatEntryByKey[key]; ok {
				dstEntryByKey[key] = e
			}
		}
		extra = append(extra, cand)
	}
	return extra, compatRoots, nil
}

func mergeUniqueStrings(lists ...[]string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, list := range lists {
		for _, item := range list {
			if item == "" || seen[item] {
				continue
			}
			seen[item] = true
			out = append(out, item)
		}
	}
	return out
}

func selectCommonRuntimeRoots(availablePkgs map[string]bool, dst map[string]bool) {
	cfg, err := ParseRuntimePackageList(runtimeconfig.DefaultRuntimeList)
	if err != nil {
		return
	}
	for _, pkgName := range cfg.SelectPackages(availablePkgs, false) {
		dst[pkgName] = true
	}
}

func writeBundleArchive(outPath string, manifest Manifest, debPaths map[string]string) error {
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil && filepath.Dir(outPath) != "." {
		return fmt.Errorf("create bundle output dir: %w", err)
	}

	tmp := outPath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return fmt.Errorf("create bundle %s: %w", tmp, err)
	}

	zw, err := zstd.NewWriter(f)
	if err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("create zstd writer: %w", err)
	}
	tw := tar.NewWriter(zw)

	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		_ = tw.Close()
		_ = zw.Close()
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	manifestBytes = append(manifestBytes, '\n')
	if err := writeTarBytes(tw, "manifest.json", manifestBytes); err != nil {
		_ = tw.Close()
		_ = zw.Close()
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}

	for _, pkg := range manifest.Packages {
		srcPath := debPaths[pkg.PoolFile]
		if err := writeTarFile(tw, pkg.PoolFile, srcPath, pkg.Size); err != nil {
			_ = tw.Close()
			_ = zw.Close()
			_ = f.Close()
			_ = os.Remove(tmp)
			return err
		}
	}

	if err := tw.Close(); err != nil {
		_ = zw.Close()
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := zw.Close(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, outPath)
}

func writeTarBytes(tw *tar.Writer, name string, data []byte) error {
	if err := tw.WriteHeader(&tar.Header{
		Name: name,
		Mode: 0o644,
		Size: int64(len(data)),
	}); err != nil {
		return err
	}
	_, err := tw.Write(data)
	return err
}

func writeTarFile(tw *tar.Writer, name, srcPath string, size int64) error {
	f, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := tw.WriteHeader(&tar.Header{
		Name: name,
		Mode: 0o644,
		Size: size,
	}); err != nil {
		return err
	}
	_, err = io.Copy(tw, f)
	return err
}

// Inspect reads only manifest.json from a .bundle.tar.zst archive without extracting .debs.
func Inspect(bundlePath string) (Manifest, error) {
	f, err := os.Open(bundlePath)
	if err != nil {
		return Manifest{}, fmt.Errorf("open bundle %s: %w", bundlePath, err)
	}
	defer f.Close()

	zr, err := zstd.NewReader(f)
	if err != nil {
		return Manifest{}, fmt.Errorf("open zstd bundle %s: %w", bundlePath, err)
	}
	defer zr.Close()

	tr := tar.NewReader(zr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Manifest{}, fmt.Errorf("read bundle tar: %w", err)
		}
		if path.Clean(hdr.Name) == "manifest.json" {
			var m Manifest
			if err := json.NewDecoder(tr).Decode(&m); err != nil {
				return Manifest{}, fmt.Errorf("decode manifest.json: %w", err)
			}
			return m, nil
		}
	}
	return Manifest{}, fmt.Errorf("manifest.json not found in %s", bundlePath)
}

// Extract unpacks a .bundle.tar.zst into destDir, verifying every .deb's SHA256 against manifest.json.
// Returns the Manifest and a list of extracted .deb file paths in topological order.
func Extract(bundlePath, destDir string) (Manifest, []string, error) {
	f, err := os.Open(bundlePath)
	if err != nil {
		return Manifest{}, nil, fmt.Errorf("open bundle %s: %w", bundlePath, err)
	}
	defer f.Close()

	zr, err := zstd.NewReader(f)
	if err != nil {
		return Manifest{}, nil, fmt.Errorf("open zstd bundle %s: %w", bundlePath, err)
	}
	defer zr.Close()

	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return Manifest{}, nil, err
	}
	if err := os.MkdirAll(absDest, 0o755); err != nil {
		return Manifest{}, nil, err
	}

	tr := tar.NewReader(zr)
	var manifest *Manifest
	extracted := make(map[string]string)

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Manifest{}, nil, fmt.Errorf("read bundle tar: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}

		clean := strings.TrimPrefix(path.Clean("/"+hdr.Name), "/")
		if clean == ".." || strings.HasPrefix(clean, "../") {
			return Manifest{}, nil, fmt.Errorf("unsafe bundle entry path %q", hdr.Name)
		}

		if clean == "manifest.json" {
			var buf bytes.Buffer
			if _, err := io.Copy(&buf, tr); err != nil {
				return Manifest{}, nil, err
			}
			var m Manifest
			if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
				return Manifest{}, nil, fmt.Errorf("decode manifest.json: %w", err)
			}
			manifest = &m
			continue
		}

		outPath := filepath.Join(absDest, filepath.FromSlash(clean))
		if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
			return Manifest{}, nil, err
		}
		outFile, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			return Manifest{}, nil, err
		}
		h := sha256.New()
		if _, err := io.Copy(io.MultiWriter(outFile, h), tr); err != nil {
			_ = outFile.Close()
			return Manifest{}, nil, err
		}
		if err := outFile.Close(); err != nil {
			return Manifest{}, nil, err
		}
		extracted[clean] = hex.EncodeToString(h.Sum(nil))
	}

	if manifest == nil {
		return Manifest{}, nil, fmt.Errorf("manifest.json missing from %s", bundlePath)
	}

	debPaths := make([]string, 0, len(manifest.Packages))
	for _, pkg := range manifest.Packages {
		gotSum, ok := extracted[pkg.PoolFile]
		if !ok {
			return Manifest{}, nil, fmt.Errorf("bundle missing payload %s", pkg.PoolFile)
		}
		if pkg.SHA256 != "" && gotSum != pkg.SHA256 {
			return Manifest{}, nil, fmt.Errorf("SHA256 mismatch for %s: got %s, want %s", pkg.PoolFile, gotSum, pkg.SHA256)
		}
		debPaths = append(debPaths, filepath.Join(absDest, filepath.FromSlash(pkg.PoolFile)))
	}

	return *manifest, debPaths, nil
}

func fileSHA256AndSize(p string) (string, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}
