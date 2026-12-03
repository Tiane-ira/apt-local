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

	"github.com/apt-local/apt-local/internal/config"
	"github.com/apt-local/apt-local/internal/db"
	"github.com/apt-local/apt-local/internal/deb"
	"github.com/apt-local/apt-local/internal/repo"
	"github.com/apt-local/apt-local/internal/solver"
)

const FormatVersion = 1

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
	Mode             string           `json:"mode"`
	Distro           string           `json:"distro,omitempty"`
	Arch             string           `json:"arch"`
	AgainstHostGlibc string           `json:"against_host_glibc,omitempty"`
	Roots            []string         `json:"roots"`
	Packages         []BundledPackage `json:"packages"`
}

// PackOptions configures online dependency resolution and offline bundle creation.
type PackOptions struct {
	Mode         string
	Distro       string
	Roots        []string
	Sources      []repo.Source
	ClientOpts   repo.ClientOptions
	SnapshotPath string
	CacheDir     string
	OutputPath   string
	Workers      int
}

// Pack resolves dependencies against APT repositories (and optional host snapshot),
// downloads all required .deb files, and writes a zstd-compressed offline bundle.
func Pack(ctx context.Context, opts PackOptions) (Manifest, error) {
	if opts.Mode == "" {
		opts.Mode = config.ModeHostAware
	}
	if err := config.ValidateMode(opts.Mode); err != nil {
		return Manifest{}, err
	}
	if len(opts.Sources) == 0 {
		if opts.Distro == "" {
			return Manifest{}, fmt.Errorf("either sources or distro preset must be specified")
		}
		srcs, err := repo.PresetSources(opts.Distro)
		if err != nil {
			return Manifest{}, err
		}
		opts.Sources = srcs
	}

	var hostPkgs map[string]db.InstalledPackage
	var hostGlibc string
	if opts.Mode == config.ModeHostAware && opts.SnapshotPath != "" {
		snap, pkgs, err := db.LoadSnapshot(opts.SnapshotPath)
		if err != nil {
			return Manifest{}, err
		}
		hostPkgs = pkgs
		hostGlibc = snap.HostGlibc
	}

	client, err := repo.NewClient(opts.ClientOpts)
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

	entryByKey := make(map[string]repo.IndexEntry, len(allEntries))
	pool := make([]solver.Candidate, 0, len(allEntries))
	essentialRoots := make(map[string]bool)

	for _, e := range allEntries {
		key := e.Meta.Package + "=" + e.Meta.Version
		entryByKey[key] = e
		pool = append(pool, solver.Candidate{
			Meta: e.Meta,
		})
		if opts.Mode == config.ModeIsolated && (e.Meta.Essential || e.Meta.Package == "dpkg" || e.Meta.Package == "libc6" || e.Meta.Package == "bash") {
			essentialRoots[e.Meta.Package] = true
		}
	}

	roots := append([]string(nil), opts.Roots...)
	if opts.Mode == config.ModeIsolated {
		var ess []string
		for name := range essentialRoots {
			ess = append(ess, name)
		}
		sort.Strings(ess)
		roots = append(ess, roots...)
	}

	plan := solver.Resolve(roots, solver.Options{
		TargetArch: "amd64",
		HostGlibc:  hostGlibc,
		HostPkgs:   hostPkgs,
		Pool:       pool,
	})
	if !plan.OK() {
		var msgs []string
		for _, m := range plan.Missing {
			msgs = append(msgs, "missing: "+m.String())
		}
		for _, c := range plan.Conflicts {
			msgs = append(msgs, "conflict: "+c.Reason)
		}
		return Manifest{}, fmt.Errorf("cannot resolve bundle dependencies:\n  %s", strings.Join(msgs, "\n  "))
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
		Mode:             opts.Mode,
		Distro:           opts.Distro,
		Arch:             "amd64",
		AgainstHostGlibc: hostGlibc,
		Roots:            opts.Roots,
	}

	// Verify GLIBC ELF compatibility of downloaded .debs in host-aware mode and build manifest.
	debPaths := make(map[string]string, len(toDownload))
	for _, e := range toDownload {
		key := e.Meta.Package + "=" + e.Meta.Version
		localPath := downloaded[key]
		if hostGlibc != "" {
			if inspected, iErr := deb.InspectFile(localPath); iErr == nil && inspected.MaxGlibc != "" {
				if deb.CompareGlibcTags(inspected.MaxGlibc, hostGlibc) > 0 {
					return Manifest{}, fmt.Errorf("package %s requires %s > host %s (re-run with --mode isolated)",
						e.Meta.Package, inspected.MaxGlibc, hostGlibc)
				}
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
