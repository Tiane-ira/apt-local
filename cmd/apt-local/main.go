package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/apt-local/apt-local/internal/appimage"
	"github.com/apt-local/apt-local/internal/bundle"
	"github.com/apt-local/apt-local/internal/config"
	"github.com/apt-local/apt-local/internal/db"
	"github.com/apt-local/apt-local/internal/deb"
	"github.com/apt-local/apt-local/internal/desktop"
	"github.com/apt-local/apt-local/internal/maintainer"
	"github.com/apt-local/apt-local/internal/repo"
	aptruntime "github.com/apt-local/apt-local/internal/runtime"
	"github.com/apt-local/apt-local/internal/shim"
	"github.com/apt-local/apt-local/internal/solver"
)

var (
	version          = "0.1.0-dev"
	inspectHostGlibc = deb.InspectHostGlibc
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "__internal-probe-userns":
			os.Exit(0)
		case "__internal-exec":
			if err := aptruntime.RunInternalExec(); err != nil {
				fmt.Fprintf(os.Stderr, "apt-local internal-exec: %v\n", err)
				os.Exit(1)
			}
			os.Exit(0)
		case "__internal-secret-service":
			if err := aptruntime.RunInternalSecretService(); err != nil {
				fmt.Fprintf(os.Stderr, "apt-local internal-secret-service: %v\n", err)
				os.Exit(1)
			}
			os.Exit(0)
		case "__internal-host-bridge":
			if err := aptruntime.RunInternalHostBridge(); err != nil {
				fmt.Fprintf(os.Stderr, "apt-local internal-host-bridge: %v\n", err)
				os.Exit(1)
			}
			os.Exit(0)
		case "__internal-host-exec":
			code, err := aptruntime.RunInternalHostExec(context.Background(), os.Args[2:])
			if err != nil {
				fmt.Fprintf(os.Stderr, "apt-local host-exec: %v\n", err)
				os.Exit(1)
			}
			os.Exit(code)
		}
	}

	if shimmedCmd, ok := shim.ResolveArgv0(os.Args[0]); ok {
		code, err := executeCommand(context.Background(), false, "", false, shimmedCmd, os.Args[1:], true)
		if err != nil {
			fmt.Fprintf(os.Stderr, "apt-local shim (%s): %v\n", shimmedCmd, err)
			os.Exit(1)
		}
		os.Exit(code)
	}

	rootCmd := buildRootCmd()
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func buildRootCmd() *cobra.Command {
	var verbose bool
	rootCmd := &cobra.Command{
		Use:           "apt-local",
		Short:         "Rootless userspace DEB package manager for Debian/Ubuntu amd64",
		Version:       version,
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRun: func(cmd *cobra.Command, args []string) {
			if verbose {
				_ = os.Setenv("APT_LOCAL_DEBUG", "1")
			}
		},
	}
	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "enable verbose diagnostic logs (APT_LOCAL_DEBUG=1)")

	rootCmd.AddCommand(
		buildInstallCmd(),
		buildRemoveCmd(),
		buildPurgeCmd(),
		buildAutoremoveCmd(),
		buildListCmd(),
		buildInfoCmd(),
		buildFilesCmd(),
		buildRunCmd(),
		buildShellCmd(),
		buildRuntimeCmd(),
		buildDesktopCmd(),
		buildAutostartCmd(),
		buildDoctorCmd(),
	)
	configureCompletions(rootCmd)
	return rootCmd
}

type installOpts struct {
	ExplicitRuntime      bool
	AutoIsolate          bool
	ForceABI             bool
	SkipScripts          bool
	MarkRuntime          bool
	ExposeShims          []string
	ExposeManifestShims  bool
	RequireDelta         bool
	SkipSameVersionRoots bool
	PreferPoolOverUser   bool
	SolveAllPool         bool
	LockedPkgs           map[string]bool
}

func buildInstallCmd() *cobra.Command {
	var useRuntime, forceABI, skipScripts, autoIsolate, noAutoIsolate bool
	var appNameOverride string
	cmd := &cobra.Command{
		Use:   "install <deb-or-appimage-files...>",
		Short: "Install local .deb or .AppImage packages (auto-routing to shared runtime if host GLIBC is older)",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var debPaths, appImagePaths []string
			for _, p := range args {
				isAppImage, err := appimage.DetectFileKind(p)
				if err != nil {
					return err
				}
				if isAppImage {
					appImagePaths = append(appImagePaths, p)
				} else {
					debPaths = append(debPaths, p)
				}
			}
			if appNameOverride != "" && len(appImagePaths) != 1 {
				return fmt.Errorf("--name can only be used when installing a single AppImage")
			}

			mgr, layout, err := resolveEnvLayout(useRuntime)
			if err != nil {
				return err
			}
			useAutoIsolate := !useRuntime && !noAutoIsolate
			if cmd.Flags().Changed("auto-isolate") {
				useAutoIsolate = !useRuntime && autoIsolate && !noAutoIsolate
			}
			opts := installOpts{
				ExplicitRuntime: useRuntime,
				AutoIsolate:     useAutoIsolate,
				ForceABI:        forceABI,
				SkipScripts:     skipScripts,
			}
			if len(debPaths) > 0 {
				if err := installLocalDebs(cmd, mgr, layout, debPaths, nil, opts); err != nil {
					return err
				}
			}
			if len(appImagePaths) > 0 {
				if err := installLocalAppImages(cmd, mgr, layout, appImagePaths, appNameOverride, opts); err != nil {
					return err
				}
			}
			return nil
		},
	}
	cmd.Flags().BoolVarP(&useRuntime, "runtime", "r", false, "install directly into the shared high-version runtime environment")
	cmd.Flags().BoolVarP(&forceABI, "force-abi", "f", false, "bypass GLIBC host compatibility check")
	cmd.Flags().BoolVarP(&skipScripts, "skip-scripts", "s", false, "skip dpkg preinst/postinst maintainer scripts")
	cmd.Flags().BoolVarP(&autoIsolate, "auto-isolate", "i", true, "automatically route packages requiring newer GLIBC to the shared runtime")
	cmd.Flags().BoolVarP(&noAutoIsolate, "no-auto-isolate", "I", false, "disable automatic routing to shared runtime on GLIBC mismatch")
	cmd.Flags().StringVar(&appNameOverride, "name", "", "override package and command name when installing a single AppImage")
	return cmd
}

func validateRuntimeImportManifest(archivePath string, manifest bundle.Manifest, existingLayout config.EnvLayout, hasRuntime, forceABI bool) error {
	if manifest.FormatVersion != bundle.FormatVersion {
		return fmt.Errorf("archive %s has unsupported format_version %d (expected %d)",
			archivePath, manifest.FormatVersion, bundle.FormatVersion)
	}
	if manifest.Kind != bundle.KindRuntime && manifest.Kind != bundle.KindRuntimeDelta {
		return fmt.Errorf("archive %s has kind %q; runtime import only accepts %q or %q archives",
			archivePath, manifest.Kind, bundle.KindRuntime, bundle.KindRuntimeDelta)
	}
	if manifest.Arch != "" && manifest.Arch != config.DefaultArch {
		return fmt.Errorf("archive %s has unsupported architecture %q (expected %q)",
			archivePath, manifest.Arch, config.DefaultArch)
	}
	if len(manifest.Packages) == 0 {
		return fmt.Errorf("runtime archive %s contains no packages", archivePath)
	}

	if manifest.Kind == bundle.KindRuntimeDelta {
		if !hasRuntime {
			return fmt.Errorf("no shared runtime is installed; import a full runtime archive first")
		}
		if !existingLayout.IsBootstrapped() {
			return fmt.Errorf("shared runtime %q is not bootstrapped; import a full runtime archive first", existingLayout.Config.Name)
		}
	}

	if hasRuntime && !forceABI {
		if manifest.Distro != "" && existingLayout.Config.Distro != "" && manifest.Distro != existingLayout.Config.Distro {
			return fmt.Errorf("runtime archive distro %q does not match installed runtime distro %q (pass --force-abi to override)",
				manifest.Distro, existingLayout.Config.Distro)
		}
		installedGlibc := existingLayout.Config.ProvidedGlibc
		if installedGlibc == "" {
			_, installedGlibc, _ = deb.InspectGlibcInRoot(existingLayout.RootFS)
		}
		if manifest.Kind == bundle.KindRuntimeDelta {
			if manifest.AgainstHostGlibc != "" && installedGlibc != "" &&
				deb.CompareGlibcTags(manifest.AgainstHostGlibc, installedGlibc) > 0 {
				return fmt.Errorf("runtime-delta %s targets %s, which is newer than installed runtime (%s); rebuild and import a full runtime",
					archivePath, manifest.AgainstHostGlibc, installedGlibc)
			}
		} else if manifest.ProvidedGlibc != "" && installedGlibc != "" &&
			deb.CompareGlibcTags(manifest.ProvidedGlibc, installedGlibc) < 0 {
			return fmt.Errorf("runtime archive %s provides %s, which is older than installed runtime (%s); pass --force-abi to downgrade",
				archivePath, manifest.ProvidedGlibc, installedGlibc)
		}
	}
	return nil
}

func verifyExtractedManifestPackages(manifest bundle.Manifest, debPaths []string) error {
	if len(debPaths) != len(manifest.Packages) {
		return fmt.Errorf("extracted %d packages, manifest lists %d", len(debPaths), len(manifest.Packages))
	}
	for i, p := range debPaths {
		expected := manifest.Packages[i]
		pkg, err := deb.InspectControlFile(p)
		if err != nil {
			return fmt.Errorf("inspect extracted package %s: %w", expected.PoolFile, err)
		}
		if expected.Package != "" && pkg.Control.Meta.Package != expected.Package {
			return fmt.Errorf("package mismatch in %s: got %q, manifest says %q", expected.PoolFile, pkg.Control.Meta.Package, expected.Package)
		}
		if expected.Version != "" && pkg.Control.Meta.Version != expected.Version {
			return fmt.Errorf("version mismatch for %s: got %q, manifest says %q", expected.Package, pkg.Control.Meta.Version, expected.Version)
		}
		if expected.Architecture != "" && pkg.Control.Meta.Architecture != "" && pkg.Control.Meta.Architecture != expected.Architecture {
			return fmt.Errorf("architecture mismatch for %s: got %q, manifest says %q", expected.Package, pkg.Control.Meta.Architecture, expected.Architecture)
		}
	}
	return nil
}

func installRuntimeArchive(cmd *cobra.Command, mgr *config.Manager, archivePath, rtBackend string, backendChanged bool, opts installOpts) (bundle.Manifest, error) {
	existingLayout, hasRuntime, err := mgr.HasRuntime()
	if err != nil {
		return bundle.Manifest{}, err
	}

	preManifest, err := bundle.Inspect(archivePath)
	if err != nil {
		return bundle.Manifest{}, err
	}
	if err := validateRuntimeImportManifest(archivePath, preManifest, existingLayout, hasRuntime, opts.ForceABI); err != nil {
		return bundle.Manifest{}, err
	}
	if opts.RequireDelta && preManifest.Kind != bundle.KindRuntimeDelta {
		return bundle.Manifest{}, fmt.Errorf("archive %s has kind %q (expected %q when -D/--delta is set)",
			archivePath, preManifest.Kind, bundle.KindRuntimeDelta)
	}

	stageDir, err := os.MkdirTemp("", "apt-local-runtime-*")
	if err != nil {
		return bundle.Manifest{}, fmt.Errorf("create temp dir for runtime archive: %w", err)
	}
	defer os.RemoveAll(stageDir)

	manifest, debPaths, err := bundle.Extract(archivePath, stageDir)
	if err != nil {
		return bundle.Manifest{}, err
	}
	if err := validateRuntimeImportManifest(archivePath, manifest, existingLayout, hasRuntime, opts.ForceABI); err != nil {
		return bundle.Manifest{}, err
	}
	if err := verifyExtractedManifestPackages(manifest, debPaths); err != nil {
		return bundle.Manifest{}, err
	}

	var layout config.EnvLayout
	createdNew := false
	if hasRuntime {
		layout = existingLayout
		if backendChanged && rtBackend != "" && layout.Config.Backend != rtBackend {
			if err := config.ValidateBackend(rtBackend); err != nil {
				return bundle.Manifest{}, err
			}
			layout.Config.Backend = rtBackend
			if err := mgr.UpdateConfig(layout.Config); err != nil {
				return bundle.Manifest{}, err
			}
		}
	} else {
		layout, err = mgr.EnsureRuntime(manifest.Distro, rtBackend)
		if err != nil {
			return bundle.Manifest{}, err
		}
		createdNew = true
	}

	opts.PreferPoolOverUser = true
	opts.SolveAllPool = true
	opts.SkipSameVersionRoots = false
	if opts.ExposeManifestShims && len(manifest.ExposeShims) > 0 {
		opts.ExposeShims = append(append([]string(nil), opts.ExposeShims...), manifest.ExposeShims...)
	}
	if manifest.Kind == bundle.KindRuntimeDelta && !opts.ForceABI && opts.LockedPkgs == nil {
		opts.LockedPkgs = bundle.DefaultLockedRuntimeCorePackages()
	}

	fmt.Fprintf(cmd.OutOrStdout(), "Loaded runtime archive (%d packages, kind=%s)\n", len(manifest.Packages), manifest.Kind)
	if err := installLocalDebs(cmd, mgr, layout, debPaths, manifest.Roots, opts); err != nil {
		if createdNew {
			_ = os.RemoveAll(layout.BaseDir)
		}
		return bundle.Manifest{}, err
	}

	if updatedLayout, rErr := mgr.GetRuntime(); rErr == nil {
		needUpdate := false
		if manifest.Distro != "" && (updatedLayout.Config.Distro == "" || (opts.ForceABI && updatedLayout.Config.Distro != manifest.Distro)) {
			updatedLayout.Config.Distro = manifest.Distro
			needUpdate = true
		}
		if needUpdate {
			_ = mgr.UpdateConfig(updatedLayout.Config)
		}
	}
	return manifest, nil
}

func installLocalDebs(cmd *cobra.Command, mgr *config.Manager, layout config.EnvLayout, debPaths []string, explicitRoots []string, opts installOpts) error {
	var pool []solver.Candidate
	var allNames []string
	inspected := make(map[string]deb.PackageFile)
	var maxProvidedGlibc string

	scanELFGlibc := (layout.Config.Mode == config.ModeHostAware || len(opts.LockedPkgs) > 0) && !opts.ForceABI
	for _, p := range debPaths {
		var pkg deb.PackageFile
		var err error
		if scanELFGlibc {
			pkg, err = deb.InspectFile(p)
		} else {
			pkg, err = deb.InspectControlFile(p)
		}
		if err != nil {
			return err
		}
		name := pkg.Control.Meta.Package
		inspected[name+"="+pkg.Control.Meta.Version] = pkg
		allNames = append(allNames, name)
		pool = append(pool, solver.Candidate{
			Meta:     pkg.Control.Meta,
			DebPath:  p,
			MaxGlibc: pkg.MaxGlibc,
		})
		if pkg.ProvidedGlibc != "" && deb.CompareGlibcTags(pkg.ProvidedGlibc, maxProvidedGlibc) > 0 {
			maxProvidedGlibc = pkg.ProvidedGlibc
		}
	}

	roots := explicitRoots
	if len(roots) == 0 {
		roots = allNames
	}
	solveTargets := roots
	if opts.SolveAllPool {
		solveTargets = allNames
	}

	store := db.NewStore(layout.DBDir)
	userPkgs, err := store.ListInstalled()
	if err != nil {
		return err
	}

	var hostPkgs map[string]db.InstalledPackage
	var hostGlibc string
	if layout.Config.Mode == config.ModeHostAware {
		hostPkgs, err = db.ReadHostStatus("")
		if err != nil {
			return err
		}
		if !opts.ForceABI {
			_, hostGlibc, _ = inspectHostGlibc()
		}
	} else if len(opts.LockedPkgs) > 0 && !opts.ForceABI {
		hostGlibc = layout.Config.ProvidedGlibc
		if hostGlibc == "" {
			_, hostGlibc, _ = deb.InspectGlibcInRoot(layout.RootFS)
		}
	}

	plan := solver.Resolve(solveTargets, solver.Options{
		TargetArch:           layout.Config.Arch,
		HostGlibc:            hostGlibc,
		HostPkgs:             hostPkgs,
		UserPkgs:             userPkgs,
		Pool:                 pool,
		LockedPkgs:           opts.LockedPkgs,
		SkipSameVersionRoots: opts.SkipSameVersionRoots,
		PreferPoolOverUser:   opts.PreferPoolOverUser,
	})
	if !plan.OK() && layout.Config.Mode == config.ModeHostAware && !opts.ForceABI {
		if neededGlibc, needsRuntime := detectRequiredNewerGlibc(pool, hostGlibc, plan); needsRuntime && opts.AutoIsolate {
			if rtLayout, provided, found, fErr := mgr.FindCompatibleRuntime(neededGlibc); fErr == nil && found {
				fmt.Fprintf(cmd.OutOrStdout(), "Host GLIBC (%s) is older than required %s; routing install to shared runtime %q (provides %s).\n",
					hostGlibc, neededGlibc, rtLayout.Config.Name, provided)
				layout = rtLayout
				store = db.NewStore(layout.DBDir)
				userPkgs, err = store.ListInstalled()
				if err != nil {
					return err
				}
				hostPkgs = nil
				hostGlibc = ""
				plan = solver.Resolve(roots, solver.Options{
					TargetArch: layout.Config.Arch,
					UserPkgs:   userPkgs,
					Pool:       pool,
				})
			} else {
				return formatMissingRuntimeError(neededGlibc, hostGlibc)
			}
		}
	}
	if !plan.OK() {
		var msgs []string
		for _, m := range plan.Missing {
			msgs = append(msgs, "missing dependency: "+m.String())
		}
		for _, c := range plan.Conflicts {
			msgs = append(msgs, "conflict: "+c.Reason)
		}
		if plan.NeedsFullRebuild() {
			return fmt.Errorf("incremental runtime patch is incompatible with locked core packages:\n  %s\nPlease rebuild and import a full runtime instead (apt-local runtime pack ...).",
				strings.Join(msgs, "\n  "))
		}
		return fmt.Errorf("dependency resolution failed:\n  %s", strings.Join(msgs, "\n  "))
	}

	exposeAllowed := parseExposeShimSet(opts.ExposeShims)

	rootSet := make(map[string]bool, len(roots))
	for _, r := range roots {
		rootSet[r] = true
	}

	var backend aptruntime.Backend
	if !opts.SkipScripts {
		caps := aptruntime.DetectCapabilities()
		b, bErr := aptruntime.SelectBackend(layout.Config.Backend, caps)
		if bErr == nil && b.Name() != "prefix" {
			backend = b
		}
	}

	selfExe, _ := os.Executable()
	var totalShims []string
	var totalDesktops []string
	var warnedPrefix bool

	twoPhaseBootstrap := layout.Config.Mode == config.ModeIsolated && !layout.IsBootstrapped()
	if twoPhaseBootstrap {
		fmt.Fprintf(cmd.OutOrStdout(), "[bootstrap] phase 1/2: unpacking %d packages into %s...\n", len(plan.InstallOrder), layout.Config.Name)
	}
	installOrder := prioritizeBootstrapOrder(plan.InstallOrder, twoPhaseBootstrap)

	type pendingConfigure struct {
		pkgName string
		pkg     deb.PackageFile
	}
	var deferredConfigure []pendingConfigure

	for _, cand := range installOrder {
		pkgName := cand.Meta.Package
		key := pkgName + "=" + cand.Meta.Version
		pkg := inspected[key]
		hasScripts := len(pkg.Control.Scripts["preinst"]) > 0 || len(pkg.Control.Scripts["postinst"]) > 0

		oldPkg, isUpgrade := userPkgs[pkgName]
		var oldFiles []string
		if isUpgrade {
			oldFiles, _ = store.ReadFilesList(pkgName)
			if backend != nil && !twoPhaseBootstrap {
				if err := maintainer.RunScript(cmd.Context(), backend, layout, pkgName, "prerm", nil, "upgrade", cand.Meta.Version); err != nil {
					return err
				}
				if err := maintainer.RunScript(cmd.Context(), backend, layout, pkgName, "preinst", pkg.Control.Scripts["preinst"], "upgrade", oldPkg.Meta.Version); err != nil {
					return err
				}
			}
			if oldPkg.Meta.Version == cand.Meta.Version {
				fmt.Fprintf(cmd.OutOrStdout(), "Reinstalling %s (%s) in %s...\n",
					pkgName, cand.Meta.Version, layout.Config.Name)
			} else {
				fmt.Fprintf(cmd.OutOrStdout(), "Upgrading %s (%s -> %s) in %s...\n",
					pkgName, oldPkg.Meta.Version, cand.Meta.Version, layout.Config.Name)
			}
		} else {
			if backend != nil && !twoPhaseBootstrap {
				if err := maintainer.RunScript(cmd.Context(), backend, layout, pkgName, "preinst", pkg.Control.Scripts["preinst"], "install"); err != nil {
					return err
				}
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Unpacking %s (%s) into %s...\n",
				pkgName, cand.Meta.Version, layout.Config.Name)
		}

		if backend == nil && !opts.SkipScripts && hasScripts && !warnedPrefix {
			fmt.Fprintln(cmd.ErrOrStderr(), "Warning: UserNS backend is inactive; skipping dpkg maintainer scripts (preinst/postinst)")
			warnedPrefix = true
		}

		// Preserve existing conffiles during upgrade by backing them up and restoring if modified.
		conffileBackups := backupExistingConffiles(layout.RootFS, pkg.Control.Conffiles)

		res, err := deb.ExtractData(cand.DebPath, layout.RootFS)
		if err != nil {
			return fmt.Errorf("extract %s: %w", cand.DebPath, err)
		}
		restoreConffiles(layout.RootFS, conffileBackups)

		if isUpgrade {
			stale := diffStaleFiles(oldFiles, res.Files)
			shim.RemovePackageShims(mgr.Paths.BinDir(), stale)
			_ = shim.RemoveBindingsForFiles(mgr.Paths.ShimsMapFile(), layout.Config.Name, stale)
			removeTrackedFiles(layout.RootFS, stale, nil)
		}

		initialStatus := "install ok installed"
		if backend != nil && len(pkg.Control.Scripts["postinst"]) > 0 {
			initialStatus = "install ok unpacked"
		}
		if err := store.RecordInstallWithStatus(pkg.Control, res.Files, initialStatus); err != nil {
			return fmt.Errorf("record install %s: %w", pkgName, err)
		}
		if !isUpgrade {
			_ = store.SetAutoInstalled(pkgName, !rootSet[pkgName])
		} else if rootSet[pkgName] {
			_ = store.SetAutoInstalled(pkgName, false)
		}

		if backend != nil {
			if twoPhaseBootstrap {
				if len(pkg.Control.Scripts["postinst"]) > 0 {
					deferredConfigure = append(deferredConfigure, pendingConfigure{pkgName: pkgName, pkg: pkg})
				}
			} else {
				if len(pkg.Control.Scripts["postinst"]) > 0 {
					fmt.Fprintf(cmd.OutOrStdout(), "Configuring %s (%s)...\n", pkgName, cand.Meta.Version)
					oldArg := ""
					if isUpgrade {
						oldArg = oldPkg.Meta.Version
					}
					preBins := maintainer.SnapshotBinEntries(layout.RootFS)
					if err := maintainer.RunScript(cmd.Context(), backend, layout, pkgName, "postinst", pkg.Control.Scripts["postinst"], "configure", oldArg); err != nil {
						_ = store.SetPackageStatus(pkgName, "install ok half-configured")
						return err
					}
					if err := store.SetPackageStatus(pkgName, "install ok installed"); err != nil {
						return err
					}
					altFiles, err := maintainer.SyncAlternatives(layout, pkgName)
					if err != nil {
						return err
					}
					newBins := maintainer.DiffNewBinEntries(layout.RootFS, preBins)
					if merged, changed := appendUniquePaths(res.Files, altFiles, newBins); changed {
						res.Files = merged
						if err := store.WriteFilesList(pkgName, res.Files); err != nil {
							return err
						}
					}
				}
				if isUpgrade {
					_ = maintainer.RunScript(cmd.Context(), backend, layout, pkgName, "postrm", nil, "upgrade", cand.Meta.Version)
					_, _ = maintainer.SyncAlternatives(layout, "")
				}
			}
		}

		if selfExe != "" {
			if !opts.MarkRuntime {
				shims, err := shim.SyncPackageShims(mgr.Paths.BinDir(), layout.RootFS, selfExe, res.Files)
				if err != nil {
					return err
				}
				if len(shims) > 0 {
					_ = shim.SetBindings(mgr.Paths.ShimsMapFile(), layout.Config.Name, shims)
				}
				totalShims = append(totalShims, shims...)

				exportedApps, err := desktop.ExportFromFiles(layout, selfExe, pkgName, res.Files)
				if err != nil {
					return err
				}
				totalDesktops = append(totalDesktops, exportedApps...)
			} else if len(exposeAllowed) > 0 {
				shims, err := shim.SyncSelectedPackageShims(mgr.Paths.BinDir(), layout.RootFS, selfExe, res.Files, exposeAllowed)
				if err != nil {
					return err
				}
				if len(shims) > 0 {
					_ = shim.SetBindings(mgr.Paths.ShimsMapFile(), layout.Config.Name, shims)
					totalShims = append(totalShims, shims...)
				}
			}
		}
	}

	if backend != nil && twoPhaseBootstrap && len(deferredConfigure) > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "[bootstrap] phase 2/2: configuring %d packages in %s...\n", len(deferredConfigure), layout.Config.Name)
		ensureBootstrapShellSymlink(layout.RootFS)
		for _, item := range deferredConfigure {
			fmt.Fprintf(cmd.OutOrStdout(), "Configuring %s (%s)...\n", item.pkgName, item.pkg.Control.Meta.Version)
			if err := maintainer.RunScript(cmd.Context(), backend, layout, item.pkgName, "postinst", item.pkg.Control.Scripts["postinst"], "configure", ""); err != nil {
				_ = store.SetPackageStatus(item.pkgName, "install ok half-configured")
				return err
			}
			if err := store.SetPackageStatus(item.pkgName, "install ok installed"); err != nil {
				return err
			}
		}
		_, _ = maintainer.SyncAlternatives(layout, "")
	}

	if layout.Config.Mode == config.ModeIsolated {
		_, probedGlibc, pErr := deb.InspectGlibcInRoot(layout.RootFS)
		if pErr != nil || probedGlibc == "" {
			probedGlibc = maxProvidedGlibc
		}
		updated := false
		if probedGlibc != "" && (layout.Config.ProvidedGlibc == "" || deb.CompareGlibcTags(probedGlibc, layout.Config.ProvidedGlibc) > 0 || (opts.ForceABI && probedGlibc != layout.Config.ProvidedGlibc)) {
			layout.Config.ProvidedGlibc = probedGlibc
			updated = true
		}
		if opts.MarkRuntime && !layout.Config.IsRuntime {
			layout.Config.IsRuntime = true
			updated = true
		}
		if updated {
			_ = mgr.UpdateConfig(layout.Config)
		}
	}

	if selfExe != "" && opts.MarkRuntime && len(exposeAllowed) > 0 {
		already := make(map[string]bool, len(totalShims))
		for _, s := range totalShims {
			already[s] = true
		}
		var remaining []string
		for cmdName := range exposeAllowed {
			if !already[cmdName] {
				remaining = append(remaining, cmdName)
			}
		}
		if len(remaining) > 0 {
			sort.Strings(remaining)
			extraShims, err := shim.ExposeCommandsFromRootFS(mgr.Paths.BinDir(), layout.RootFS, selfExe, remaining)
			if err != nil {
				return err
			}
			if len(extraShims) > 0 {
				_ = shim.SetBindings(mgr.Paths.ShimsMapFile(), layout.Config.Name, extraShims)
				totalShims = append(totalShims, extraShims...)
			}
		}
	}

	if backend != nil && len(plan.InstallOrder) > 0 {
		maintainer.RunPostInstallTriggers(cmd.Context(), backend, layout)
	}

	if len(plan.FromHost) > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "Reused from host baseline: %s\n", strings.Join(plan.FromHost, ", "))
	}
	if len(totalShims) > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "Exposed shims in %s: %s\n", mgr.Paths.BinDir(), strings.Join(totalShims, ", "))
	}
	if len(totalDesktops) > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "Exported desktop entries: %s\n", strings.Join(totalDesktops, ", "))
	}
	return nil
}

func parseExposeShimSet(rawList []string) map[string]bool {
	if len(rawList) == 0 {
		return nil
	}
	out := make(map[string]bool)
	for _, raw := range rawList {
		for _, part := range strings.Split(raw, ",") {
			name := filepath.Base(strings.TrimSpace(part))
			if name != "" && name != "." && name != "apt-local" {
				out[name] = true
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func prioritizeBootstrapOrder(order []solver.Candidate, twoPhase bool) []solver.Candidate {
	if !twoPhase || len(order) <= 1 {
		return order
	}
	priority := map[string]int{
		"base-files":  1,
		"base-passwd": 2,
		"libc6":       3,
		"perl-base":   4,
		"debconf":     5,
		"dash":        6,
		"bash":        7,
	}
	out := make([]solver.Candidate, len(order))
	copy(out, order)
	sort.SliceStable(out, func(i, j int) bool {
		pi := priority[out[i].Meta.Package]
		pj := priority[out[j].Meta.Package]
		if pi == 0 {
			pi = 999
		}
		if pj == 0 {
			pj = 999
		}
		return pi < pj
	})
	return out
}

func ensureBootstrapShellSymlink(rootfs string) {
	binSh := filepath.Join(rootfs, "bin", "sh")
	usrBinSh := filepath.Join(rootfs, "usr", "bin", "sh")
	if _, err := os.Lstat(binSh); err == nil {
		return
	}
	if _, err := os.Lstat(usrBinSh); err == nil {
		return
	}
	shells := []struct {
		rel    string
		target string
		inUsr  bool
	}{
		{filepath.Join("usr", "bin", "dash"), "dash", true},
		{filepath.Join("bin", "dash"), "dash", false},
		{filepath.Join("usr", "bin", "bash"), "bash", true},
		{filepath.Join("bin", "bash"), "bash", false},
	}
	for _, cand := range shells {
		if _, err := os.Lstat(filepath.Join(rootfs, cand.rel)); err == nil {
			if cand.inUsr {
				_ = os.Symlink(cand.target, usrBinSh)
				if _, bErr := os.Lstat(filepath.Join(rootfs, "bin")); os.IsNotExist(bErr) {
					_ = os.MkdirAll(filepath.Join(rootfs, "bin"), 0o755)
					_ = os.Symlink("/usr/bin/"+cand.target, binSh)
				}
			} else {
				_ = os.Symlink(cand.target, binSh)
			}
			return
		}
	}
}

func detectRequiredNewerGlibc(pool []solver.Candidate, hostGlibc string, plan solver.Plan) (string, bool) {
	if hostGlibc == "" {
		return "", false
	}
	var maxReq string
	updateMax := func(tag string) {
		if tag != "" && deb.CompareGlibcTags(tag, maxReq) > 0 {
			maxReq = tag
		}
	}
	for _, c := range pool {
		updateMax(c.MaxGlibc)
		for _, cl := range append(append([]deb.DepClause(nil), c.Meta.PreDepends...), c.Meta.Depends...) {
			for _, alt := range cl {
				if alt.Name == "libc6" && alt.Version != "" && (alt.Op == ">=" || alt.Op == ">>") {
					updateMax(debVersionToGlibcTag(alt.Version))
				}
			}
		}
	}
	for _, m := range plan.Missing {
		for _, alt := range m.Clause {
			if alt.Name == "libc6" && alt.Version != "" {
				updateMax(debVersionToGlibcTag(alt.Version))
			}
		}
	}
	if maxReq != "" && deb.CompareGlibcTags(maxReq, hostGlibc) > 0 {
		return maxReq, true
	}
	return "", false
}

func debVersionToGlibcTag(ver string) string {
	if idx := strings.IndexByte(ver, ':'); idx >= 0 {
		ver = ver[idx+1:]
	}
	if idx := strings.IndexByte(ver, '-'); idx >= 0 {
		ver = ver[:idx]
	}
	if idx := strings.IndexAny(ver, "+~"); idx >= 0 {
		ver = ver[:idx]
	}
	ver = strings.TrimSpace(ver)
	if ver == "" {
		return ""
	}
	return "GLIBC_" + ver
}

func installLocalAppImages(cmd *cobra.Command, mgr *config.Manager, defaultLayout config.EnvLayout, appImagePaths []string, nameOverride string, opts installOpts) error {
	stagingParent := filepath.Join(mgr.Paths.DataDir, ".staging")
	selfExe, _ := os.Executable()

	var totalShims []string
	var totalDesktops []string

	for _, imgPath := range appImagePaths {
		shims, desktops, err := installSingleAppImage(cmd, mgr, defaultLayout, stagingParent, selfExe, imgPath, nameOverride, opts)
		if err != nil {
			return err
		}
		totalShims = append(totalShims, shims...)
		totalDesktops = append(totalDesktops, desktops...)
	}

	if len(totalShims) > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "Exposed shims in %s: %s\n", mgr.Paths.BinDir(), strings.Join(totalShims, ", "))
	}
	if len(totalDesktops) > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "Exported desktop entries: %s\n", strings.Join(totalDesktops, ", "))
	}
	return nil
}

func installSingleAppImage(cmd *cobra.Command, mgr *config.Manager, defaultLayout config.EnvLayout, stagingParent, selfExe, imgPath, nameOverride string, opts installOpts) ([]string, []string, error) {
	aptruntime.Debugf("appimage: extracting %s to staging under %s", imgPath, stagingParent)
	staged, err := appimage.ExtractToStaging(imgPath, stagingParent, nameOverride)
	if err != nil {
		return nil, nil, err
	}
	defer os.RemoveAll(staged.StageDir)

	aptruntime.Debugf("appimage: pkg=%s ver=%s max_glibc=%s bundled_glibc=%s desktop=%v",
		staged.PackageName, staged.Version, staged.MaxGlibc, staged.BundledGlibc, staged.HasDesktop)

	targetLayout := defaultLayout
	if targetLayout.Config.Mode == config.ModeHostAware && !opts.ForceABI && !opts.ExplicitRuntime && staged.MaxGlibc != "" {
		_, hostGlibc, _ := inspectHostGlibc()
		if hostGlibc != "" && deb.CompareGlibcTags(staged.MaxGlibc, hostGlibc) > 0 {
			if !opts.AutoIsolate {
				return nil, nil, fmt.Errorf("AppImage %s requires %s, which is newer than host %s (auto-isolate disabled)",
					imgPath, staged.MaxGlibc, hostGlibc)
			}
			rtLayout, provided, found, fErr := mgr.FindCompatibleRuntime(staged.MaxGlibc)
			if fErr != nil || !found {
				return nil, nil, formatMissingRuntimeError(staged.MaxGlibc, hostGlibc)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Host GLIBC (%s) is older than required %s; routing AppImage install to shared runtime %q (provides %s).\n",
				hostGlibc, staged.MaxGlibc, rtLayout.Config.Name, provided)
			targetLayout = rtLayout
		}
	}

	store := db.NewStore(targetLayout.DBDir)
	allPkgs, err := store.ListAll()
	if err != nil {
		return nil, nil, err
	}

	oldPkg, isUpgrade := allPkgs[staged.PackageName]
	var oldFiles []string
	if isUpgrade {
		if !appimage.IsAppImageMeta(oldPkg.Meta) {
			return nil, nil, fmt.Errorf("package %q is already installed as a .deb in %q; remove it first or pass --name <alt-name>",
				staged.PackageName, targetLayout.Config.Name)
		}
		oldFiles, _ = store.ReadFilesList(staged.PackageName)
		if oldPkg.Meta.Version == staged.Version {
			fmt.Fprintf(cmd.OutOrStdout(), "Reinstalling AppImage %s (%s) in %s...\n",
				staged.PackageName, staged.Version, targetLayout.Config.Name)
		} else {
			fmt.Fprintf(cmd.OutOrStdout(), "Upgrading AppImage %s (%s -> %s) in %s...\n",
				staged.PackageName, oldPkg.Meta.Version, staged.Version, targetLayout.Config.Name)
		}
	} else {
		fmt.Fprintf(cmd.OutOrStdout(), "Installing AppImage %s (%s) into %s...\n",
			staged.PackageName, staged.Version, targetLayout.Config.Name)
	}

	if targetLayout.Config.Name == config.RuntimeEnvName {
		if defLayout, dErr := mgr.EnsureLocal(); dErr == nil {
			if defInstalled, lErr := db.NewStore(defLayout.DBDir).ListInstalled(); lErr == nil {
				if _, alsoInDefault := defInstalled[staged.PackageName]; alsoInDefault {
					fmt.Fprintf(cmd.OutOrStdout(), "Note: %q also exists in environment %q; PATH shim will route to %q.\n",
						staged.PackageName, defLayout.Config.Name, targetLayout.Config.Name)
				}
			}
		}
	}

	appDirGuest := appimage.AppImagesRootRel + "/" + staged.PackageName
	appImagesParentHost := filepath.Join(targetLayout.RootFS, filepath.FromSlash(strings.TrimPrefix(appimage.AppImagesRootRel, "/")))
	if err := os.MkdirAll(appImagesParentHost, 0o755); err != nil {
		return nil, nil, fmt.Errorf("create appimages dir %s: %w", appImagesParentHost, err)
	}
	appDirHost := filepath.Join(appImagesParentHost, staged.PackageName)

	var backupDir string
	if _, statErr := os.Lstat(appDirHost); statErr == nil {
		backupDir = fmt.Sprintf("%s.bak-%d", appDirHost, time.Now().UnixNano())
		if err := os.Rename(appDirHost, backupDir); err != nil {
			return nil, nil, fmt.Errorf("backup existing AppDir %s: %w", appDirHost, err)
		}
	}
	if err := os.Rename(staged.StageDir, appDirHost); err != nil {
		if backupDir != "" {
			_ = os.Rename(backupDir, appDirHost)
		}
		return nil, nil, fmt.Errorf("move AppDir into %s: %w", appDirHost, err)
	}

	restoreOnErr := true
	defer func() {
		if restoreOnErr && backupDir != "" {
			_ = os.RemoveAll(appDirHost)
			_ = os.Rename(backupDir, appDirHost)
		}
	}()

	// Write /usr/bin/<cmd> wrapper script.
	usrBinRel := "/usr/bin/" + staged.CommandName
	usrBinHost := filepath.Join(targetLayout.RootFS, "usr", "bin", staged.CommandName)
	if err := os.MkdirAll(filepath.Dir(usrBinHost), 0o755); err != nil {
		return nil, nil, fmt.Errorf("create bin dir: %w", err)
	}
	if err := os.WriteFile(usrBinHost, appimage.BuildWrapperScript(staged.PackageName), 0o755); err != nil {
		return nil, nil, fmt.Errorf("write wrapper %s: %w", usrBinHost, err)
	}

	extraPaths := []string{"/opt", appimage.AppImagesRootRel, "/usr", "/usr/bin", usrBinRel}
	if staged.HasDesktop {
		deskPaths, err := appimage.InstallDesktopAndIcons(targetLayout.RootFS, appDirHost, staged.PackageName, staged.CommandName, staged.DesktopMeta)
		if err != nil {
			return nil, nil, err
		}
		extraPaths = append(extraPaths, deskPaths...)
	}

	trackedFiles, err := appimage.CollectTrackedPaths(targetLayout.RootFS, appDirGuest, extraPaths)
	if err != nil {
		return nil, nil, fmt.Errorf("collect tracked files: %w", err)
	}

	if isUpgrade {
		desktop.RemovePackageExports(targetLayout.InfoDir, staged.PackageName)
		stale := diffStaleFiles(oldFiles, trackedFiles)
		var staleOutsideAppDir []string
		for _, f := range stale {
			if !strings.HasPrefix(f, appDirGuest+"/") && f != appDirGuest {
				staleOutsideAppDir = append(staleOutsideAppDir, f)
			}
		}
		shim.RemovePackageShims(mgr.Paths.BinDir(), staleOutsideAppDir)
		_ = shim.RemoveBindingsForFiles(mgr.Paths.ShimsMapFile(), targetLayout.Config.Name, staleOutsideAppDir)
		removeTrackedFiles(targetLayout.RootFS, staleOutsideAppDir, nil)
	}

	ctrl, err := appimage.BuildControlArchive(staged)
	if err != nil {
		return nil, nil, fmt.Errorf("build AppImage control metadata: %w", err)
	}
	if err := store.RecordInstall(ctrl, trackedFiles); err != nil {
		return nil, nil, fmt.Errorf("record AppImage install %s: %w", staged.PackageName, err)
	}
	_ = store.SetAutoInstalled(staged.PackageName, false)

	restoreOnErr = false
	if backupDir != "" {
		_ = os.RemoveAll(backupDir)
	}

	var createdShims []string
	var exportedApps []string
	if selfExe != "" {
		shims, err := shim.SyncPackageShims(mgr.Paths.BinDir(), targetLayout.RootFS, selfExe, trackedFiles)
		if err != nil {
			return nil, nil, err
		}
		if len(shims) > 0 {
			_ = shim.SetBindings(mgr.Paths.ShimsMapFile(), targetLayout.Config.Name, shims)
		}
		createdShims = shims

		if staged.HasDesktop {
			exported, err := desktop.ExportFromFiles(targetLayout, selfExe, staged.PackageName, trackedFiles)
			if err != nil {
				return nil, nil, err
			}
			exportedApps = exported
		}
	}
	return createdShims, exportedApps, nil
}

func formatMissingRuntimeError(neededGlibc, hostGlibc string) error {
	return fmt.Errorf(
		"package(s) require %s, which is newer than host %s, and no compatible shared runtime is installed.\n"+
			"To prepare a shared high-version GLIBC runtime once:\n"+
			"  1. On an online machine: apt-local runtime pack --distro noble -o glibc-noble.runtime.tar.zst\n"+
			"  2. On this machine   : apt-local runtime import glibc-noble.runtime.tar.zst\n"+
			"  3. Re-run            : apt-local install <your-package.deb>",
		neededGlibc, hostGlibc,
	)
}

func backupExistingConffiles(rootfs string, conffiles []string) map[string][]byte {
	backups := make(map[string][]byte)
	for _, cf := range conffiles {
		rel := strings.TrimPrefix(cf, "/")
		if rel == "" {
			continue
		}
		p := filepath.Join(rootfs, filepath.FromSlash(rel))
		if data, err := os.ReadFile(p); err == nil {
			backups[p] = data
		}
	}
	return backups
}

func restoreConffiles(rootfs string, backups map[string][]byte) {
	for p, oldData := range backups {
		if newData, err := os.ReadFile(p); err == nil && string(newData) != string(oldData) {
			_ = os.WriteFile(p+".dpkg-dist", newData, 0o644)
		}
		_ = os.WriteFile(p, oldData, 0o644)
	}
}

func diffStaleFiles(oldFiles, newFiles []string) []string {
	keep := make(map[string]bool, len(newFiles))
	for _, f := range newFiles {
		keep[f] = true
	}
	var stale []string
	for _, f := range oldFiles {
		if !keep[f] {
			stale = append(stale, f)
		}
	}
	return stale
}

func appendUniquePaths(base []string, extraSets ...[]string) ([]string, bool) {
	seen := make(map[string]bool, len(base))
	for _, p := range base {
		seen[p] = true
	}
	out := append([]string(nil), base...)
	changed := false
	for _, set := range extraSets {
		for _, p := range set {
			if p != "" && !seen[p] {
				seen[p] = true
				out = append(out, p)
				changed = true
			}
		}
	}
	return out, changed
}

func buildRemoveCmd() *cobra.Command {
	var useRuntime, skipScripts, force bool
	cmd := &cobra.Command{
		Use:   "remove <packages...>",
		Short: "Remove packages from the environment (preserving conffiles)",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return uninstallPackages(cmd, useRuntime, args, false, force, skipScripts)
		},
	}
	cmd.Flags().BoolVarP(&useRuntime, "runtime", "r", false, "target the shared runtime environment")
	cmd.Flags().BoolVarP(&skipScripts, "skip-scripts", "s", false, "skip dpkg prerm/postrm maintainer scripts")
	cmd.Flags().BoolVarP(&force, "force", "f", false, "ignore reverse dependency checks")
	return cmd
}

func buildPurgeCmd() *cobra.Command {
	var useRuntime, skipScripts, force bool
	cmd := &cobra.Command{
		Use:   "purge <packages...>",
		Short: "Purge packages and their conffiles from the environment",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return uninstallPackages(cmd, useRuntime, args, true, force, skipScripts)
		},
	}
	cmd.Flags().BoolVarP(&useRuntime, "runtime", "r", false, "target the shared runtime environment")
	cmd.Flags().BoolVarP(&skipScripts, "skip-scripts", "s", false, "skip dpkg prerm/postrm maintainer scripts")
	cmd.Flags().BoolVarP(&force, "force", "f", false, "ignore reverse dependency checks")
	return cmd
}

func buildAutoremoveCmd() *cobra.Command {
	var useRuntime, skipScripts, purge bool
	cmd := &cobra.Command{
		Use:   "autoremove",
		Short: "Remove orphaned dependency packages that are no longer required",
		RunE: func(cmd *cobra.Command, args []string) error {
			_, layout, err := resolveEnvLayout(useRuntime)
			if err != nil {
				return err
			}
			store := db.NewStore(layout.DBDir)
			installed, err := store.ListInstalled()
			if err != nil {
				return err
			}
			autoSet, err := store.LoadAutoInstalled()
			if err != nil {
				return err
			}
			orphans := db.FindOrphanedAuto(installed, autoSet)
			if len(orphans) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "No orphaned packages to remove.")
				return nil
			}
			return uninstallPackages(cmd, useRuntime, orphans, purge, true, skipScripts)
		},
	}
	cmd.Flags().BoolVarP(&useRuntime, "runtime", "r", false, "target the shared runtime environment")
	cmd.Flags().BoolVarP(&purge, "purge", "p", false, "also purge conffiles of orphaned packages")
	cmd.Flags().BoolVarP(&skipScripts, "skip-scripts", "s", false, "skip dpkg prerm/postrm maintainer scripts")
	return cmd
}

func uninstallPackages(cmd *cobra.Command, useRuntime bool, pkgNames []string, purge, force, skipScripts bool) error {
	mgr, layout, err := resolveEnvLayout(useRuntime)
	if err != nil {
		return err
	}
	store := db.NewStore(layout.DBDir)
	allPkgs, err := store.ListAll()
	if err != nil {
		return err
	}

	targetSet := make(map[string]bool, len(pkgNames))
	for _, n := range pkgNames {
		targetSet[n] = true
	}

	if !force {
		installedPkgs, _ := store.ListInstalled()
		for _, pkgName := range pkgNames {
			for _, rdep := range db.FindReverseDeps(installedPkgs, pkgName) {
				if !targetSet[rdep] {
					return fmt.Errorf("cannot remove %q: required by installed package %q (pass --force or remove %q too)", pkgName, rdep, rdep)
				}
			}
		}
	}

	var backend aptruntime.Backend
	if !skipScripts {
		caps := aptruntime.DetectCapabilities()
		if b, bErr := aptruntime.SelectBackend(layout.Config.Backend, caps); bErr == nil && b.Name() != "prefix" {
			backend = b
		}
	}

	for _, pkgName := range pkgNames {
		pkgEntry, ok := allPkgs[pkgName]
		if !ok {
			if !useRuntime {
				if rtLayout, rtErr := mgr.GetRuntime(); rtErr == nil {
					if rtPkgs, lErr := db.NewStore(rtLayout.DBDir).ListAll(); lErr == nil {
						if _, inRT := rtPkgs[pkgName]; inRT {
							return fmt.Errorf("package %q is not installed in environment %q (found in shared runtime %q; pass -r/--runtime)",
								pkgName, layout.Config.Name, rtLayout.Config.Name)
						}
					}
				}
			}
			return fmt.Errorf("package %q is not installed in environment %q", pkgName, layout.Config.Name)
		}
		wasInstalled := strings.Contains(pkgEntry.Meta.Status, "installed") || strings.Contains(pkgEntry.Meta.Status, "unpacked") || strings.Contains(pkgEntry.Meta.Status, "half-configured")

		if backend != nil && wasInstalled {
			if err := maintainer.RunScript(cmd.Context(), backend, layout, pkgName, "prerm", nil, "remove"); err != nil {
				return err
			}
		}
		desktop.RemovePackageExports(layout.InfoDir, pkgName)

		files, err := store.ReadFilesList(pkgName)
		if err != nil {
			return err
		}
		desktop.RemovePackageAutostarts(layout.Config.Name, pkgName, files)
		conffiles, _ := store.ReadConffiles(pkgName)
		var preserveSet map[string]bool
		if !purge && len(conffiles) > 0 {
			preserveSet = make(map[string]bool, len(conffiles))
			for _, cf := range conffiles {
				preserveSet[cf] = true
			}
		}

		shim.RemovePackageShims(mgr.Paths.BinDir(), files)
		_ = shim.RemoveBindingsForFiles(mgr.Paths.ShimsMapFile(), layout.Config.Name, files)
		removeTrackedFiles(layout.RootFS, files, preserveSet)
		if appimage.IsAppImageMeta(pkgEntry.Meta) {
			if appDir := pkgEntry.Meta.Raw.Get(appimage.ControlFieldAppDir); strings.HasPrefix(appDir, appimage.AppImagesRootRel+"/") {
				appDirHost := filepath.Join(layout.RootFS, filepath.FromSlash(strings.TrimPrefix(appDir, "/")))
				_ = os.RemoveAll(appDirHost)
				_ = os.Remove(filepath.Dir(appDirHost))
				_ = os.Remove(filepath.Dir(filepath.Dir(appDirHost)))
			}
		}
		if purge {
			removeTrackedFiles(layout.RootFS, conffiles, nil)
			if backend != nil {
				if err := maintainer.RunScript(cmd.Context(), backend, layout, pkgName, "postrm", nil, "purge"); err != nil {
					return err
				}
				_, _ = maintainer.SyncAlternatives(layout, "")
			}
			_ = maintainer.RemovePackageAlternatives(layout, pkgName)
			if err := store.RecordPurge(pkgName); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Purged %s from %s\n", pkgName, layout.Config.Name)
		} else {
			if backend != nil && wasInstalled {
				if err := maintainer.RunScript(cmd.Context(), backend, layout, pkgName, "postrm", nil, "remove"); err != nil {
					return err
				}
				_, _ = maintainer.SyncAlternatives(layout, "")
			}
			_ = maintainer.RemovePackageAlternatives(layout, pkgName)
			keepConf := len(conffiles) > 0
			if err := store.RecordRemove(pkgName, keepConf); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Removed %s from %s\n", pkgName, layout.Config.Name)
		}
	}
	return nil
}

func removeTrackedFiles(rootfs string, files []string, preserve map[string]bool) {
	// Remove regular files and symlinks first; prune empty directories in reverse order.
	var dirs []string
	for _, dpkgPath := range files {
		if preserve != nil && preserve[dpkgPath] {
			continue
		}
		rel := strings.TrimPrefix(dpkgPath, "/")
		if rel == "" {
			continue
		}
		target := filepath.Join(rootfs, filepath.FromSlash(rel))
		info, err := os.Lstat(target)
		if err != nil {
			continue
		}
		if info.IsDir() {
			dirs = append(dirs, target)
		} else {
			_ = os.Remove(target)
		}
	}
	sort.Slice(dirs, func(i, j int) bool {
		return len(dirs[i]) > len(dirs[j])
	})
	for _, d := range dirs {
		_ = os.Remove(d) // Succeeds only if directory is now empty.
	}
}

func buildInfoCmd() *cobra.Command {
	var useRuntime bool
	cmd := &cobra.Command{
		Use:   "info <package>",
		Short: "Show metadata, dependencies, and reverse dependencies of an installed package",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, layout, err := resolveEnvLayout(useRuntime)
			if err != nil {
				return err
			}
			store := db.NewStore(layout.DBDir)
			allPkgs, err := store.ListAll()
			if err != nil {
				return err
			}
			pkg, ok := allPkgs[args[0]]
			if !ok {
				return fmt.Errorf("package %q not found in environment %q", args[0], layout.Config.Name)
			}
			autoSet, _ := store.LoadAutoInstalled()
			rdeps := db.FindReverseDeps(allPkgs, args[0])
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Package      : %s\n", pkg.Meta.Package)
			fmt.Fprintf(out, "Version      : %s\n", pkg.Meta.Version)
			fmt.Fprintf(out, "Architecture : %s\n", pkg.Meta.Architecture)
			fmt.Fprintf(out, "Status       : %s\n", pkg.Meta.Status)
			fmt.Fprintf(out, "Auto-Install : %v\n", autoSet[args[0]])
			if appimage.IsAppImageMeta(pkg.Meta) {
				fmt.Fprintf(out, "Format       : %s\n", appimage.FormatAppImage)
				if appDir := pkg.Meta.Raw.Get(appimage.ControlFieldAppDir); appDir != "" {
					fmt.Fprintf(out, "AppDir       : %s\n", appDir)
				}
				if cmdName := pkg.Meta.Raw.Get(appimage.ControlFieldCommand); cmdName != "" {
					fmt.Fprintf(out, "Command      : %s\n", cmdName)
				}
				if srcFile := pkg.Meta.Raw.Get(appimage.ControlFieldSourceFile); srcFile != "" {
					fmt.Fprintf(out, "Source File  : %s\n", srcFile)
				}
			}
			if dep := pkg.Meta.Raw.Get("Depends"); dep != "" {
				fmt.Fprintf(out, "Depends      : %s\n", dep)
			}
			if len(rdeps) > 0 {
				fmt.Fprintf(out, "Required By  : %s\n", strings.Join(rdeps, ", "))
			}
			if desc := pkg.Meta.Raw.Get("Description"); desc != "" {
				fmt.Fprintf(out, "Description  : %s\n", desc)
			}
			return nil
		},
	}
	cmd.Flags().BoolVarP(&useRuntime, "runtime", "r", false, "query the shared runtime environment")
	return cmd
}

func buildFilesCmd() *cobra.Command {
	var useRuntime bool
	cmd := &cobra.Command{
		Use:   "files <package>",
		Short: "List files installed by a package in the environment",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, layout, err := resolveEnvLayout(useRuntime)
			if err != nil {
				return err
			}
			files, err := db.NewStore(layout.DBDir).ReadFilesList(args[0])
			if err != nil {
				return err
			}
			if len(files) == 0 {
				return fmt.Errorf("no tracked files for %q in %q", args[0], layout.Config.Name)
			}
			for _, f := range files {
				fmt.Fprintln(cmd.OutOrStdout(), f)
			}
			return nil
		},
	}
	cmd.Flags().BoolVarP(&useRuntime, "runtime", "r", false, "query the shared runtime environment")
	return cmd
}

func buildListCmd() *cobra.Command {
	var useRuntime, includeHost bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List installed packages in the local or shared runtime environment",
		RunE: func(cmd *cobra.Command, args []string) error {
			_, layout, err := resolveEnvLayout(useRuntime)
			if err != nil {
				return err
			}
			store := db.NewStore(layout.DBDir)
			pkgs, err := store.ListInstalled()
			if err != nil {
				return err
			}
			if includeHost && layout.Config.Mode == config.ModeHostAware {
				hostPkgs, err := db.ReadHostStatus("")
				if err != nil {
					return err
				}
				for k, v := range hostPkgs {
					if _, exists := pkgs[k]; !exists {
						pkgs[k] = v
					}
				}
			}

			names := make([]string, 0, len(pkgs))
			for k := range pkgs {
				names = append(names, k)
			}
			sort.Strings(names)

			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 2, 2, ' ', 0)
			fmt.Fprintln(w, "PACKAGE\tVERSION\tARCH\tSOURCE")
			for _, n := range names {
				p := pkgs[n]
				src := p.Source
				if src == "user" && appimage.IsAppImageMeta(p.Meta) {
					src = appimage.FormatAppImage
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", p.Meta.Package, p.Meta.Version, p.Meta.Architecture, src)
			}
			return w.Flush()
		},
	}
	cmd.Flags().BoolVarP(&useRuntime, "runtime", "r", false, "list packages in the shared runtime environment")
	cmd.Flags().BoolVarP(&includeHost, "all", "a", false, "include host baseline packages in local environment")
	return cmd
}

func buildRunCmd() *cobra.Command {
	var backend string
	var useRuntime, gui bool
	var delay int
	cmd := &cobra.Command{
		Use:   "run <command> [args...]",
		Short: "Run a command inside the local or shared runtime environment",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := waitAutostartDelay(cmd.Context(), delay, gui); err != nil {
				return err
			}
			code, err := executeCommand(cmd.Context(), useRuntime, backend, gui, args[0], args[1:], !useRuntime)
			if err != nil {
				return err
			}
			if code != 0 {
				os.Exit(code)
			}
			return nil
		},
	}
	cmd.Flags().SetInterspersed(false)
	cmd.Flags().BoolVarP(&useRuntime, "runtime", "r", false, "run inside the shared runtime environment")
	cmd.Flags().StringVarP(&backend, "backend", "b", "", "override runtime backend (auto, userns, prefix)")
	cmd.Flags().BoolVarP(&gui, "gui", "g", false, "enable X11/Wayland/D-Bus/GPU device passthrough")
	cmd.Flags().IntVar(&delay, "delay", 0, "wait N seconds before launching (useful for desktop autostart)")
	return cmd
}

func buildShellCmd() *cobra.Command {
	var backend string
	var useRuntime, gui bool
	cmd := &cobra.Command{
		Use:   "shell",
		Short: "Open an interactive shell inside the local or shared runtime environment",
		RunE: func(cmd *cobra.Command, args []string) error {
			if aptruntime.ShouldForwardToHostBridge() {
				cwd, _ := os.Getwd()
				if handled, code, err := aptruntime.ExecViaHostBridge(cmd.Context(), aptruntime.BuildBridgeShellArgs(useRuntime, backend, gui), cwd); handled {
					if err != nil {
						return err
					}
					if code != 0 {
						os.Exit(code)
					}
					return nil
				}
			}
			shell := os.Getenv("SHELL")
			if shell == "" {
				shell = "/bin/bash"
			}
			code, err := executeCommand(cmd.Context(), useRuntime, backend, gui, shell, nil, false)
			if err != nil {
				return err
			}
			if code != 0 {
				os.Exit(code)
			}
			return nil
		},
	}
	cmd.Flags().SetInterspersed(false)
	cmd.Flags().BoolVarP(&useRuntime, "runtime", "r", false, "open shell inside the shared runtime environment")
	cmd.Flags().StringVarP(&backend, "backend", "b", "", "override runtime backend (auto, userns, prefix)")
	cmd.Flags().BoolVarP(&gui, "gui", "g", false, "enable X11/Wayland/D-Bus/GPU device passthrough")
	return cmd
}

func parseSourceLines(lines []string) ([]repo.Source, error) {
	var sources []repo.Source
	for _, line := range lines {
		src, err := repo.ParseSourceLine(line)
		if err != nil {
			return nil, err
		}
		sources = append(sources, src)
	}
	return sources, nil
}

func buildRuntimeCmd() *cobra.Command {
	rtCmd := &cobra.Command{
		Use:   "runtime",
		Short: "Manage the shared high-version GLIBC runtime for older hosts",
	}

	var outPath, distro, mirror, baseConfigPath, deltaConfigPath string
	var sourceLines, keyrings, againstPaths, exposeShims []string
	var allowUnsigned, insecureTLS, includeUniverse, deltaMode bool
	var workers int

	packCmd := &cobra.Command{
		Use:   "pack [extra-packages...]",
		Short: "Pack a standalone GLIBC runtime (default + delta configs) or an incremental runtime-delta patch",
		RunE: func(cmd *cobra.Command, args []string) error {
			paths, err := config.ResolvePaths()
			if err != nil {
				return err
			}
			sources, err := parseSourceLines(sourceLines)
			if err != nil {
				return err
			}

			kind := bundle.KindRuntime
			packDistro := distro
			if deltaMode || len(againstPaths) > 0 {
				kind = bundle.KindRuntimeDelta
				if len(againstPaths) > 0 && !cmd.Flags().Changed("distro") {
					packDistro = ""
				}
			}

			if outPath == "" {
				if kind == bundle.KindRuntimeDelta {
					tag := "patch"
					if len(args) > 0 && args[0] != "" {
						tag = args[0]
					} else if packDistro != "" {
						tag = "glibc-" + packDistro
					}
					outPath = fmt.Sprintf("%s.runtime-delta.tar.zst", tag)
				} else {
					tag := packDistro
					if tag == "" {
						tag = "custom"
					}
					outPath = fmt.Sprintf("glibc-%s.runtime.tar.zst", tag)
				}
			}
			logf := func(format string, a ...any) {
				fmt.Fprintf(cmd.ErrOrStderr(), format+"\n", a...)
			}
			manifest, err := bundle.Pack(cmd.Context(), bundle.PackOptions{
				Kind:              kind,
				Distro:            packDistro,
				Mirror:            mirror,
				IncludeUniverse:   includeUniverse,
				Roots:             args,
				Sources:           sources,
				DefaultConfigPath: baseConfigPath,
				DeltaConfigPath:   deltaConfigPath,
				BaseRuntimePaths:  againstPaths,
				ExposeShims:       exposeShims,
				CacheDir:          filepath.Join(paths.CacheDir, "archives"),
				OutputPath:        outPath,
				Workers:           workers,
				Logf:              logf,
				ClientOpts: repo.ClientOptions{
					KeyringPaths:  keyrings,
					AllowUnsigned: allowUnsigned,
					InsecureTLS:   insecureTLS,
					ListsCacheDir: filepath.Join(paths.CacheDir, "lists"),
					Logf:          logf,
				},
			})
			if err != nil {
				return err
			}
			if kind == bundle.KindRuntimeDelta {
				fmt.Fprintf(cmd.OutOrStdout(), "Packed incremental runtime patch (%d packages, base GLIBC %s, distro=%s) into %s\n",
					len(manifest.Packages), manifest.AgainstHostGlibc, manifest.Distro, outPath)
			} else {
				fmt.Fprintf(cmd.OutOrStdout(), "Packed GLIBC runtime (%d packages, provides %s, distro=%s) into %s\n",
					len(manifest.Packages), manifest.ProvidedGlibc, manifest.Distro, outPath)
			}
			return nil
		},
	}
	packCmd.Flags().StringVarP(&outPath, "output", "o", "", "output archive (.runtime.tar.zst or .runtime-delta.tar.zst)")
	packCmd.Flags().StringVarP(&distro, "distro", "d", "noble", "preset Debian/Ubuntu codename (bookworm, trixie, jammy, noble)")
	packCmd.Flags().StringVarP(&mirror, "mirror", "m", "tuna", "APT mirror preset ('tuna', 'official') or custom base URL")
	packCmd.Flags().BoolVarP(&includeUniverse, "include-universe", "u", false, "also fetch universe/contrib indexes (needed only for extra non-main packages)")
	packCmd.Flags().BoolVarP(&deltaMode, "delta", "D", false, "pack only incremental packages from runtime-delta.list against runtime-default.list baseline")
	packCmd.Flags().StringVarP(&baseConfigPath, "base-config", "b", "", "override base runtime package list (default: config/runtime-default.list)")
	packCmd.Flags().StringVarP(&deltaConfigPath, "delta-config", "c", "", "override delta runtime package list (default: config/runtime-delta.list)")
	packCmd.Flags().StringArrayVarP(&againstPaths, "against", "a", nil, "existing .runtime.tar.zst (and optional sequential .runtime-delta.tar.zst) to pack an incremental delta against (repeatable)")
	packCmd.Flags().StringArrayVarP(&exposeShims, "expose-shim", "e", nil, "CLI command name recommended to expose as a host shim when applying runtime-delta (repeatable)")
	packCmd.Flags().StringArrayVarP(&sourceLines, "source", "s", nil, "custom APT source line (repeatable)")
	packCmd.Flags().StringArrayVarP(&keyrings, "keyring", "k", nil, "PGP keyring file path (repeatable)")
	packCmd.Flags().BoolVarP(&allowUnsigned, "allow-unsigned", "U", false, "allow repositories without GPG verification")
	packCmd.Flags().BoolVarP(&insecureTLS, "insecure-tls", "t", false, "skip TLS verification")
	packCmd.Flags().IntVarP(&workers, "workers", "w", 4, "concurrent download workers")

	var rtBackend string
	var rtForceABI, rtSkipScripts, rtExposeManifestShims, rtDeltaOnly bool
	var rtExposeShims []string
	importCmd := &cobra.Command{
		Use:   "import [runtime.tar.zst | runtime-delta.tar.zst]",
		Short: "Import an offline GLIBC runtime archive or apply an incremental runtime-delta patch",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, err := newEnvManager()
			if err != nil {
				return err
			}

			var src string
			if len(args) == 1 {
				src = args[0]
			} else {
				_, hasRuntime, rErr := mgr.HasRuntime()
				if rErr != nil {
					return rErr
				}
				src, err = resolveDefaultRuntimeArchive(".", rtDeltaOnly, hasRuntime)
				if err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), "Auto-selected runtime archive: %s\n", src)
			}

			info, err := os.Stat(src)
			if err != nil {
				return err
			}
			if info.IsDir() || strings.HasSuffix(strings.ToLower(src), ".deb") {
				return fmt.Errorf("runtime import does not accept directories or loose .deb files; pass a .runtime.tar.zst or .runtime-delta.tar.zst archive")
			}

			opts := installOpts{
				ExplicitRuntime:     true,
				ForceABI:            rtForceABI,
				SkipScripts:         rtSkipScripts,
				MarkRuntime:         true,
				ExposeShims:         rtExposeShims,
				ExposeManifestShims: rtExposeManifestShims,
				RequireDelta:        rtDeltaOnly,
			}
			manifest, err := installRuntimeArchive(cmd, mgr, src, rtBackend, cmd.Flags().Changed("backend"), opts)
			if err != nil {
				return err
			}

			updatedLayout, err := mgr.GetRuntime()
			if err == nil {
				if manifest.Kind == bundle.KindRuntimeDelta {
					fmt.Fprintf(cmd.OutOrStdout(), "Applied incremental runtime patch to %q (provides %s).\n",
						updatedLayout.Config.Name, updatedLayout.Config.ProvidedGlibc)
				} else {
					fmt.Fprintf(cmd.OutOrStdout(), "Imported shared GLIBC runtime %q (provides %s). Future 'apt-local install' needing newer GLIBC will auto-route here.\n",
						updatedLayout.Config.Name, updatedLayout.Config.ProvidedGlibc)
				}
			}
			return nil
		},
	}
	importCmd.Flags().BoolVarP(&rtDeltaOnly, "delta", "D", false, "auto-select *.runtime-delta.tar.zst from current directory when no archive argument is given")
	importCmd.Flags().StringVarP(&rtBackend, "backend", "b", config.BackendAuto, "runtime backend: auto, userns, or prefix")
	importCmd.Flags().BoolVarP(&rtForceABI, "force-abi", "f", false, "bypass GLIBC/distro/core-lock checks")
	importCmd.Flags().BoolVarP(&rtSkipScripts, "skip-scripts", "s", false, "skip maintainer scripts")
	importCmd.Flags().StringArrayVarP(&rtExposeShims, "expose-shim", "e", nil, "explicitly expose CLI command(s) as host PATH shims (repeatable)")
	importCmd.Flags().BoolVarP(&rtExposeManifestShims, "expose-manifest-shims", "E", false, "expose CLI commands listed in manifest.expose_shims")

	exposeCmd := &cobra.Command{
		Use:   "expose <commands...>",
		Short: "Expose selected CLI commands from the shared runtime as host PATH shims",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, err := newEnvManager()
			if err != nil {
				return err
			}
			layout, err := mgr.GetRuntime()
			if err != nil {
				return err
			}
			selfExe, err := os.Executable()
			if err != nil {
				return err
			}
			var cmds []string
			for k := range parseExposeShimSet(args) {
				cmds = append(cmds, k)
			}
			sort.Strings(cmds)
			exposed, err := shim.ExposeCommandsFromRootFS(mgr.Paths.BinDir(), layout.RootFS, selfExe, cmds)
			if err != nil {
				return err
			}
			if len(exposed) > 0 {
				if err := shim.SetBindings(mgr.Paths.ShimsMapFile(), layout.Config.Name, exposed); err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), "Exposed shims from %q in %s: %s\n",
					layout.Config.Name, mgr.Paths.BinDir(), strings.Join(exposed, ", "))
			}
			return nil
		},
	}

	unexposeCmd := &cobra.Command{
		Use:   "unexpose <commands...>",
		Short: "Remove exposed host PATH shims belonging to the shared runtime",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, err := newEnvManager()
			if err != nil {
				return err
			}
			layout, err := mgr.GetRuntime()
			if err != nil {
				return err
			}
			var cmds []string
			for k := range parseExposeShimSet(args) {
				cmds = append(cmds, k)
			}
			sort.Strings(cmds)
			removed, err := shim.UnexposeCommands(mgr.Paths.ShimsMapFile(), mgr.Paths.BinDir(), layout.Config.Name, cmds)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Unexposed shims from %q: %s\n",
				layout.Config.Name, strings.Join(removed, ", "))
			return nil
		},
	}

	listCmd := &cobra.Command{
		Use:   "list",
		Short: "Show the installed shared GLIBC runtime status",
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, err := newEnvManager()
			if err != nil {
				return err
			}
			layout, err := mgr.GetRuntime()
			if err != nil {
				fmt.Fprintln(cmd.OutOrStdout(), "No shared GLIBC runtime is installed.")
				return nil
			}
			provided := layout.Config.ProvidedGlibc
			if provided == "" {
				_, provided, _ = deb.InspectGlibcInRoot(layout.RootFS)
			}
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 2, 2, ' ', 0)
			fmt.Fprintln(w, "NAME\tDISTRO\tPROVIDED_GLIBC\tBOOTSTRAPPED\tBACKEND")
			fmt.Fprintf(w, "%s\t%s\t%s\t%v\t%s\n",
				layout.Config.Name, layout.Config.Distro, provided, layout.IsBootstrapped(), layout.Config.Backend)
			return w.Flush()
		},
	}

	rtCmd.AddCommand(packCmd, importCmd, exposeCmd, unexposeCmd, listCmd)
	return rtCmd
}

func resolveDefaultRuntimeArchive(dir string, deltaOnly, hasRuntime bool) (string, error) {
	fullMatches, _ := filepath.Glob(filepath.Join(dir, "*.runtime.tar.zst"))
	deltaMatches, _ := filepath.Glob(filepath.Join(dir, "*.runtime-delta.tar.zst"))
	sort.Strings(fullMatches)
	sort.Strings(deltaMatches)

	if deltaOnly {
		switch len(deltaMatches) {
		case 1:
			return deltaMatches[0], nil
		case 0:
			return "", fmt.Errorf("no *.runtime-delta.tar.zst found in %s; specify archive path explicitly", dir)
		default:
			return "", fmt.Errorf("multiple *.runtime-delta.tar.zst files found (%s); specify archive path explicitly", strings.Join(deltaMatches, ", "))
		}
	}

	if !hasRuntime {
		switch len(fullMatches) {
		case 1:
			return fullMatches[0], nil
		case 0:
			return "", fmt.Errorf("no *.runtime.tar.zst found in %s; specify archive path explicitly", dir)
		default:
			return "", fmt.Errorf("multiple *.runtime.tar.zst files found (%s); specify archive path explicitly", strings.Join(fullMatches, ", "))
		}
	}

	all := append(append([]string(nil), fullMatches...), deltaMatches...)
	switch len(all) {
	case 1:
		return all[0], nil
	case 0:
		return "", fmt.Errorf("no *.runtime.tar.zst or *.runtime-delta.tar.zst found in %s; specify archive path explicitly", dir)
	default:
		return "", fmt.Errorf("multiple runtime archives found (%s); specify archive path explicitly or pass -D for delta", strings.Join(all, ", "))
	}
}

func buildDesktopCmd() *cobra.Command {
	desktopCmd := &cobra.Command{
		Use:   "desktop",
		Short: "Manage exported GUI .desktop entries and icons",
	}

	var listRuntime bool
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List exported .desktop entries",
		RunE: func(cmd *cobra.Command, args []string) error {
			_, layout, err := resolveEnvLayout(listRuntime)
			if err != nil {
				return err
			}
			exports, err := desktop.ListExports(layout.InfoDir)
			if err != nil {
				return err
			}
			for _, p := range exports {
				fmt.Fprintln(cmd.OutOrStdout(), p)
			}
			return nil
		},
	}
	listCmd.Flags().BoolVarP(&listRuntime, "runtime", "r", false, "list desktop entries from the shared runtime environment")

	var syncRuntime bool
	syncCmd := &cobra.Command{
		Use:   "sync",
		Short: "Re-export .desktop entries and icons for all installed packages",
		RunE: func(cmd *cobra.Command, args []string) error {
			_, layout, err := resolveEnvLayout(syncRuntime)
			if err != nil {
				return err
			}
			store := db.NewStore(layout.DBDir)
			pkgs, err := store.ListInstalled()
			if err != nil {
				return err
			}
			selfExe, err := os.Executable()
			if err != nil {
				return err
			}
			var count int
			for pkgName := range pkgs {
				files, err := store.ReadFilesList(pkgName)
				if err != nil {
					continue
				}
				exported, err := desktop.ExportFromFiles(layout, selfExe, pkgName, files)
				if err == nil {
					count += len(exported)
				}
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Synced %d desktop entries for environment %q\n", count, layout.Config.Name)
			return nil
		},
	}
	syncCmd.Flags().BoolVarP(&syncRuntime, "runtime", "r", false, "sync desktop entries from the shared runtime environment")

	var cleanRuntime bool
	cleanCmd := &cobra.Command{
		Use:   "clean",
		Short: "Remove all exported .desktop entries and icons",
		RunE: func(cmd *cobra.Command, args []string) error {
			_, layout, err := resolveEnvLayout(cleanRuntime)
			if err != nil {
				return err
			}
			store := db.NewStore(layout.DBDir)
			pkgs, err := store.ListAll()
			if err != nil {
				return err
			}
			for pkgName := range pkgs {
				desktop.RemovePackageExports(layout.InfoDir, pkgName)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Cleaned exported desktop entries for environment %q\n", layout.Config.Name)
			return nil
		},
	}
	cleanCmd.Flags().BoolVarP(&cleanRuntime, "runtime", "r", false, "clean desktop entries from the shared runtime environment")

	desktopCmd.AddCommand(listCmd, syncCmd, cleanCmd)
	return desktopCmd
}

func buildAutostartCmd() *cobra.Command {
	autostartCmd := &cobra.Command{
		Use:   "autostart",
		Short: "Manage XDG desktop login autostart entries for installed apps",
	}

	var enableRuntime bool
	var delaySec int
	var displayName string
	enableCmd := &cobra.Command{
		Use:   "enable <app-or-command> [-- args...]",
		Short: "Enable login autostart for an installed application or command",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, layout, err := resolveAutostartEnvLayout(enableRuntime, args[0])
			if err != nil {
				return err
			}
			selfExe, err := os.Executable()
			if err != nil {
				return err
			}
			pkgName := findOwningPackageForTarget(layout, args[0])
			entry, err := desktop.EnableAutostart(desktop.AutostartSpec{
				Layout:      layout,
				SelfExe:     selfExe,
				Target:      args[0],
				PackageName: pkgName,
				ExtraArgs:   args[1:],
				DelaySec:    delaySec,
				DisplayName: displayName,
			})
			if err != nil {
				return err
			}
			_ = mgr
			fmt.Fprintf(cmd.OutOrStdout(), "Enabled autostart for %q in %s (delay=%ds): %s\n",
				entry.Name, entry.Env, max(delaySec, 0), entry.Path)
			return nil
		},
	}
	enableCmd.Flags().BoolVarP(&enableRuntime, "runtime", "r", false, "target the shared runtime environment")
	enableCmd.Flags().IntVar(&delaySec, "delay", desktop.DefaultAutostartDelay, "seconds to wait after login before starting the app")
	enableCmd.Flags().StringVar(&displayName, "name", "", "override display Name in the autostart .desktop entry")

	var disableRuntime bool
	disableCmd := &cobra.Command{
		Use:   "disable <app-or-command>",
		Short: "Disable and remove an apt-local managed autostart entry",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			envFilter := ""
			if disableRuntime {
				envFilter = config.RuntimeEnvName
			}
			removed, err := desktop.DisableAutostart(envFilter, args[0])
			if err != nil {
				return err
			}
			for _, e := range removed {
				fmt.Fprintf(cmd.OutOrStdout(), "Disabled autostart (%s): %s\n", e.Env, e.Path)
			}
			return nil
		},
	}
	disableCmd.Flags().BoolVarP(&disableRuntime, "runtime", "r", false, "only remove entries belonging to the shared runtime environment")

	var listRuntime bool
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List apt-local managed autostart entries",
		RunE: func(cmd *cobra.Command, args []string) error {
			envFilter := ""
			if listRuntime {
				envFilter = config.RuntimeEnvName
			}
			entries, err := desktop.ListAutostarts(envFilter)
			if err != nil {
				return err
			}
			if len(entries) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "No apt-local autostart entries configured.")
				return nil
			}
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 2, 2, ' ', 0)
			fmt.Fprintln(w, "ENV\tNAME\tCOMMAND\tPACKAGE\tFILE")
			for _, e := range entries {
				pkg := e.PackageName
				if pkg == "" {
					pkg = "-"
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", e.Env, e.Name, e.Command, pkg, e.Path)
			}
			return w.Flush()
		},
	}
	listCmd.Flags().BoolVarP(&listRuntime, "runtime", "r", false, "list autostart entries from the shared runtime environment")

	autostartCmd.AddCommand(enableCmd, disableCmd, listCmd)
	return autostartCmd
}

func waitAutostartDelay(ctx context.Context, delaySec int, gui bool) error {
	if delaySec <= 0 {
		return nil
	}
	timer := time.NewTimer(time.Duration(delaySec) * time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
	}
	if gui {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if aptruntime.HasDisplaySession() && aptruntime.EffectiveDBusSessionAddress() != "" {
				break
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(250 * time.Millisecond):
			}
		}
	}
	return nil
}

func resolveAutostartEnvLayout(useRuntime bool, target string) (*config.Manager, config.EnvLayout, error) {
	mgr, layout, err := resolveEnvLayout(useRuntime)
	if err != nil {
		return nil, config.EnvLayout{}, err
	}
	if useRuntime {
		return mgr, layout, nil
	}
	if desktop.TargetExistsInEnv(layout, target) {
		return mgr, layout, nil
	}
	if boundEnv := shim.LookupBinding(mgr.Paths.ShimsMapFile(), filepath.Base(target)); boundEnv == config.RuntimeEnvName {
		if rtLayout, rtErr := mgr.GetRuntime(); rtErr == nil && desktop.TargetExistsInEnv(rtLayout, target) {
			return mgr, rtLayout, nil
		}
	}
	if rtLayout, rtErr := mgr.GetRuntime(); rtErr == nil && desktop.TargetExistsInEnv(rtLayout, target) {
		return mgr, rtLayout, nil
	}
	return mgr, layout, nil
}

func findOwningPackageForTarget(layout config.EnvLayout, target string) string {
	store := db.NewStore(layout.DBDir)
	pkgs, err := store.ListInstalled()
	if err != nil {
		return ""
	}
	cleanBase := filepath.Base(target)
	wantDesktop := "/usr/share/applications/" + strings.TrimSuffix(cleanBase, ".desktop") + ".desktop"
	for pkgName := range pkgs {
		files, err := store.ReadFilesList(pkgName)
		if err != nil {
			continue
		}
		for _, f := range files {
			if f == wantDesktop || f == target ||
				((strings.HasPrefix(f, "/usr/bin/") || strings.HasPrefix(f, "/usr/local/bin/") || strings.HasPrefix(f, "/bin/")) && filepath.Base(f) == cleanBase) {
				return pkgName
			}
		}
	}
	return ""
}

func buildDoctorCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: "Diagnose host kernel capabilities, GLIBC baseline, shared runtime, and PATH shims",
		RunE: func(cmd *cobra.Command, args []string) error {
			paths, err := config.ResolvePaths()
			if err != nil {
				return err
			}
			mgr := config.NewManager(paths)
			caps := aptruntime.DetectCapabilities()
			libcPath, glibcVer, glibcErr := inspectHostGlibc()
			shims, _ := shim.ListShims(paths.BinDir())

			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "apt-local version : %s\n", version)
			fmt.Fprintf(out, "OS / Arch         : %s / amd64\n", caps.GOOS)
			fmt.Fprintf(out, "Data dir          : %s\n", paths.DataDir)
			fmt.Fprintf(out, "Shim PATH dir     : %s (%d shims)\n", paths.BinDir(), len(shims))
			if glibcErr == nil {
				fmt.Fprintf(out, "Host GLIBC        : %s (%s)\n", glibcVer, libcPath)
			} else {
				fmt.Fprintf(out, "Host GLIBC        : not detected (%v)\n", glibcErr)
			}
			if rt, rtErr := mgr.GetRuntime(); rtErr == nil {
				fmt.Fprintf(out, "Shared runtime    : %s (distro=%s, provides=%s)\n", rt.Config.Name, rt.Config.Distro, rt.Config.ProvidedGlibc)
			} else {
				fmt.Fprintf(out, "Shared runtime    : not installed\n")
			}
			fmt.Fprintf(out, "UserNS            : %v (%s)\n", caps.UserNS, caps.UserNSNote)
			fmt.Fprintf(out, "Kernel OverlayFS  : %v (%s)\n", caps.KernelOverlayFS, caps.OverlayNote)
			if compShell, compPath, ok := installedCompletionStatus(); ok {
				fmt.Fprintf(out, "Shell completion  : %s (%s)\n", compShell, compPath)
			} else {
				fmt.Fprintf(out, "Shell completion  : not installed (%s; run 'apt-local completion install')\n", compShell)
			}

			inPath := false
			for _, p := range filepath.SplitList(os.Getenv("PATH")) {
				if p == paths.BinDir() {
					inPath = true
					break
				}
			}
			if !inPath {
				fmt.Fprintf(out, "\nHint: add %q to your PATH to invoke installed commands directly.\n", paths.BinDir())
			}
			return nil
		},
	}
}

func executeCommand(ctx context.Context, useRuntime bool, backendOverride string, gui bool, command string, args []string, allowShimRoute bool) (int, error) {
	if aptruntime.ShouldForwardToHostBridge() {
		cwd, _ := os.Getwd()
		bridgeArgs := aptruntime.BuildBridgeRunArgs(useRuntime, backendOverride, gui, command, args)
		if handled, code, err := aptruntime.ExecViaHostBridge(ctx, bridgeArgs, cwd); handled {
			return code, err
		}
	}
	mgr, layout, err := resolveCommandEnvLayout(useRuntime, command, allowShimRoute)
	if err != nil {
		return 1, err
	}
	if !gui && aptruntime.HasDisplaySession() && aptruntime.ShouldAutoEnableGUI(layout, command) {
		gui = true
	}
	if gui {
		aptruntime.EnsureSecretService(mgr.Paths.DataDir)
	}
	preferred := layout.Config.Backend
	if backendOverride != "" {
		preferred = backendOverride
	}
	caps := aptruntime.DetectCapabilities()
	backend, err := aptruntime.SelectBackend(preferred, caps)
	if err != nil {
		return 1, err
	}
	aptruntime.Debugf("executeCommand env=%s mode=%s backend=%s cmd=%q", layout.Config.Name, layout.Config.Mode, backend.Name(), command)
	cwd, _ := os.Getwd()
	_ = mgr
	return backend.Exec(ctx, aptruntime.ExecSpec{
		Layout:         layout,
		Command:        command,
		Args:           args,
		Cwd:            cwd,
		Interactive:    true,
		GUIPassthrough: gui,
	})
}

func resolveCommandEnvLayout(useRuntime bool, command string, allowShimRoute bool) (*config.Manager, config.EnvLayout, error) {
	mgr, layout, err := resolveEnvLayout(useRuntime)
	if err != nil {
		return nil, config.EnvLayout{}, err
	}
	if !allowShimRoute || useRuntime {
		return mgr, layout, nil
	}
	if !commandExistsInRootFS(layout.RootFS, command) {
		if boundEnv := shim.LookupBinding(mgr.Paths.ShimsMapFile(), filepath.Base(command)); boundEnv == config.RuntimeEnvName {
			if rtLayout, rtErr := mgr.GetRuntime(); rtErr == nil {
				return mgr, rtLayout, nil
			}
		}
	}
	return mgr, layout, nil
}

func commandExistsInRootFS(rootfs, command string) bool {
	if command == "" {
		return false
	}
	if strings.HasPrefix(command, "/") {
		rel := strings.TrimPrefix(command, "/")
		_, err := os.Lstat(filepath.Join(rootfs, filepath.FromSlash(rel)))
		return err == nil
	}
	resolved := aptruntime.ResolveCommandInRootFS(rootfs, command)
	return resolved != command
}

func newEnvManager() (*config.Manager, error) {
	paths, err := config.ResolvePaths()
	if err != nil {
		return nil, err
	}
	return config.NewManager(paths), nil
}

func resolveEnvLayout(useRuntime bool) (*config.Manager, config.EnvLayout, error) {
	mgr, err := newEnvManager()
	if err != nil {
		return nil, config.EnvLayout{}, err
	}
	layout, err := mgr.ResolveEnv(useRuntime)
	return mgr, layout, err
}
