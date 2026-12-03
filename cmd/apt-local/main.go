package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/apt-local/apt-local/internal/bundle"
	"github.com/apt-local/apt-local/internal/config"
	"github.com/apt-local/apt-local/internal/db"
	"github.com/apt-local/apt-local/internal/deb"
	"github.com/apt-local/apt-local/internal/desktop"
	"github.com/apt-local/apt-local/internal/maintainer"
	"github.com/apt-local/apt-local/internal/repo"
	aptruntime "github.com/apt-local/apt-local/internal/runtime"
	"github.com/apt-local/apt-local/internal/service"
	"github.com/apt-local/apt-local/internal/shim"
	"github.com/apt-local/apt-local/internal/solver"
)

var version = "0.1.0-dev"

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
		}
	}

	if shimmedCmd, ok := shim.ResolveArgv0(os.Args[0]); ok {
		code, err := executeCommand(context.Background(), "", "", false, shimmedCmd, os.Args[1:])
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
	rootCmd := &cobra.Command{
		Use:           "apt-local",
		Short:         "Rootless userspace DEB package manager for air-gapped Debian/Ubuntu amd64",
		Version:       version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	rootCmd.AddCommand(
		buildEnvCmd(),
		buildInstallCmd(),
		buildRemoveCmd(),
		buildPurgeCmd(),
		buildAutoremoveCmd(),
		buildListCmd(),
		buildInfoCmd(),
		buildFilesCmd(),
		buildRunCmd(),
		buildShellCmd(),
		buildSnapshotCmd(),
		buildBundleCmd(),
		buildServiceCmd(),
		buildDesktopCmd(),
		buildInternalServiceRunCmd(),
		buildDoctorCmd(),
	)
	return rootCmd
}

func buildEnvCmd() *cobra.Command {
	envCmd := &cobra.Command{
		Use:   "env",
		Short: "Manage apt-local userspace environments",
	}

	var mode, distro, backend string
	createCmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Create a new userspace environment",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, err := newEnvManager()
			if err != nil {
				return err
			}
			layout, err := mgr.Create(args[0], mode, distro, backend)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Created environment %q (mode=%s, backend=%s) at %s\n",
				layout.Config.Name, layout.Config.Mode, layout.Config.Backend, layout.BaseDir)
			return nil
		},
	}
	createCmd.Flags().StringVar(&mode, "mode", config.ModeHostAware, "environment mode: host-aware or isolated")
	createCmd.Flags().StringVar(&distro, "distro", "", "target Debian/Ubuntu codename (e.g. noble, bookworm)")
	createCmd.Flags().StringVar(&backend, "backend", config.BackendAuto, "runtime backend: auto, userns, proot, or prefix")

	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List configured environments",
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, err := newEnvManager()
			if err != nil {
				return err
			}
			envs, err := mgr.List()
			if err != nil {
				return err
			}
			active := mgr.ActiveName()
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 2, 2, ' ', 0)
			fmt.Fprintln(w, "ACTIVE\tNAME\tMODE\tDISTRO\tBACKEND")
			for _, e := range envs {
				mark := ""
				if e.Name == active {
					mark = "*"
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", mark, e.Name, e.Mode, e.Distro, e.Backend)
			}
			return w.Flush()
		},
	}

	useCmd := &cobra.Command{
		Use:   "use <name>",
		Short: "Set the active environment",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, err := newEnvManager()
			if err != nil {
				return err
			}
			if err := mgr.SetActive(args[0]); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Active environment set to %q\n", args[0])
			return nil
		},
	}

	deleteCmd := &cobra.Command{
		Use:   "delete <name>",
		Short: "Delete an environment and its rootfs",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, err := newEnvManager()
			if err != nil {
				return err
			}
			if err := mgr.Delete(args[0]); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Deleted environment %q\n", args[0])
			return nil
		},
	}

	var varsEnv string
	var includeDev bool
	varsCmd := &cobra.Command{
		Use:   "vars",
		Short: "Print shell export statements for PATH and optional dev/prefix library variables",
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, layout, err := resolveEnvLayout(varsEnv)
			if err != nil {
				return err
			}
			for _, kv := range aptruntime.PrefixEnvVars(layout.RootFS, mgr.Paths.BinDir(), includeDev) {
				eq := strings.IndexByte(kv, '=')
				if eq > 0 {
					fmt.Fprintf(cmd.OutOrStdout(), "export %s=%q\n", kv[:eq], kv[eq+1:])
				}
			}
			return nil
		},
	}
	varsCmd.Flags().StringVar(&varsEnv, "env", "", "target environment name")
	varsCmd.Flags().BoolVar(&includeDev, "dev", false, "include PKG_CONFIG_PATH, CPATH, LIBRARY_PATH, and CMAKE_PREFIX_PATH")

	var bsEnv, bsDistro, bsBackend string
	var bsForceABI, bsSkipScripts bool
	bootstrapCmd := &cobra.Command{
		Use:   "bootstrap <bundle.tar.zst | deb-dir>",
		Short: "Create and populate an isolated environment from an offline bundle or .deb directory",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if bsEnv == "" {
				bsEnv = "isolated"
			}
			mgr, err := newEnvManager()
			if err != nil {
				return err
			}
			layout, err := mgr.Get(bsEnv)
			if err != nil {
				layout, err = mgr.Create(bsEnv, config.ModeIsolated, bsDistro, bsBackend)
				if err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), "Created isolated environment %q at %s\n", layout.Config.Name, layout.BaseDir)
			} else if layout.Config.Mode != config.ModeIsolated {
				return fmt.Errorf("environment %q already exists with mode=%s (expected isolated)", bsEnv, layout.Config.Mode)
			}

			src := args[0]
			info, err := os.Stat(src)
			if err != nil {
				return err
			}
			if info.IsDir() {
				debs, err := filepath.Glob(filepath.Join(src, "*.deb"))
				if err != nil || len(debs) == 0 {
					return fmt.Errorf("no .deb files found in directory %s", src)
				}
				return installLocalDebs(cmd, mgr, layout, debs, nil, bsForceABI, bsSkipScripts)
			}
			return installBundle(cmd, mgr, layout, src, bsForceABI, bsSkipScripts)
		},
	}
	bootstrapCmd.Flags().StringVar(&bsEnv, "env", "isolated", "isolated environment name")
	bootstrapCmd.Flags().StringVar(&bsDistro, "distro", "", "distro codename label")
	bootstrapCmd.Flags().StringVar(&bsBackend, "backend", config.BackendAuto, "runtime backend: auto, userns, proot, or prefix")
	bootstrapCmd.Flags().BoolVar(&bsForceABI, "force-abi", false, "bypass GLIBC check")
	bootstrapCmd.Flags().BoolVar(&bsSkipScripts, "skip-scripts", false, "skip maintainer scripts")

	envCmd.AddCommand(createCmd, listCmd, useCmd, deleteCmd, varsCmd, bootstrapCmd)
	return envCmd
}

func buildInstallCmd() *cobra.Command {
	var envName, bundlePath string
	var forceABI, skipScripts bool
	cmd := &cobra.Command{
		Use:   "install [deb-files...]",
		Short: "Install local .deb packages or an offline .bundle.tar.zst into an environment",
		RunE: func(cmd *cobra.Command, args []string) error {
			if bundlePath == "" && len(args) == 0 {
				return fmt.Errorf("specify one or more .deb files or --bundle <file.bundle.tar.zst>")
			}
			mgr, layout, err := resolveEnvLayout(envName)
			if err != nil {
				return err
			}
			if bundlePath != "" {
				return installBundle(cmd, mgr, layout, bundlePath, forceABI, skipScripts)
			}
			return installLocalDebs(cmd, mgr, layout, args, nil, forceABI, skipScripts)
		},
	}
	cmd.Flags().StringVar(&envName, "env", "", "target environment name")
	cmd.Flags().StringVar(&bundlePath, "bundle", "", "offline bundle (.bundle.tar.zst) created by bundle pack")
	cmd.Flags().BoolVar(&forceABI, "force-abi", false, "bypass GLIBC host compatibility check")
	cmd.Flags().BoolVar(&skipScripts, "skip-scripts", false, "skip dpkg preinst/postinst maintainer scripts")
	return cmd
}

func installBundle(cmd *cobra.Command, mgr *config.Manager, layout config.EnvLayout, bundlePath string, forceABI, skipScripts bool) error {
	stageDir, err := os.MkdirTemp("", "apt-local-bundle-*")
	if err != nil {
		return fmt.Errorf("create temp dir for bundle: %w", err)
	}
	defer os.RemoveAll(stageDir)

	manifest, debPaths, err := bundle.Extract(bundlePath, stageDir)
	if err != nil {
		return err
	}
	if manifest.Mode != "" && manifest.Mode != layout.Config.Mode {
		return fmt.Errorf("bundle mode is %q but environment %q is %q; create or select a matching environment",
			manifest.Mode, layout.Config.Name, layout.Config.Mode)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Loaded offline bundle (%d packages, mode=%s)\n", len(manifest.Packages), manifest.Mode)
	return installLocalDebs(cmd, mgr, layout, debPaths, manifest.Roots, forceABI, skipScripts)
}

func installLocalDebs(cmd *cobra.Command, mgr *config.Manager, layout config.EnvLayout, debPaths []string, explicitRoots []string, forceABI, skipScripts bool) error {
	var pool []solver.Candidate
	var allNames []string
	inspected := make(map[string]deb.PackageFile)

	for _, p := range debPaths {
		pkg, err := deb.InspectFile(p)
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
	}

	roots := explicitRoots
	if len(roots) == 0 {
		roots = allNames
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
		if !forceABI {
			_, hostGlibc, _ = deb.InspectHostGlibc()
		}
	}

	plan := solver.Resolve(roots, solver.Options{
		TargetArch: layout.Config.Arch,
		HostGlibc:  hostGlibc,
		HostPkgs:   hostPkgs,
		UserPkgs:   userPkgs,
		Pool:       pool,
	})
	if !plan.OK() {
		var msgs []string
		for _, m := range plan.Missing {
			msgs = append(msgs, "missing dependency: "+m.String())
		}
		for _, c := range plan.Conflicts {
			msgs = append(msgs, "conflict: "+c.Reason)
		}
		return fmt.Errorf("dependency resolution failed:\n  %s", strings.Join(msgs, "\n  "))
	}

	rootSet := make(map[string]bool, len(roots))
	for _, r := range roots {
		rootSet[r] = true
	}

	var backend aptruntime.Backend
	if !skipScripts {
		caps := aptruntime.DetectCapabilitiesWithLibexec(mgr.Paths.LibexecDir(version))
		b, bErr := aptruntime.SelectBackend(layout.Config.Backend, caps)
		if bErr == nil && b.Name() != "prefix" {
			backend = b
		}
	}

	selfExe, _ := os.Executable()
	var totalShims []string
	var totalServices []string
	var totalDesktops []string
	var warnedPrefix bool

	for _, cand := range plan.InstallOrder {
		pkgName := cand.Meta.Package
		key := pkgName + "=" + cand.Meta.Version
		pkg := inspected[key]
		hasScripts := len(pkg.Control.Scripts["preinst"]) > 0 || len(pkg.Control.Scripts["postinst"]) > 0

		oldPkg, isUpgrade := userPkgs[pkgName]
		var oldFiles []string
		if isUpgrade {
			oldFiles, _ = store.ReadFilesList(pkgName)
			if backend != nil {
				if err := maintainer.RunScript(cmd.Context(), backend, layout, pkgName, "prerm", nil, "upgrade", cand.Meta.Version); err != nil {
					return err
				}
				if err := maintainer.RunScript(cmd.Context(), backend, layout, pkgName, "preinst", pkg.Control.Scripts["preinst"], "upgrade", oldPkg.Meta.Version); err != nil {
					return err
				}
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Upgrading %s (%s -> %s) in %s...\n",
				pkgName, oldPkg.Meta.Version, cand.Meta.Version, layout.Config.Name)
		} else {
			if backend != nil {
				if err := maintainer.RunScript(cmd.Context(), backend, layout, pkgName, "preinst", pkg.Control.Scripts["preinst"], "install"); err != nil {
					return err
				}
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Unpacking %s (%s) into %s...\n",
				pkgName, cand.Meta.Version, layout.Config.Name)
		}

		if backend == nil && !skipScripts && hasScripts && !warnedPrefix {
			fmt.Fprintln(cmd.ErrOrStderr(), "Warning: neither UserNS nor PRoot backend is active; skipping dpkg maintainer scripts (preinst/postinst)")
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
			if len(pkg.Control.Scripts["postinst"]) > 0 {
				fmt.Fprintf(cmd.OutOrStdout(), "Configuring %s (%s)...\n", pkgName, cand.Meta.Version)
				oldArg := ""
				if isUpgrade {
					oldArg = oldPkg.Meta.Version
				}
				if err := maintainer.RunScript(cmd.Context(), backend, layout, pkgName, "postinst", pkg.Control.Scripts["postinst"], "configure", oldArg); err != nil {
					_ = store.SetPackageStatus(pkgName, "install ok half-configured")
					return err
				}
				if err := store.SetPackageStatus(pkgName, "install ok installed"); err != nil {
					return err
				}
			}
			if isUpgrade {
				_ = maintainer.RunScript(cmd.Context(), backend, layout, pkgName, "postrm", nil, "upgrade", cand.Meta.Version)
			}
		}

		if selfExe != "" {
			shims, err := shim.SyncPackageShims(mgr.Paths.BinDir(), layout.RootFS, selfExe, res.Files)
			if err != nil {
				return err
			}
			totalShims = append(totalShims, shims...)

			exportedApps, err := desktop.ExportFromFiles(layout, selfExe, pkgName, res.Files)
			if err != nil {
				return err
			}
			totalDesktops = append(totalDesktops, exportedApps...)
		}

		if units, err := service.RegisterFromFiles(layout.DBDir, layout.RootFS, pkgName, res.Files); err == nil {
			for _, u := range units {
				totalServices = append(totalServices, u.Name)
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
	if len(totalServices) > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "Registered services (start via 'apt-local service start <name>'): %s\n", strings.Join(totalServices, ", "))
	}
	if len(totalDesktops) > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "Exported desktop entries: %s\n", strings.Join(totalDesktops, ", "))
	}
	return nil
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

func buildRemoveCmd() *cobra.Command {
	var envName string
	var skipScripts, force bool
	cmd := &cobra.Command{
		Use:   "remove <packages...>",
		Short: "Remove packages from an environment (preserving conffiles)",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return uninstallPackages(cmd, envName, args, false, force, skipScripts)
		},
	}
	cmd.Flags().StringVar(&envName, "env", "", "target environment name")
	cmd.Flags().BoolVar(&skipScripts, "skip-scripts", false, "skip dpkg prerm/postrm maintainer scripts")
	cmd.Flags().BoolVar(&force, "force", false, "ignore reverse dependency checks")
	return cmd
}

func buildPurgeCmd() *cobra.Command {
	var envName string
	var skipScripts, force bool
	cmd := &cobra.Command{
		Use:   "purge <packages...>",
		Short: "Purge packages and their conffiles from an environment",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return uninstallPackages(cmd, envName, args, true, force, skipScripts)
		},
	}
	cmd.Flags().StringVar(&envName, "env", "", "target environment name")
	cmd.Flags().BoolVar(&skipScripts, "skip-scripts", false, "skip dpkg prerm/postrm maintainer scripts")
	cmd.Flags().BoolVar(&force, "force", false, "ignore reverse dependency checks")
	return cmd
}

func buildAutoremoveCmd() *cobra.Command {
	var envName string
	var skipScripts, purge bool
	cmd := &cobra.Command{
		Use:   "autoremove",
		Short: "Remove orphaned dependency packages that are no longer required",
		RunE: func(cmd *cobra.Command, args []string) error {
			_, layout, err := resolveEnvLayout(envName)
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
			return uninstallPackages(cmd, envName, orphans, purge, true, skipScripts)
		},
	}
	cmd.Flags().StringVar(&envName, "env", "", "target environment name")
	cmd.Flags().BoolVar(&purge, "purge", false, "also purge conffiles of orphaned packages")
	cmd.Flags().BoolVar(&skipScripts, "skip-scripts", false, "skip dpkg prerm/postrm maintainer scripts")
	return cmd
}

func uninstallPackages(cmd *cobra.Command, envName string, pkgNames []string, purge, force, skipScripts bool) error {
	mgr, layout, err := resolveEnvLayout(envName)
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
		caps := aptruntime.DetectCapabilitiesWithLibexec(mgr.Paths.LibexecDir(version))
		if b, bErr := aptruntime.SelectBackend(layout.Config.Backend, caps); bErr == nil && b.Name() != "prefix" {
			backend = b
		}
	}

	for _, pkgName := range pkgNames {
		pkgEntry, ok := allPkgs[pkgName]
		if !ok {
			return fmt.Errorf("package %q is not installed in environment %q", pkgName, layout.Config.Name)
		}
		wasInstalled := strings.Contains(pkgEntry.Meta.Status, "installed") || strings.Contains(pkgEntry.Meta.Status, "unpacked") || strings.Contains(pkgEntry.Meta.Status, "half-configured")

		if backend != nil && wasInstalled {
			if err := maintainer.RunScript(cmd.Context(), backend, layout, pkgName, "prerm", nil, "remove"); err != nil {
				return err
			}
		}
		if units, err := service.ListUnits(layout.DBDir); err == nil {
			for _, u := range units {
				if u.Package == pkgName {
					_ = service.Stop(layout, u.Name)
				}
			}
		}
		service.RemovePackageUnits(layout.DBDir, pkgName)
		desktop.RemovePackageExports(layout.InfoDir, pkgName)

		files, err := store.ReadFilesList(pkgName)
		if err != nil {
			return err
		}
		conffiles, _ := store.ReadConffiles(pkgName)
		var preserveSet map[string]bool
		if !purge && len(conffiles) > 0 {
			preserveSet = make(map[string]bool, len(conffiles))
			for _, cf := range conffiles {
				preserveSet[cf] = true
			}
		}

		shim.RemovePackageShims(mgr.Paths.BinDir(), files)
		removeTrackedFiles(layout.RootFS, files, preserveSet)
		if purge {
			removeTrackedFiles(layout.RootFS, conffiles, nil)
			if backend != nil {
				if err := maintainer.RunScript(cmd.Context(), backend, layout, pkgName, "postrm", nil, "purge"); err != nil {
					return err
				}
			}
			if err := store.RecordPurge(pkgName); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Purged %s from %s\n", pkgName, layout.Config.Name)
		} else {
			if backend != nil && wasInstalled {
				if err := maintainer.RunScript(cmd.Context(), backend, layout, pkgName, "postrm", nil, "remove"); err != nil {
					return err
				}
			}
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
	var envName string
	cmd := &cobra.Command{
		Use:   "info <package>",
		Short: "Show metadata, dependencies, and reverse dependencies of an installed package",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, layout, err := resolveEnvLayout(envName)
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
	cmd.Flags().StringVar(&envName, "env", "", "target environment name")
	return cmd
}

func buildFilesCmd() *cobra.Command {
	var envName string
	cmd := &cobra.Command{
		Use:   "files <package>",
		Short: "List files installed by a package in the environment",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, layout, err := resolveEnvLayout(envName)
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
	cmd.Flags().StringVar(&envName, "env", "", "target environment name")
	return cmd
}

func buildListCmd() *cobra.Command {
	var envName string
	var includeHost bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List installed packages in an environment",
		RunE: func(cmd *cobra.Command, args []string) error {
			_, layout, err := resolveEnvLayout(envName)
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
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", p.Meta.Package, p.Meta.Version, p.Meta.Architecture, p.Source)
			}
			return w.Flush()
		},
	}
	cmd.Flags().StringVar(&envName, "env", "", "target environment name")
	cmd.Flags().BoolVar(&includeHost, "all", false, "include host baseline packages in host-aware mode")
	return cmd
}

func buildRunCmd() *cobra.Command {
	var envName, backend string
	var gui bool
	cmd := &cobra.Command{
		Use:   "run <command> [args...]",
		Short: "Run a command inside the virtualized environment",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			code, err := executeCommand(cmd.Context(), envName, backend, gui, args[0], args[1:])
			if err != nil {
				return err
			}
			if code != 0 {
				os.Exit(code)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&envName, "env", "", "target environment name")
	cmd.Flags().StringVar(&backend, "backend", "", "override runtime backend (auto, userns, prefix)")
	cmd.Flags().BoolVar(&gui, "gui", false, "enable X11/Wayland/D-Bus/GPU device passthrough")
	return cmd
}

func buildShellCmd() *cobra.Command {
	var envName, backend string
	var gui bool
	cmd := &cobra.Command{
		Use:   "shell",
		Short: "Open an interactive shell inside the environment",
		RunE: func(cmd *cobra.Command, args []string) error {
			shell := os.Getenv("SHELL")
			if shell == "" {
				shell = "/bin/bash"
			}
			code, err := executeCommand(cmd.Context(), envName, backend, gui, shell, nil)
			if err != nil {
				return err
			}
			if code != 0 {
				os.Exit(code)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&envName, "env", "", "target environment name")
	cmd.Flags().StringVar(&backend, "backend", "", "override runtime backend (auto, userns, prefix)")
	cmd.Flags().BoolVar(&gui, "gui", false, "enable X11/Wayland/D-Bus/GPU device passthrough")
	return cmd
}

func buildSnapshotCmd() *cobra.Command {
	snapCmd := &cobra.Command{
		Use:   "snapshot",
		Short: "Export host/env baseline snapshots for air-gapped dependency packing",
	}
	var envName string
	exportCmd := &cobra.Command{
		Use:   "export <output-file>",
		Short: "Export installed package baseline + GLIBC version to a snapshot file",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, layout, err := resolveEnvLayout(envName)
			if err != nil {
				return err
			}
			_, hostGlibc, _ := deb.InspectHostGlibc()
			snap, err := db.ExportSnapshot(db.HostStatusPath, db.NewStore(layout.DBDir), hostGlibc)
			if err != nil {
				return err
			}
			if err := db.WriteSnapshot(args[0], snap); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Exported snapshot (arch=%s, host_glibc=%s) to %s\n",
				snap.Arch, snap.HostGlibc, args[0])
			return nil
		},
	}
	exportCmd.Flags().StringVar(&envName, "env", "", "environment name to include in snapshot")
	snapCmd.AddCommand(exportCmd)
	return snapCmd
}

func buildBundleCmd() *cobra.Command {
	bundleCmd := &cobra.Command{
		Use:   "bundle",
		Short: "Pack online dependency closures and install air-gapped offline bundles",
	}

	var outPath, distro, mode, snapshotPath string
	var sourceLines, keyrings []string
	var allowUnsigned, insecureTLS bool
	var workers int

	packCmd := &cobra.Command{
		Use:   "pack <packages...>",
		Short: "Resolve and pack packages (plus dependencies) into an offline .bundle.tar.zst",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			paths, err := config.ResolvePaths()
			if err != nil {
				return err
			}
			var sources []repo.Source
			for _, line := range sourceLines {
				src, err := repo.ParseSourceLine(line)
				if err != nil {
					return err
				}
				sources = append(sources, src)
			}
			if outPath == "" {
				outPath = args[0] + ".bundle.tar.zst"
			}
			manifest, err := bundle.Pack(cmd.Context(), bundle.PackOptions{
				Mode:         mode,
				Distro:       distro,
				Roots:        args,
				Sources:      sources,
				SnapshotPath: snapshotPath,
				CacheDir:     filepath.Join(paths.CacheDir, "archives"),
				OutputPath:   outPath,
				Workers:      workers,
				ClientOpts: repo.ClientOptions{
					KeyringPaths:  keyrings,
					AllowUnsigned: allowUnsigned,
					InsecureTLS:   insecureTLS,
				},
			})
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Packed %d packages into %s (mode=%s, distro=%s)\n",
				len(manifest.Packages), outPath, manifest.Mode, manifest.Distro)
			return nil
		},
	}
	packCmd.Flags().StringVarP(&outPath, "output", "o", "", "output bundle file (.bundle.tar.zst)")
	packCmd.Flags().StringVar(&distro, "distro", "bookworm", "preset Debian/Ubuntu codename (bookworm, bullseye, trixie, focal, jammy, noble)")
	packCmd.Flags().StringVar(&mode, "mode", config.ModeHostAware, "target mode: host-aware or isolated")
	packCmd.Flags().StringVar(&snapshotPath, "against", "", "host snapshot file from air-gapped machine (host-aware delta packing)")
	packCmd.Flags().StringArrayVar(&sourceLines, "source", nil, "custom APT source line (repeatable)")
	packCmd.Flags().StringArrayVar(&keyrings, "keyring", nil, "PGP keyring file path (repeatable)")
	packCmd.Flags().BoolVar(&allowUnsigned, "allow-unsigned", false, "allow repositories without GPG verification")
	packCmd.Flags().BoolVar(&insecureTLS, "insecure-tls", false, "skip TLS verification")
	packCmd.Flags().IntVar(&workers, "workers", 4, "concurrent download workers")

	inspectCmd := &cobra.Command{
		Use:   "inspect <bundle.tar.zst>",
		Short: "Inspect manifest and package list inside an offline bundle",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			m, err := bundle.Inspect(args[0])
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Format Version : %d\n", m.FormatVersion)
			fmt.Fprintf(out, "Mode / Distro  : %s / %s (%s)\n", m.Mode, m.Distro, m.Arch)
			fmt.Fprintf(out, "Roots          : %s\n", strings.Join(m.Roots, ", "))
			if m.AgainstHostGlibc != "" {
				fmt.Fprintf(out, "Target GLIBC   : %s\n", m.AgainstHostGlibc)
			}
			fmt.Fprintf(out, "Packages (%d):\n", len(m.Packages))
			for _, p := range m.Packages {
				fmt.Fprintf(out, "  - %s %s (%s, %d bytes)\n", p.Package, p.Version, p.Architecture, p.Size)
			}
			return nil
		},
	}

	var envName string
	var forceABI, skipScripts bool
	installCmd := &cobra.Command{
		Use:   "install <bundle.tar.zst>",
		Short: "Install an offline bundle into an environment",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, layout, err := resolveEnvLayout(envName)
			if err != nil {
				return err
			}
			return installBundle(cmd, mgr, layout, args[0], forceABI, skipScripts)
		},
	}
	installCmd.Flags().StringVar(&envName, "env", "", "target environment name")
	installCmd.Flags().BoolVar(&forceABI, "force-abi", false, "bypass GLIBC host compatibility check")
	installCmd.Flags().BoolVar(&skipScripts, "skip-scripts", false, "skip dpkg preinst/postinst maintainer scripts")

	bundleCmd.AddCommand(packCmd, inspectCmd, installCmd)
	return bundleCmd
}

func buildServiceCmd() *cobra.Command {
	svcCmd := &cobra.Command{
		Use:   "service",
		Short: "Manage userspace daemon services extracted from installed .deb packages",
	}

	var envName string
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List registered services and their status",
		RunE: func(cmd *cobra.Command, args []string) error {
			_, layout, err := resolveEnvLayout(envName)
			if err != nil {
				return err
			}
			units, err := service.ListUnits(layout.DBDir)
			if err != nil {
				return err
			}
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 2, 2, ' ', 0)
			fmt.Fprintln(w, "SERVICE\tPACKAGE\tSTATUS\tPID\tEXEC")
			for _, u := range units {
				st := service.GetStatus(layout, u)
				state := "stopped"
				pidStr := "-"
				if st.Running {
					state = "running"
					pidStr = fmt.Sprintf("%d", st.PID)
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", u.Name, u.Package, state, pidStr, strings.Join(u.ExecStart, " "))
			}
			return w.Flush()
		},
	}
	listCmd.Flags().StringVar(&envName, "env", "", "target environment name")

	var startEnv string
	startCmd := &cobra.Command{
		Use:   "start <service>",
		Short: "Start a registered service in the background",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, layout, err := resolveEnvLayout(startEnv)
			if err != nil {
				return err
			}
			selfExe, err := os.Executable()
			if err != nil {
				return err
			}
			pid, err := service.StartDetached(layout, selfExe, args[0])
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Started service %q (pid=%d, log=%s)\n",
				args[0], pid, service.LogFilePath(layout, args[0]))
			return nil
		},
	}
	startCmd.Flags().StringVar(&startEnv, "env", "", "target environment name")

	var stopEnv string
	stopCmd := &cobra.Command{
		Use:   "stop <service>",
		Short: "Stop a running service",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, layout, err := resolveEnvLayout(stopEnv)
			if err != nil {
				return err
			}
			if err := service.Stop(layout, args[0]); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Stopped service %q\n", args[0])
			return nil
		},
	}
	stopCmd.Flags().StringVar(&stopEnv, "env", "", "target environment name")

	var restartEnv string
	restartCmd := &cobra.Command{
		Use:   "restart <service>",
		Short: "Restart a service",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, layout, err := resolveEnvLayout(restartEnv)
			if err != nil {
				return err
			}
			_ = service.Stop(layout, args[0])
			selfExe, err := os.Executable()
			if err != nil {
				return err
			}
			pid, err := service.StartDetached(layout, selfExe, args[0])
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Restarted service %q (pid=%d)\n", args[0], pid)
			return nil
		},
	}
	restartCmd.Flags().StringVar(&restartEnv, "env", "", "target environment name")

	var logsEnv string
	var logLines int
	logsCmd := &cobra.Command{
		Use:   "logs <service>",
		Short: "Show recent logs from a service",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, layout, err := resolveEnvLayout(logsEnv)
			if err != nil {
				return err
			}
			txt, err := service.TailLogs(layout, args[0], logLines)
			if err != nil {
				return err
			}
			fmt.Fprint(cmd.OutOrStdout(), txt)
			return nil
		},
	}
	logsCmd.Flags().StringVar(&logsEnv, "env", "", "target environment name")
	logsCmd.Flags().IntVarP(&logLines, "lines", "n", 50, "number of trailing lines to show")

	var runEnv string
	runSvcCmd := &cobra.Command{
		Use:   "run <service>",
		Short: "Run a service in the foreground",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, layout, err := resolveEnvLayout(runEnv)
			if err != nil {
				return err
			}
			unit, err := service.LoadUnit(layout.DBDir, args[0])
			if err != nil {
				return err
			}
			caps := aptruntime.DetectCapabilitiesWithLibexec(mgr.Paths.LibexecDir(version))
			backend, err := aptruntime.SelectBackend(layout.Config.Backend, caps)
			if err != nil {
				return err
			}
			return service.RunForeground(cmd.Context(), layout, backend, unit)
		},
	}
	runSvcCmd.Flags().StringVar(&runEnv, "env", "", "target environment name")

	var exportEnv string
	exportSystemdCmd := &cobra.Command{
		Use:   "export-systemd <service>",
		Short: "Export a systemd --user unit wrapper for host user session autostart",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, layout, err := resolveEnvLayout(exportEnv)
			if err != nil {
				return err
			}
			unit, err := service.LoadUnit(layout.DBDir, args[0])
			if err != nil {
				return err
			}
			selfExe, err := os.Executable()
			if err != nil {
				return err
			}
			outFile, err := service.ExportSystemdUserUnit(mgr.Paths, layout, selfExe, unit)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Exported systemd user unit: %s\nEnable with: systemctl --user daemon-reload && systemctl --user enable --now %s\n",
				outFile, filepath.Base(outFile))
			return nil
		},
	}
	exportSystemdCmd.Flags().StringVar(&exportEnv, "env", "", "target environment name")

	svcCmd.AddCommand(listCmd, startCmd, stopCmd, restartCmd, logsCmd, runSvcCmd, exportSystemdCmd)
	return svcCmd
}

func buildInternalServiceRunCmd() *cobra.Command {
	var envName string
	cmd := &cobra.Command{
		Use:    "__internal-service-run <service>",
		Hidden: true,
		Args:   cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, layout, err := resolveEnvLayout(envName)
			if err != nil {
				return err
			}
			unit, err := service.LoadUnit(layout.DBDir, args[0])
			if err != nil {
				return err
			}
			caps := aptruntime.DetectCapabilitiesWithLibexec(mgr.Paths.LibexecDir(version))
			backend, err := aptruntime.SelectBackend(layout.Config.Backend, caps)
			if err != nil {
				return err
			}
			return service.RunForeground(cmd.Context(), layout, backend, unit)
		},
	}
	cmd.Flags().StringVar(&envName, "env", "", "environment name")
	return cmd
}

func buildDesktopCmd() *cobra.Command {
	desktopCmd := &cobra.Command{
		Use:   "desktop",
		Short: "Manage exported GUI .desktop entries and icons",
	}

	var listEnv string
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List exported .desktop entries for an environment",
		RunE: func(cmd *cobra.Command, args []string) error {
			_, layout, err := resolveEnvLayout(listEnv)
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
	listCmd.Flags().StringVar(&listEnv, "env", "", "target environment name")

	var syncEnv string
	syncCmd := &cobra.Command{
		Use:   "sync",
		Short: "Re-export .desktop entries and icons for all installed packages",
		RunE: func(cmd *cobra.Command, args []string) error {
			_, layout, err := resolveEnvLayout(syncEnv)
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
	syncCmd.Flags().StringVar(&syncEnv, "env", "", "target environment name")

	var cleanEnv string
	cleanCmd := &cobra.Command{
		Use:   "clean",
		Short: "Remove all exported .desktop entries and icons for an environment",
		RunE: func(cmd *cobra.Command, args []string) error {
			_, layout, err := resolveEnvLayout(cleanEnv)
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
	cleanCmd.Flags().StringVar(&cleanEnv, "env", "", "target environment name")

	desktopCmd.AddCommand(listCmd, syncCmd, cleanCmd)
	return desktopCmd
}

func buildDoctorCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: "Diagnose host kernel capabilities, GLIBC baseline, and PATH shims",
		RunE: func(cmd *cobra.Command, args []string) error {
			paths, err := config.ResolvePaths()
			if err != nil {
				return err
			}
			mgr := config.NewManager(paths)
			caps := aptruntime.DetectCapabilitiesWithLibexec(paths.LibexecDir(version))
			libcPath, glibcVer, glibcErr := deb.InspectHostGlibc()
			shims, _ := shim.ListShims(paths.BinDir())

			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "apt-local version : %s\n", version)
			fmt.Fprintf(out, "OS / Arch         : %s / amd64\n", caps.GOOS)
			fmt.Fprintf(out, "Active env        : %s\n", mgr.ActiveName())
			fmt.Fprintf(out, "Data dir          : %s\n", paths.DataDir)
			fmt.Fprintf(out, "Shim PATH dir     : %s (%d shims)\n", paths.BinDir(), len(shims))
			if glibcErr == nil {
				fmt.Fprintf(out, "Host GLIBC        : %s (%s)\n", glibcVer, libcPath)
			} else {
				fmt.Fprintf(out, "Host GLIBC        : not detected (%v)\n", glibcErr)
			}
			fmt.Fprintf(out, "UserNS            : %v (%s)\n", caps.UserNS, caps.UserNSNote)
			fmt.Fprintf(out, "Kernel OverlayFS  : %v (%s)\n", caps.KernelOverlayFS, caps.OverlayNote)
			fmt.Fprintf(out, "/dev/fuse         : %v\n", caps.FUSEDevice)
			fmt.Fprintf(out, "ptrace allowed    : %v\n", caps.PtraceAllowed)
			fmt.Fprintf(out, "Embedded PRoot    : %v (resolved: %s)\n", caps.EmbeddedPRoot, caps.PRootPath)
			fmt.Fprintf(out, "Embedded FuseOvl  : %v (resolved: %s)\n", caps.EmbeddedFuseOvl, caps.FuseOverlayPath)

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

func executeCommand(ctx context.Context, envName, backendOverride string, gui bool, command string, args []string) (int, error) {
	mgr, layout, err := resolveEnvLayout(envName)
	if err != nil {
		return 1, err
	}
	preferred := layout.Config.Backend
	if backendOverride != "" {
		preferred = backendOverride
	}
	caps := aptruntime.DetectCapabilitiesWithLibexec(mgr.Paths.LibexecDir(version))
	backend, err := aptruntime.SelectBackend(preferred, caps)
	if err != nil {
		return 1, err
	}
	cwd, _ := os.Getwd()
	return backend.Exec(ctx, aptruntime.ExecSpec{
		Layout:         layout,
		Command:        command,
		Args:           args,
		Cwd:            cwd,
		Interactive:    true,
		GUIPassthrough: gui,
	})
}

func newEnvManager() (*config.Manager, error) {
	paths, err := config.ResolvePaths()
	if err != nil {
		return nil, err
	}
	return config.NewManager(paths), nil
}

func resolveEnvLayout(envName string) (*config.Manager, config.EnvLayout, error) {
	mgr, err := newEnvManager()
	if err != nil {
		return nil, config.EnvLayout{}, err
	}
	if envName == "" {
		layout, err := mgr.EnsureDefault()
		return mgr, layout, err
	}
	layout, err := mgr.Get(envName)
	return mgr, layout, err
}
