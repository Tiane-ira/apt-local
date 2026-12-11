package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/apt-local/apt-local/internal/config"
	"github.com/apt-local/apt-local/internal/db"
	"github.com/apt-local/apt-local/internal/desktop"
	"github.com/apt-local/apt-local/internal/shim"
)

func configureCompletions(rootCmd *cobra.Command) {
	rootCmd.InitDefaultCompletionCmd()
	if compCmd, _, err := rootCmd.Find([]string{"completion"}); err == nil && compCmd != nil && compCmd.Name() == "completion" {
		compCmd.AddCommand(buildCompletionInstallCmd(rootCmd))
	}

	backendCompletion := cobra.FixedCompletions([]string{
		config.BackendAuto,
		config.BackendUserNS,
		config.BackendPrefix,
	}, cobra.ShellCompDirectiveNoFileComp)
	distroCompletion := cobra.FixedCompletions([]string{
		"noble",
		"jammy",
		"trixie",
		"bookworm",
	}, cobra.ShellCompDirectiveNoFileComp)
	mirrorCompletion := cobra.FixedCompletions([]string{
		"tuna",
		"official",
	}, cobra.ShellCompDirectiveNoFileComp)

	if installCmd := findSubcommand(rootCmd, "install"); installCmd != nil {
		installCmd.ValidArgsFunction = func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
			return []string{"deb", "AppImage", "appimage"}, cobra.ShellCompDirectiveFilterFileExt
		}
	}

	for _, name := range []string{"remove", "purge"} {
		if c := findSubcommand(rootCmd, name); c != nil {
			c.ValidArgsFunction = completeInstalledPackages(false)
		}
	}
	for _, name := range []string{"info", "files"} {
		if c := findSubcommand(rootCmd, name); c != nil {
			c.ValidArgsFunction = completeInstalledPackages(true)
		}
	}

	if runCmd := findSubcommand(rootCmd, "run"); runCmd != nil {
		_ = runCmd.RegisterFlagCompletionFunc("backend", backendCompletion)
		runCmd.ValidArgsFunction = completeRunCommand()
	}
	if shellCmd := findSubcommand(rootCmd, "shell"); shellCmd != nil {
		_ = shellCmd.RegisterFlagCompletionFunc("backend", backendCompletion)
	}

	if rtCmd := findSubcommand(rootCmd, "runtime"); rtCmd != nil {
		if packCmd := findSubcommand(rtCmd, "pack"); packCmd != nil {
			_ = packCmd.RegisterFlagCompletionFunc("distro", distroCompletion)
			_ = packCmd.RegisterFlagCompletionFunc("mirror", mirrorCompletion)
		}
		if impCmd := findSubcommand(rtCmd, "import"); impCmd != nil {
			_ = impCmd.RegisterFlagCompletionFunc("backend", backendCompletion)
			impCmd.ValidArgsFunction = func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
				if len(args) > 0 {
					return nil, cobra.ShellCompDirectiveNoFileComp
				}
				return []string{"zst"}, cobra.ShellCompDirectiveFilterFileExt
			}
		}
		if expCmd := findSubcommand(rtCmd, "expose"); expCmd != nil {
			expCmd.ValidArgsFunction = completeRuntimeRootFSCommands()
		}
		if unexpCmd := findSubcommand(rtCmd, "unexpose"); unexpCmd != nil {
			unexpCmd.ValidArgsFunction = completeRuntimeExposedShims()
		}
	}

	if asCmd := findSubcommand(rootCmd, "autostart"); asCmd != nil {
		if enCmd := findSubcommand(asCmd, "enable"); enCmd != nil {
			enCmd.ValidArgsFunction = completeAutostartEnableTargets()
		}
		if disCmd := findSubcommand(asCmd, "disable"); disCmd != nil {
			disCmd.ValidArgsFunction = completeAutostartDisableTargets()
		}
	}
}

func buildCompletionInstallCmd(rootCmd *cobra.Command) *cobra.Command {
	var shellName string
	cmd := &cobra.Command{
		Use:   "install",
		Short: "Install shell completion script for bash, zsh, or fish",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			targetShell := normalizeCompletionShell(shellName)
			if targetShell == "" {
				targetShell = detectUserShell()
			}
			dstPath, hint, err := installShellCompletion(rootCmd, targetShell)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Installed %s completion script to %s\n", targetShell, dstPath)
			if hint != "" {
				fmt.Fprintln(cmd.OutOrStdout(), hint)
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&shellName, "shell", "s", "", "target shell (bash, zsh, or fish; defaults to $SHELL)")
	_ = cmd.RegisterFlagCompletionFunc("shell", cobra.FixedCompletions([]string{"bash", "zsh", "fish"}, cobra.ShellCompDirectiveNoFileComp))
	return cmd
}

func installShellCompletion(rootCmd *cobra.Command, targetShell string) (string, string, error) {
	dstPath, hint, err := resolveCompletionInstallPath(targetShell)
	if err != nil {
		return "", "", err
	}

	var buf bytes.Buffer
	switch targetShell {
	case "bash":
		if err := rootCmd.GenBashCompletionV2(&buf, true); err != nil {
			return "", "", fmt.Errorf("generate bash completion: %w", err)
		}
	case "zsh":
		if err := rootCmd.GenZshCompletion(&buf); err != nil {
			return "", "", fmt.Errorf("generate zsh completion: %w", err)
		}
	case "fish":
		if err := rootCmd.GenFishCompletion(&buf, true); err != nil {
			return "", "", fmt.Errorf("generate fish completion: %w", err)
		}
	default:
		return "", "", fmt.Errorf("unsupported shell %q (expected bash, zsh, or fish)", targetShell)
	}

	if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
		return "", "", fmt.Errorf("create completion dir: %w", err)
	}
	if err := os.WriteFile(dstPath, buf.Bytes(), 0o644); err != nil {
		return "", "", fmt.Errorf("write completion script %s: %w", dstPath, err)
	}
	return dstPath, hint, nil
}

func resolveCompletionInstallPath(targetShell string) (string, string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", "", fmt.Errorf("resolve home dir: %w", err)
	}
	xdgData := os.Getenv("APT_LOCAL_HOST_XDG_DATA_HOME")
	if xdgData == "" {
		xdgData = os.Getenv("XDG_DATA_HOME")
	}
	if xdgData == "" {
		xdgData = filepath.Join(home, ".local", "share")
	}
	xdgConfig := os.Getenv("APT_LOCAL_HOST_XDG_CONFIG_HOME")
	if xdgConfig == "" {
		xdgConfig = os.Getenv("XDG_CONFIG_HOME")
	}
	if xdgConfig == "" {
		xdgConfig = filepath.Join(home, ".config")
	}

	switch normalizeCompletionShell(targetShell) {
	case "bash":
		baseDir := os.Getenv("BASH_COMPLETION_USER_DIR")
		if baseDir == "" {
			baseDir = filepath.Join(xdgData, "bash-completion")
		}
		dst := filepath.Join(baseDir, "completions", "apt-local")
		hint := fmt.Sprintf("To enable in the current shell immediately: source %s", dst)
		return dst, hint, nil
	case "fish":
		dst := filepath.Join(xdgConfig, "fish", "completions", "apt-local.fish")
		return dst, "New fish shells will load completions automatically.", nil
	case "zsh":
		dir := filepath.Join(xdgData, "zsh", "site-functions")
		dst := filepath.Join(dir, "_apt-local")
		hint := fmt.Sprintf("Ensure %q is in your $fpath before compinit (e.g., fpath=(%s $fpath) && autoload -Uz compinit && compinit).", dir, dir)
		return dst, hint, nil
	default:
		return "", "", fmt.Errorf("unsupported shell %q (expected bash, zsh, or fish)", targetShell)
	}
}

func detectUserShell() string {
	sh := strings.ToLower(filepath.Base(strings.TrimSpace(os.Getenv("SHELL"))))
	switch sh {
	case "zsh", "fish", "bash":
		return sh
	default:
		return "bash"
	}
}

func normalizeCompletionShell(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "bash":
		return "bash"
	case "zsh":
		return "zsh"
	case "fish":
		return "fish"
	default:
		return strings.ToLower(strings.TrimSpace(s))
	}
}

func installedCompletionStatus() (string, string, bool) {
	sh := detectUserShell()
	dst, _, err := resolveCompletionInstallPath(sh)
	if err != nil {
		return sh, "", false
	}
	if _, statErr := os.Stat(dst); statErr == nil {
		return sh, dst, true
	}
	return sh, dst, false
}

func findSubcommand(parent *cobra.Command, name string) *cobra.Command {
	for _, c := range parent.Commands() {
		if c.Name() == name {
			return c
		}
	}
	return nil
}

func completeInstalledPackages(singleArg bool) func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if singleArg && len(args) > 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		useRuntime, _ := cmd.Flags().GetBool("runtime")
		_, layout, err := resolveEnvLayout(useRuntime)
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		pkgs, err := db.NewStore(layout.DBDir).ListInstalled()
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		used := make(map[string]bool, len(args))
		for _, a := range args {
			used[a] = true
		}
		var out []string
		for name := range pkgs {
			if !used[name] && strings.HasPrefix(name, toComplete) {
				out = append(out, name)
			}
		}
		sort.Strings(out)
		return out, cobra.ShellCompDirectiveNoFileComp
	}
}

func completeRunCommand() func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) > 0 {
			return nil, cobra.ShellCompDirectiveDefault
		}
		useRuntime, _ := cmd.Flags().GetBool("runtime")
		mgr, layout, err := resolveEnvLayout(useRuntime)
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		seen := make(map[string]bool)
		var out []string
		add := func(name string) {
			if name != "" && name != "apt-local" && !seen[name] && strings.HasPrefix(name, toComplete) {
				seen[name] = true
				out = append(out, name)
			}
		}
		for _, c := range listExecutablesInRootFS(layout.RootFS) {
			add(c)
		}
		if !useRuntime {
			if shims, err := shim.ListShims(mgr.Paths.BinDir()); err == nil {
				for _, s := range shims {
					add(s)
				}
			}
		}
		sort.Strings(out)
		return out, cobra.ShellCompDirectiveNoFileComp
	}
}

func completeRuntimeRootFSCommands() func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		mgr, err := newEnvManager()
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		layout, err := mgr.GetRuntime()
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		used := make(map[string]bool, len(args))
		for _, a := range args {
			used[a] = true
		}
		var out []string
		for _, c := range listExecutablesInRootFS(layout.RootFS) {
			if !used[c] && strings.HasPrefix(c, toComplete) {
				out = append(out, c)
			}
		}
		sort.Strings(out)
		return out, cobra.ShellCompDirectiveNoFileComp
	}
}

func completeRuntimeExposedShims() func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		mgr, err := newEnvManager()
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		bindings, err := shim.LoadBindings(mgr.Paths.ShimsMapFile())
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		used := make(map[string]bool, len(args))
		for _, a := range args {
			used[a] = true
		}
		var out []string
		for cmdName, envName := range bindings {
			if envName == config.RuntimeEnvName && !used[cmdName] && strings.HasPrefix(cmdName, toComplete) {
				out = append(out, cmdName)
			}
		}
		sort.Strings(out)
		return out, cobra.ShellCompDirectiveNoFileComp
	}
}

func completeAutostartEnableTargets() func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) > 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		useRuntime, _ := cmd.Flags().GetBool("runtime")
		mgr, defLayout, err := resolveEnvLayout(useRuntime)
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		seen := make(map[string]bool)
		var out []string
		add := func(name string) {
			if name != "" && name != "apt-local" && !seen[name] && strings.HasPrefix(name, toComplete) {
				seen[name] = true
				out = append(out, name)
			}
		}
		collectFromLayout := func(l config.EnvLayout) {
			appsDir := filepath.Join(l.RootFS, "usr", "share", "applications")
			if entries, err := os.ReadDir(appsDir); err == nil {
				for _, e := range entries {
					if !e.IsDir() && strings.HasSuffix(e.Name(), ".desktop") {
						add(strings.TrimSuffix(e.Name(), ".desktop"))
					}
				}
			}
			for _, c := range listExecutablesInRootFS(l.RootFS) {
				add(c)
			}
		}
		collectFromLayout(defLayout)
		if !useRuntime {
			if rtLayout, rtErr := mgr.GetRuntime(); rtErr == nil {
				collectFromLayout(rtLayout)
			}
			if shims, err := shim.ListShims(mgr.Paths.BinDir()); err == nil {
				for _, s := range shims {
					add(s)
				}
			}
		}
		sort.Strings(out)
		return out, cobra.ShellCompDirectiveNoFileComp
	}
}

func completeAutostartDisableTargets() func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) > 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		useRuntime, _ := cmd.Flags().GetBool("runtime")
		envFilter := ""
		if useRuntime {
			envFilter = config.RuntimeEnvName
		}
		entries, err := desktop.ListAutostarts(envFilter)
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		seen := make(map[string]bool)
		var out []string
		for _, e := range entries {
			cand := e.Command
			if cand == "" {
				cand = e.ID
			}
			if cand != "" && !seen[cand] && strings.HasPrefix(cand, toComplete) {
				seen[cand] = true
				out = append(out, cand)
			}
		}
		sort.Strings(out)
		return out, cobra.ShellCompDirectiveNoFileComp
	}
}

func listExecutablesInRootFS(rootfs string) []string {
	if rootfs == "" {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	for _, rel := range []string{filepath.Join("usr", "bin"), filepath.Join("usr", "local", "bin"), "bin"} {
		dir := filepath.Join(rootfs, rel)
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || seen[name] {
				continue
			}
			seen[name] = true
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}
