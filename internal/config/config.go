package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/apt-local/apt-local/internal/deb"
)

const (
	LocalEnvName   = "default"
	RuntimeEnvName = "runtime"
	ModeHostAware  = "host-aware"
	ModeIsolated   = "isolated"
	BackendAuto    = "auto"
	BackendUserNS  = "userns"
	BackendPrefix  = "prefix"
	DefaultArch    = "amd64"
)

// Paths holds XDG-compliant base directories for apt-local.
type Paths struct {
	ConfigDir string
	CacheDir  string
	DataDir   string
	StateDir  string
}

// ResolvePaths determines XDG directories with APT_LOCAL_* env var overrides.
func ResolvePaths() (Paths, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Paths{}, fmt.Errorf("resolve user home dir: %w", err)
	}

	return Paths{
		ConfigDir: resolveDir("APT_LOCAL_CONFIG_DIR", "XDG_CONFIG_HOME", filepath.Join(home, ".config"), "apt-local"),
		CacheDir:  resolveDir("APT_LOCAL_CACHE_DIR", "XDG_CACHE_HOME", filepath.Join(home, ".cache"), "apt-local"),
		DataDir:   resolveDir("APT_LOCAL_DATA_DIR", "XDG_DATA_HOME", filepath.Join(home, ".local", "share"), "apt-local"),
		StateDir:  resolveDir("APT_LOCAL_STATE_DIR", "XDG_STATE_HOME", filepath.Join(home, ".local", "state"), "apt-local"),
	}, nil
}

func resolveDir(overrideEnv, xdgEnv, fallbackBase, app string) string {
	if v := os.Getenv(overrideEnv); v != "" {
		return v
	}
	if v := os.Getenv(xdgEnv); v != "" {
		return filepath.Join(v, app)
	}
	return filepath.Join(fallbackBase, app)
}

func (p Paths) BinDir() string {
	return filepath.Join(p.DataDir, "bin")
}

func (p Paths) EnvsDir() string {
	return filepath.Join(p.DataDir, "envs")
}

func (p Paths) EnvDir(name string) string {
	return filepath.Join(p.EnvsDir(), name)
}

func (p Paths) EnvStateDir(name string) string {
	return filepath.Join(p.StateDir, "envs", name)
}

func (p Paths) ShimsMapFile() string {
	return filepath.Join(p.DataDir, "shims.json")
}

// EnvConfig describes one of the two fixed apt-local environments ("default" or "runtime").
type EnvConfig struct {
	Name          string    `json:"name"`
	Mode          string    `json:"mode"`
	Distro        string    `json:"distro,omitempty"`
	Arch          string    `json:"arch"`
	Backend       string    `json:"backend"`
	ProvidedGlibc string    `json:"provided_glibc,omitempty"`
	IsRuntime     bool      `json:"is_runtime,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}

// EnvLayout provides filesystem paths for an environment.
type EnvLayout struct {
	Config  EnvConfig
	BaseDir string
	RootFS  string
	DBDir   string
	InfoDir string
	WorkDir string
	RunDir  string
	LogsDir string
}

func (p Paths) Layout(cfg EnvConfig) EnvLayout {
	base := p.EnvDir(cfg.Name)
	state := p.EnvStateDir(cfg.Name)
	return EnvLayout{
		Config:  cfg,
		BaseDir: base,
		RootFS:  filepath.Join(base, "rootfs"),
		DBDir:   filepath.Join(base, "db"),
		InfoDir: filepath.Join(base, "db", "info"),
		WorkDir: filepath.Join(base, "work"),
		RunDir:  filepath.Join(state, "run"),
		LogsDir: filepath.Join(state, "logs"),
	}
}

// EnsureDirs creates all required directories for the environment layout.
func (l EnvLayout) EnsureDirs() error {
	dirs := []string{
		l.BaseDir,
		l.RootFS,
		filepath.Join(l.RootFS, "usr", "bin"),
		filepath.Join(l.RootFS, "usr", "lib"),
		filepath.Join(l.RootFS, "etc"),
		filepath.Join(l.RootFS, "var", "lib", "dpkg"),
		l.DBDir,
		l.InfoDir,
		l.WorkDir,
		l.RunDir,
		l.LogsDir,
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return fmt.Errorf("create dir %s: %w", d, err)
		}
	}
	return nil
}

// IsBootstrapped reports whether RootFS contains a shell and dynamic linker ready to run maintainer scripts.
func (l EnvLayout) IsBootstrapped() bool {
	if l.Config.Mode != ModeIsolated {
		return true
	}
	hasShell := false
	for _, rel := range []string{filepath.Join("bin", "sh"), filepath.Join("usr", "bin", "sh"), filepath.Join("bin", "bash"), filepath.Join("usr", "bin", "bash")} {
		if _, err := os.Lstat(filepath.Join(l.RootFS, rel)); err == nil {
			hasShell = true
			break
		}
	}
	if !hasShell {
		return false
	}
	return FindGuestLinker(l.RootFS) != ""
}

// FindGuestLinker returns the path to ld-linux-x86-64.so.2 inside rootfs, or empty string if absent.
func FindGuestLinker(rootfs string) string {
	candidates := []string{
		filepath.Join(rootfs, "lib64", "ld-linux-x86-64.so.2"),
		filepath.Join(rootfs, "usr", "lib64", "ld-linux-x86-64.so.2"),
		filepath.Join(rootfs, "lib", "x86_64-linux-gnu", "ld-linux-x86-64.so.2"),
		filepath.Join(rootfs, "usr", "lib", "x86_64-linux-gnu", "ld-linux-x86-64.so.2"),
	}
	for _, p := range candidates {
		if _, err := os.Lstat(p); err == nil {
			return p
		}
	}
	return ""
}

// Manager manages the local ("default") and high-version runtime ("runtime") environments on disk.
type Manager struct {
	Paths Paths
}

func NewManager(paths Paths) *Manager {
	return &Manager{Paths: paths}
}

func ValidateBackend(backend string) error {
	switch backend {
	case BackendAuto, BackendUserNS, BackendPrefix:
		return nil
	default:
		return fmt.Errorf("invalid backend %q: expected auto, userns, or prefix", backend)
	}
}

func (m *Manager) get(name string) (EnvLayout, error) {
	envFile := filepath.Join(m.Paths.EnvDir(name), "env.json")
	data, err := os.ReadFile(envFile)
	if err != nil {
		return EnvLayout{}, fmt.Errorf("read environment %q: %w", name, err)
	}
	var cfg EnvConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return EnvLayout{}, fmt.Errorf("parse env.json for %q: %w", name, err)
	}
	if cfg.Arch == "" {
		cfg.Arch = DefaultArch
	}
	if cfg.Backend == "" || cfg.Backend == "proot" {
		cfg.Backend = BackendAuto
	}
	return m.Paths.Layout(cfg), nil
}

func (m *Manager) create(name, mode, distro, backend string, isRuntime bool) (EnvLayout, error) {
	if backend == "" {
		backend = BackendAuto
	}
	if err := ValidateBackend(backend); err != nil {
		return EnvLayout{}, err
	}

	envFile := filepath.Join(m.Paths.EnvDir(name), "env.json")
	if _, err := os.Stat(envFile); err == nil {
		return EnvLayout{}, fmt.Errorf("environment %q already exists", name)
	}

	cfg := EnvConfig{
		Name:      name,
		Mode:      mode,
		Distro:    distro,
		Arch:      DefaultArch,
		Backend:   backend,
		IsRuntime: isRuntime,
		CreatedAt: time.Now().UTC(),
	}
	layout := m.Paths.Layout(cfg)
	if err := layout.EnsureDirs(); err != nil {
		return EnvLayout{}, err
	}

	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return EnvLayout{}, fmt.Errorf("marshal env config: %w", err)
	}
	if err := os.WriteFile(envFile, append(data, '\n'), 0o644); err != nil {
		return EnvLayout{}, fmt.Errorf("write env.json: %w", err)
	}
	return layout, nil
}

// EnsureLocal returns the local host-aware environment, creating it if absent.
func (m *Manager) EnsureLocal() (EnvLayout, error) {
	layout, err := m.get(LocalEnvName)
	if err == nil {
		return layout, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return EnvLayout{}, err
	}
	return m.create(LocalEnvName, ModeHostAware, "", BackendAuto, false)
}

// HasRuntime returns the shared runtime environment layout and whether it exists on disk.
func (m *Manager) HasRuntime() (EnvLayout, bool, error) {
	layout, err := m.get(RuntimeEnvName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return EnvLayout{}, false, nil
		}
		return EnvLayout{}, false, err
	}
	if layout.Config.Mode != ModeIsolated {
		return EnvLayout{}, false, fmt.Errorf("runtime environment has unexpected mode %q (expected %q)", layout.Config.Mode, ModeIsolated)
	}
	return layout, true, nil
}

// GetRuntime returns the shared high-version GLIBC runtime environment if imported.
func (m *Manager) GetRuntime() (EnvLayout, error) {
	layout, ok, err := m.HasRuntime()
	if err != nil {
		return EnvLayout{}, err
	}
	if !ok {
		return EnvLayout{}, fmt.Errorf("no shared runtime is installed; import one with 'apt-local runtime import'")
	}
	return layout, nil
}

// EnsureRuntime returns the shared runtime environment, creating it if absent.
func (m *Manager) EnsureRuntime(distro, backend string) (EnvLayout, error) {
	layout, err := m.get(RuntimeEnvName)
	if err == nil {
		if layout.Config.Mode != ModeIsolated {
			return EnvLayout{}, fmt.Errorf("environment %q exists with mode=%s (expected isolated)", RuntimeEnvName, layout.Config.Mode)
		}
		if backend != "" && backend != BackendAuto && layout.Config.Backend != backend {
			if err := ValidateBackend(backend); err != nil {
				return EnvLayout{}, err
			}
			layout.Config.Backend = backend
			_ = m.UpdateConfig(layout.Config)
		}
		return layout, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return EnvLayout{}, err
	}
	return m.create(RuntimeEnvName, ModeIsolated, distro, backend, true)
}

// ResolveEnv returns either the shared runtime environment (when useRuntime is true)
// or the local host-aware environment.
func (m *Manager) ResolveEnv(useRuntime bool) (EnvLayout, error) {
	if useRuntime {
		return m.GetRuntime()
	}
	return m.EnsureLocal()
}

func (m *Manager) UpdateConfig(cfg EnvConfig) error {
	if cfg.Name != LocalEnvName && cfg.Name != RuntimeEnvName {
		return fmt.Errorf("unsupported environment %q (only %q and %q are supported)", cfg.Name, LocalEnvName, RuntimeEnvName)
	}
	envFile := filepath.Join(m.Paths.EnvDir(cfg.Name), "env.json")
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal env config: %w", err)
	}
	return os.WriteFile(envFile, append(data, '\n'), 0o644)
}

// FindCompatibleRuntime checks whether the shared high-version runtime is installed and
// provides a GLIBC version >= requiredGlibc.
func (m *Manager) FindCompatibleRuntime(requiredGlibc string) (EnvLayout, string, bool, error) {
	layout, err := m.get(RuntimeEnvName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return EnvLayout{}, "", false, nil
		}
		return EnvLayout{}, "", false, err
	}
	if layout.Config.Mode != ModeIsolated {
		return EnvLayout{}, "", false, nil
	}
	provided := layout.Config.ProvidedGlibc
	if provided == "" {
		if _, p, pErr := deb.InspectGlibcInRoot(layout.RootFS); pErr == nil {
			provided = p
		}
	}
	if provided == "" {
		return EnvLayout{}, "", false, nil
	}
	if requiredGlibc == "" || deb.CompareGlibcTags(provided, requiredGlibc) >= 0 {
		return layout, provided, true, nil
	}
	return EnvLayout{}, "", false, nil
}
