package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"github.com/apt-local/apt-local/internal/deb"
)

const (
	DefaultEnvName  = "default"
	ModeHostAware   = "host-aware"
	ModeIsolated    = "isolated"
	BackendAuto     = "auto"
	BackendUserNS   = "userns"
	BackendPRoot    = "proot"
	BackendPrefix   = "prefix"
	DefaultArch     = "amd64"
)

var validEnvName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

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

func (p Paths) LibexecDir(version string) string {
	return filepath.Join(p.DataDir, "libexec", version)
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

func (p Paths) ActiveEnvFile() string {
	return filepath.Join(p.ConfigDir, "active-env")
}

func (p Paths) ShimsMapFile() string {
	return filepath.Join(p.DataDir, "shims.json")
}

// EnvConfig describes a single apt-local userspace environment.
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

// Manager manages apt-local environments on disk.
type Manager struct {
	Paths Paths
}

func NewManager(paths Paths) *Manager {
	return &Manager{Paths: paths}
}

func ValidateEnvName(name string) error {
	if !validEnvName.MatchString(name) {
		return fmt.Errorf("invalid environment name %q: must match %s", name, validEnvName.String())
	}
	return nil
}

func ValidateMode(mode string) error {
	switch mode {
	case ModeHostAware, ModeIsolated:
		return nil
	default:
		return fmt.Errorf("invalid mode %q: expected %q or %q", mode, ModeHostAware, ModeIsolated)
	}
}

func ValidateBackend(backend string) error {
	switch backend {
	case BackendAuto, BackendUserNS, BackendPRoot, BackendPrefix:
		return nil
	default:
		return fmt.Errorf("invalid backend %q: expected auto, userns, proot, or prefix", backend)
	}
}

func (m *Manager) Create(name, mode, distro, backend string) (EnvLayout, error) {
	if err := ValidateEnvName(name); err != nil {
		return EnvLayout{}, err
	}
	if mode == "" {
		mode = ModeHostAware
	}
	if err := ValidateMode(mode); err != nil {
		return EnvLayout{}, err
	}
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

func (m *Manager) Get(name string) (EnvLayout, error) {
	if err := ValidateEnvName(name); err != nil {
		return EnvLayout{}, err
	}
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
	if cfg.Backend == "" {
		cfg.Backend = BackendAuto
	}
	return m.Paths.Layout(cfg), nil
}

func (m *Manager) EnsureDefault() (EnvLayout, error) {
	name := m.ActiveName()
	layout, err := m.Get(name)
	if err == nil {
		return layout, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		// If active env is non-default and missing, do not silently recreate it.
		if name != DefaultEnvName {
			return EnvLayout{}, err
		}
	}
	if name != DefaultEnvName {
		return EnvLayout{}, err
	}
	return m.Create(DefaultEnvName, ModeHostAware, "", BackendAuto)
}

func (m *Manager) ActiveName() string {
	if v := os.Getenv("APT_LOCAL_ENV"); v != "" {
		return v
	}
	data, err := os.ReadFile(m.Paths.ActiveEnvFile())
	if err == nil {
		if name := string(bytesTrimSpace(data)); name != "" {
			return name
		}
	}
	return DefaultEnvName
}

func (m *Manager) SetActive(name string) error {
	if _, err := m.Get(name); err != nil {
		return err
	}
	if err := os.MkdirAll(m.Paths.ConfigDir, 0o755); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	return os.WriteFile(m.Paths.ActiveEnvFile(), []byte(name+"\n"), 0o644)
}

func (m *Manager) List() ([]EnvConfig, error) {
	entries, err := os.ReadDir(m.Paths.EnvsDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("list envs dir: %w", err)
	}
	var out []EnvConfig
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		layout, err := m.Get(entry.Name())
		if err != nil {
			continue
		}
		out = append(out, layout.Config)
	}
	return out, nil
}

func (m *Manager) UpdateConfig(cfg EnvConfig) error {
	if err := ValidateEnvName(cfg.Name); err != nil {
		return err
	}
	envFile := filepath.Join(m.Paths.EnvDir(cfg.Name), "env.json")
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal env config: %w", err)
	}
	return os.WriteFile(envFile, append(data, '\n'), 0o644)
}

// FindCompatibleIsolatedEnv finds an isolated environment (preferring shared runtimes)
// whose provided GLIBC version satisfies requiredGlibc.
func (m *Manager) FindCompatibleIsolatedEnv(requiredGlibc string) (EnvLayout, string, bool, error) {
	envs, err := m.List()
	if err != nil {
		return EnvLayout{}, "", false, err
	}
	type match struct {
		layout   EnvLayout
		provided string
	}
	var matches []match
	for _, cfg := range envs {
		if cfg.Mode != ModeIsolated {
			continue
		}
		layout := m.Paths.Layout(cfg)
		provided := cfg.ProvidedGlibc
		if provided == "" {
			if _, p, pErr := deb.InspectGlibcInRoot(layout.RootFS); pErr == nil {
				provided = p
			}
		}
		if provided == "" {
			continue
		}
		if requiredGlibc == "" || deb.CompareGlibcTags(provided, requiredGlibc) >= 0 {
			matches = append(matches, match{layout: layout, provided: provided})
		}
	}
	if len(matches) == 0 {
		return EnvLayout{}, "", false, nil
	}
	sort.Slice(matches, func(i, j int) bool {
		// Prefer lowest sufficient GLIBC (minimal version gap), then IsRuntime, then name.
		if cmp := deb.CompareGlibcTags(matches[i].provided, matches[j].provided); cmp != 0 {
			return cmp < 0
		}
		if matches[i].layout.Config.IsRuntime != matches[j].layout.Config.IsRuntime {
			return matches[i].layout.Config.IsRuntime
		}
		return matches[i].layout.Config.Name < matches[j].layout.Config.Name
	})
	return matches[0].layout, matches[0].provided, true, nil
}

func (m *Manager) Delete(name string) error {
	if err := ValidateEnvName(name); err != nil {
		return err
	}
	envDir := m.Paths.EnvDir(name)
	if _, err := os.Stat(envDir); errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("environment %q does not exist", name)
	}
	if err := os.RemoveAll(envDir); err != nil {
		return fmt.Errorf("remove env dir: %w", err)
	}
	_ = os.RemoveAll(m.Paths.EnvStateDir(name))
	if m.ActiveName() == name {
		_ = os.Remove(m.Paths.ActiveEnvFile())
	}
	return nil
}

func bytesTrimSpace(b []byte) []byte {
	start := 0
	for start < len(b) && (b[start] == ' ' || b[start] == '\t' || b[start] == '\r' || b[start] == '\n') {
		start++
	}
	end := len(b)
	for end > start && (b[end-1] == ' ' || b[end-1] == '\t' || b[end-1] == '\r' || b[end-1] == '\n') {
		end--
	}
	return b[start:end]
}
