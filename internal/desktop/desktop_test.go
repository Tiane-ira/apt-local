package desktop

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apt-local/apt-local/internal/config"
)

func TestExportAndRemoveDesktopEntry(t *testing.T) {
	tmp := t.TempDir()
	hostXDG := filepath.Join(tmp, "host-xdg")
	t.Setenv("APT_LOCAL_HOST_XDG_DATA_HOME", hostXDG)

	mgr := config.NewManager(config.Paths{
		ConfigDir: filepath.Join(tmp, "cfg"),
		CacheDir:  filepath.Join(tmp, "cache"),
		DataDir:   filepath.Join(tmp, "data"),
		StateDir:  filepath.Join(tmp, "state"),
	})
	layout, err := mgr.EnsureRuntime("bookworm", config.BackendAuto)
	if err != nil {
		t.Fatalf("EnsureRuntime: %v", err)
	}

	desktopSrc := filepath.Join(layout.RootFS, "usr", "share", "applications", "demo.desktop")
	iconSrc := filepath.Join(layout.RootFS, "usr", "share", "pixmaps", "demo.png")
	_ = os.MkdirAll(filepath.Dir(desktopSrc), 0o755)
	_ = os.MkdirAll(filepath.Dir(iconSrc), 0o755)
	_ = os.WriteFile(iconSrc, []byte("PNG"), 0o644)
	_ = os.WriteFile(desktopSrc, []byte("[Desktop Entry]\nName=Demo\nTryExec=/usr/bin/demo\nDBusActivatable=true\nExec=/usr/bin/demo %U\nIcon=/usr/share/pixmaps/demo.png\nType=Application\n"), 0o644)

	files := []string{
		"/usr/share/applications/demo.desktop",
		"/usr/share/pixmaps/demo.png",
	}
	exported, err := ExportFromFiles(layout, "/usr/local/bin/apt-local", "demo-gui", files)
	if err != nil {
		t.Fatalf("ExportFromFiles: %v", err)
	}
	if len(exported) != 1 {
		t.Fatalf("expected 1 exported desktop file, got %v", exported)
	}

	content, err := os.ReadFile(exported[0])
	if err != nil {
		t.Fatalf("read exported desktop: %v", err)
	}
	txt := string(content)
	if strings.Contains(txt, "TryExec=") || strings.Contains(txt, "DBusActivatable=") {
		t.Fatalf("TryExec and DBusActivatable should be stripped, got:\n%s", txt)
	}
	if !strings.Contains(txt, "Exec=/usr/local/bin/apt-local run --runtime --gui -- /usr/bin/demo %U") {
		t.Fatalf("unexpected rewritten Exec line:\n%s", txt)
	}
	if !strings.Contains(txt, "Icon="+filepath.Join(hostXDG, "icons", "apt-local", "runtime", "demo.png")) {
		t.Fatalf("expected rewritten Icon path, got:\n%s", txt)
	}

	listed, err := ListExports(layout.InfoDir)
	if err != nil || len(listed) != 1 {
		t.Fatalf("ListExports = (%v, %v)", listed, err)
	}

	RemovePackageExports(layout.InfoDir, "demo-gui")
	if _, err := os.Stat(exported[0]); !os.IsNotExist(err) {
		t.Fatalf("expected exported desktop file removed, err=%v", err)
	}
}
