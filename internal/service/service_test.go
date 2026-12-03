package service

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/apt-local/apt-local/internal/config"
)

func TestParseRegisterAndExportSystemdUnit(t *testing.T) {
	unitTxt := `[Unit]
Description=High performance web server
After=network.target

[Service]
Type=forking
Environment="PORT=8080" LANG=C.UTF-8
EnvironmentFile=-/etc/default/nginx
WorkingDirectory=/var/www
ExecStartPre=/usr/sbin/nginx -t
ExecStart=/usr/sbin/nginx -g "daemon off;"
Restart=on-failure
`
	u, err := ParseSystemdUnit("nginx.service", "nginx", "/lib/systemd/system/nginx.service", unitTxt)
	if err != nil {
		t.Fatalf("ParseSystemdUnit: %v", err)
	}
	if u.Name != "nginx" || len(u.ExecStart) != 3 || u.ExecStart[0] != "/usr/sbin/nginx" {
		t.Fatalf("unexpected parsed unit: %+v", u)
	}
	if u.Environment["PORT"] != "8080" || u.Environment["LANG"] != "C.UTF-8" {
		t.Fatalf("unexpected env: %+v", u.Environment)
	}
	if len(u.EnvironmentFiles) != 1 || u.EnvironmentFiles[0] != "/etc/default/nginx" {
		t.Fatalf("unexpected env files: %+v", u.EnvironmentFiles)
	}

	tmp := t.TempDir()
	paths := config.Paths{
		ConfigDir: filepath.Join(tmp, "cfg", "apt-local"),
		CacheDir:  filepath.Join(tmp, "cache"),
		DataDir:   filepath.Join(tmp, "data"),
		StateDir:  filepath.Join(tmp, "state"),
	}
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "cfg"))

	mgr := config.NewManager(paths)
	layout, err := mgr.Create("web", config.ModeHostAware, "", config.BackendAuto)
	if err != nil {
		t.Fatalf("Create env: %v", err)
	}

	unitFile := filepath.Join(layout.RootFS, "lib", "systemd", "system", "nginx.service")
	if err := os.MkdirAll(filepath.Dir(unitFile), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(unitFile, []byte(unitTxt), 0o644); err != nil {
		t.Fatalf("write unit: %v", err)
	}

	registered, err := RegisterFromFiles(layout.DBDir, layout.RootFS, "nginx", []string{"/lib/systemd/system/nginx.service"})
	if err != nil || len(registered) != 1 {
		t.Fatalf("RegisterFromFiles = (%v, %v)", registered, err)
	}

	listed, err := ListUnits(layout.DBDir)
	if err != nil || len(listed) != 1 || listed[0].Name != "nginx" {
		t.Fatalf("ListUnits = (%v, %v)", listed, err)
	}

	userUnitPath, err := ExportSystemdUserUnit(paths, layout, "/usr/local/bin/apt-local", listed[0])
	if err != nil {
		t.Fatalf("ExportSystemdUserUnit: %v", err)
	}
	if _, err := os.Stat(userUnitPath); err != nil {
		t.Fatalf("expected exported systemd user unit at %s: %v", userUnitPath, err)
	}

	RemovePackageUnits(layout.DBDir, "nginx")
	listed, _ = ListUnits(layout.DBDir)
	if len(listed) != 0 {
		t.Fatalf("expected 0 units after RemovePackageUnits, got %d", len(listed))
	}
}
