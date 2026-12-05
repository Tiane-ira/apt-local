package assets

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestInstallMaintainerShimsAndPolicy(t *testing.T) {
	policy, err := PolicyRCD()
	if err != nil || !bytes.Contains(policy, []byte("exit 101")) {
		t.Fatalf("unexpected policy-rc.d: %q, err=%v", string(policy), err)
	}

	dir := t.TempDir()
	if err := InstallMaintainerShims(dir); err != nil {
		t.Fatalf("InstallMaintainerShims: %v", err)
	}
	for _, name := range []string{
		"systemctl", "invoke-rc.d", "chown", "adduser", "systemd-tmpfiles",
		"update-alternatives", "update-mime-database", "update-desktop-database",
		"gtk-update-icon-cache", "update-icon-caches",
	} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("expected shim %s: %v", name, err)
		}
	}
}
