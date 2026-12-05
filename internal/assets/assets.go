package assets

import (
	"bytes"
	"embed"
	"fmt"
	"os"
	"path/filepath"
)

//go:embed all:scripts
var fs embed.FS

// PolicyRCD returns the Debian policy-rc.d script (exit 101).
func PolicyRCD() ([]byte, error) {
	return fs.ReadFile("scripts/policy-rc.d")
}

// InstallMaintainerShims writes rootless maintainer shim scripts into shimDir.
func InstallMaintainerShims(shimDir string) error {
	if err := os.MkdirAll(shimDir, 0o755); err != nil {
		return fmt.Errorf("create maintainer shim dir: %w", err)
	}

	mapping := map[string]string{
		"systemctl":         "scripts/systemctl",
		"invoke-rc.d":       "scripts/invoke-rc.d",
		"chown":             "scripts/chown",
		"chgrp":             "scripts/chgrp",
		"adduser":           "scripts/user-noop",
		"addgroup":          "scripts/user-noop",
		"useradd":           "scripts/user-noop",
		"groupadd":          "scripts/user-noop",
		"systemd-tmpfiles":       "scripts/system-noop",
		"update-initramfs":       "scripts/system-noop",
		"shadowconfig":           "scripts/system-noop",
		"dpkg-statoverride":      "scripts/system-noop",
		"update-alternatives":    "scripts/update-alternatives",
		"update-mime-database":   "scripts/host-cache-shim",
		"update-desktop-database": "scripts/host-cache-shim",
		"gtk-update-icon-cache":  "scripts/host-cache-shim",
		"update-icon-caches":     "scripts/host-cache-shim",
	}

	for dstName, srcPath := range mapping {
		data, err := fs.ReadFile(srcPath)
		if err != nil {
			return fmt.Errorf("read embedded script %s: %w", srcPath, err)
		}
		data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
		dstPath := filepath.Join(shimDir, dstName)
		if err := os.WriteFile(dstPath, data, 0o755); err != nil {
			return fmt.Errorf("write maintainer shim %s: %w", dstPath, err)
		}
	}
	return nil
}
