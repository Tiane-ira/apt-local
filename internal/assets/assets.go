package assets

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/klauspost/compress/zstd"
)

//go:embed all:scripts all:amd64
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
		"systemctl":        "scripts/systemctl",
		"invoke-rc.d":      "scripts/invoke-rc.d",
		"chown":            "scripts/chown",
		"chgrp":            "scripts/chgrp",
		"adduser":          "scripts/user-noop",
		"addgroup":         "scripts/user-noop",
		"useradd":          "scripts/user-noop",
		"groupadd":         "scripts/user-noop",
		"systemd-tmpfiles":  "scripts/system-noop",
		"update-initramfs":  "scripts/system-noop",
		"shadowconfig":      "scripts/system-noop",
		"dpkg-statoverride": "scripts/system-noop",
	}

	for dstName, srcPath := range mapping {
		data, err := fs.ReadFile(srcPath)
		if err != nil {
			return fmt.Errorf("read embedded script %s: %w", srcPath, err)
		}
		dstPath := filepath.Join(shimDir, dstName)
		if err := os.WriteFile(dstPath, data, 0o755); err != nil {
			return fmt.Errorf("write maintainer shim %s: %w", dstPath, err)
		}
	}
	return nil
}

// HasEmbeddedTool reports whether a non-empty zstd-compressed amd64 tool is embedded.
func HasEmbeddedTool(name string) bool {
	data, err := fs.ReadFile("amd64/" + name + ".zst")
	return err == nil && len(data) > 0
}

// ResolveTool returns an executable path for a helper binary ("proot" or "fuse-overlayfs").
// Precedence: embedded zstd asset -> existing file in libexecDir -> host PATH.
func ResolveTool(name, libexecDir string) (path string, embedded bool, err error) {
	zstPath := "amd64/" + name + ".zst"
	compressed, readErr := fs.ReadFile(zstPath)
	if readErr == nil && len(compressed) > 0 {
		outPath, err := extractCompressedTool(name, compressed, libexecDir)
		if err != nil {
			return "", true, err
		}
		return outPath, true, nil
	}

	if libexecDir != "" {
		candidate := filepath.Join(libexecDir, name)
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate, false, nil
		}
	}

	if hostPath, err := exec.LookPath(name); err == nil {
		return hostPath, false, nil
	}

	return "", false, fmt.Errorf("helper binary %q is neither embedded nor found in %s or PATH", name, libexecDir)
}

func extractCompressedTool(name string, compressed []byte, libexecDir string) (string, error) {
	if err := os.MkdirAll(libexecDir, 0o755); err != nil {
		return "", fmt.Errorf("create libexec dir: %w", err)
	}

	sum := sha256.Sum256(compressed)
	sumHex := hex.EncodeToString(sum[:])[:16]
	target := filepath.Join(libexecDir, name+"-"+sumHex)

	if info, err := os.Stat(target); err == nil && !info.IsDir() && info.Size() > 0 {
		return target, nil
	}

	zr, err := zstd.NewReader(bytesReader(compressed))
	if err != nil {
		return "", fmt.Errorf("open embedded zstd for %s: %w", name, err)
	}
	defer zr.Close()

	tmp := target + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return "", fmt.Errorf("create extracted tool %s: %w", tmp, err)
	}
	if _, err := io.Copy(f, zr); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", fmt.Errorf("decompress embedded tool %s: %w", name, err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	if err := os.Rename(tmp, target); err != nil {
		if _, statErr := os.Stat(target); errors.Is(statErr, os.ErrNotExist) {
			return "", fmt.Errorf("install extracted tool %s: %w", target, err)
		}
		_ = os.Remove(tmp)
	}
	return target, nil
}

type byteSliceReader struct {
	b   []byte
	pos int
}

func bytesReader(b []byte) *byteSliceReader {
	return &byteSliceReader{b: b}
}

func (r *byteSliceReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.b) {
		return 0, io.EOF
	}
	n := copy(p, r.b[r.pos:])
	r.pos += n
	return n, nil
}
