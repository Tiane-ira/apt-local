package assets

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/klauspost/compress/zstd"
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
	for _, name := range []string{"systemctl", "invoke-rc.d", "chown", "adduser", "systemd-tmpfiles"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("expected shim %s: %v", name, err)
		}
	}
}

func TestExtractCompressedTool(t *testing.T) {
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatalf("zstd.NewWriter: %v", err)
	}
	_, _ = zw.Write([]byte("#!/bin/sh\necho proot\n"))
	_ = zw.Close()

	libexec := t.TempDir()
	out1, err := extractCompressedTool("proot", buf.Bytes(), libexec)
	if err != nil {
		t.Fatalf("extractCompressedTool: %v", err)
	}
	got, err := os.ReadFile(out1)
	if err != nil || string(got) != "#!/bin/sh\necho proot\n" {
		t.Fatalf("unexpected extracted tool content: %q, err=%v", string(got), err)
	}

	// Second call hits content-addressed cache.
	out2, err := extractCompressedTool("proot", buf.Bytes(), libexec)
	if err != nil || out1 != out2 {
		t.Fatalf("expected cached path %q, got (%q, %v)", out1, out2, err)
	}
}
