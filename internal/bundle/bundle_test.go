package bundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/apt-local/apt-local/internal/config"
	"github.com/apt-local/apt-local/internal/db"
	"github.com/apt-local/apt-local/internal/deb"
	"github.com/apt-local/apt-local/internal/repo"
)

func buildTestDeb(t *testing.T, pkg, ver, dep string) []byte {
	t.Helper()
	ctrl := fmt.Sprintf("Package: %s\nVersion: %s\nArchitecture: amd64\n", pkg, ver)
	if dep != "" {
		ctrl += "Depends: " + dep + "\n"
	}
	tarBytes := func(files map[string]string) []byte {
		var b bytes.Buffer
		gw := gzip.NewWriter(&b)
		tw := tar.NewWriter(gw)
		for k, v := range files {
			_ = tw.WriteHeader(&tar.Header{Name: k, Mode: 0o755, Size: int64(len(v))})
			_, _ = tw.Write([]byte(v))
		}
		_ = tw.Close()
		_ = gw.Close()
		return b.Bytes()
	}
	raw, err := deb.BuildAr([]deb.ArMember{
		{Name: "debian-binary", Data: []byte("2.0\n")},
		{Name: "control.tar.gz", Data: tarBytes(map[string]string{"./control": ctrl})},
		{Name: "data.tar.gz", Data: tarBytes(map[string]string{"./usr/bin/" + pkg: "#!/bin/sh\necho " + pkg + "\n"})},
	})
	if err != nil {
		t.Fatalf("BuildAr: %v", err)
	}
	return raw
}

func TestPackInspectExtractDeltaBundle(t *testing.T) {
	libDeb := buildTestDeb(t, "libfoo1", "1.2-1", "libc6 (>= 2.31)")
	appDeb := buildTestDeb(t, "myapp", "3.0-1", "libfoo1 (>= 1.0)")

	sumHex := func(b []byte) string {
		s := sha256.Sum256(b)
		return hex.EncodeToString(s[:])
	}

	packagesTxt := fmt.Sprintf(
		"Package: libfoo1\nVersion: 1.2-1\nArchitecture: amd64\nDepends: libc6 (>= 2.31)\nFilename: pool/libfoo1_1.2-1_amd64.deb\nSize: %d\nSHA256: %s\n\n"+
			"Package: myapp\nVersion: 3.0-1\nArchitecture: amd64\nDepends: libfoo1 (>= 1.0)\nFilename: pool/myapp_3.0-1_amd64.deb\nSize: %d\nSHA256: %s\n\n",
		len(libDeb), sumHex(libDeb), len(appDeb), sumHex(appDeb),
	)
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte(packagesTxt))
	_ = gw.Close()
	gzBytes := gzBuf.Bytes()

	relTxt := fmt.Sprintf("Suite: bookworm\nSHA256:\n %s %d main/binary-amd64/Packages.gz\n", sumHex(gzBytes), len(gzBytes))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dists/bookworm/Release":
			_, _ = w.Write([]byte(relTxt))
		case "/dists/bookworm/main/binary-amd64/Packages.gz":
			_, _ = w.Write(gzBytes)
		case "/pool/libfoo1_1.2-1_amd64.deb":
			_, _ = w.Write(libDeb)
		case "/pool/myapp_3.0-1_amd64.deb":
			_, _ = w.Write(appDeb)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	tmp := t.TempDir()
	snapPath := filepath.Join(tmp, "host.snap")
	snap := db.Snapshot{
		Version:   1,
		Arch:      "amd64",
		HostGlibc: "GLIBC_2.36",
		StatusRaw: "Package: libc6\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2.36-9\n\n",
	}
	if err := db.WriteSnapshot(snapPath, snap); err != nil {
		t.Fatalf("WriteSnapshot: %v", err)
	}

	bundlePath := filepath.Join(tmp, "myapp.bundle.tar.zst")
	manifest, err := Pack(context.Background(), PackOptions{
		Mode:         config.ModeHostAware,
		Distro:       "bookworm",
		Roots:        []string{"myapp"},
		Sources:      []repo.Source{{URI: srv.URL, Suite: "bookworm", Components: []string{"main"}, Arch: "amd64", Trusted: true}},
		ClientOpts:   repo.ClientOptions{AllowUnsigned: true},
		SnapshotPath: snapPath,
		CacheDir:     filepath.Join(tmp, "cache"),
		OutputPath:   bundlePath,
	})
	if err != nil {
		t.Fatalf("Pack: %v", err)
	}
	if len(manifest.Packages) != 2 || manifest.Packages[0].Package != "libfoo1" || manifest.Packages[1].Package != "myapp" {
		t.Fatalf("unexpected manifest packages: %+v", manifest.Packages)
	}

	inspected, err := Inspect(bundlePath)
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if inspected.AgainstHostGlibc != "GLIBC_2.36" || len(inspected.Packages) != 2 {
		t.Fatalf("unexpected inspected manifest: %+v", inspected)
	}

	extractDir := filepath.Join(tmp, "extracted")
	_, debPaths, err := Extract(bundlePath, extractDir)
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if len(debPaths) != 2 {
		t.Fatalf("expected 2 extracted debs, got %v", debPaths)
	}
	for _, p := range debPaths {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("expected extracted deb %s: %v", p, err)
		}
	}
}
