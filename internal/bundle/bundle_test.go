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
	"strings"
	"testing"

	"github.com/apt-local/apt-local/internal/config"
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

func TestPackInspectExtractRuntimeArchive(t *testing.T) {
	libcDeb := buildTestDeb(t, "libc6", "2.39-0ubuntu8", "")
	bashDeb := buildTestDeb(t, "bash", "5.2-1", "libc6 (>= 2.38)")
	extraDeb := buildTestDeb(t, "unrelated-heavy", "1.0-1", "")

	sumHex := func(b []byte) string {
		s := sha256.Sum256(b)
		return hex.EncodeToString(s[:])
	}

	packagesTxt := fmt.Sprintf(
		"Package: libc6\nVersion: 2.39-0ubuntu8\nArchitecture: amd64\nFilename: pool/libc6.deb\nSize: %d\nSHA256: %s\n\n"+
			"Package: bash\nVersion: 5.2-1\nArchitecture: amd64\nDepends: libc6 (>= 2.38)\nFilename: pool/bash.deb\nSize: %d\nSHA256: %s\n\n"+
			"Package: unrelated-heavy\nVersion: 1.0-1\nArchitecture: amd64\nEssential: yes\nFilename: pool/extra.deb\nSize: %d\nSHA256: %s\n\n",
		len(libcDeb), sumHex(libcDeb),
		len(bashDeb), sumHex(bashDeb),
		len(extraDeb), sumHex(extraDeb),
	)
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte(packagesTxt))
	_ = gw.Close()
	gzBytes := gzBuf.Bytes()
	relTxt := fmt.Sprintf("Suite: noble\nSHA256:\n %s %d main/binary-amd64/Packages.gz\n", sumHex(gzBytes), len(gzBytes))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dists/noble/Release":
			_, _ = w.Write([]byte(relTxt))
		case "/dists/noble/main/binary-amd64/Packages.gz":
			_, _ = w.Write(gzBytes)
		case "/pool/libc6.deb":
			_, _ = w.Write(libcDeb)
		case "/pool/bash.deb":
			_, _ = w.Write(bashDeb)
		case "/pool/extra.deb":
			_, _ = w.Write(extraDeb)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	tmp := t.TempDir()
	emptyDelta := filepath.Join(tmp, "empty-delta.list")
	if err := os.WriteFile(emptyDelta, []byte("# empty\n"), 0o644); err != nil {
		t.Fatalf("write empty delta config: %v", err)
	}
	rtPath := filepath.Join(tmp, "noble.runtime.tar.zst")
	rtManifest, err := Pack(context.Background(), PackOptions{
		Kind:            KindRuntime,
		Distro:          "noble",
		DeltaConfigPath: emptyDelta,
		Sources:         []repo.Source{{URI: srv.URL, Suite: "noble", Components: []string{"main"}, Arch: "amd64", Trusted: true}},
		ClientOpts:      repo.ClientOptions{AllowUnsigned: true},
		CacheDir:        filepath.Join(tmp, "cache"),
		OutputPath:      rtPath,
	})
	if err != nil {
		t.Fatalf("Pack runtime: %v", err)
	}
	if rtManifest.Kind != KindRuntime || rtManifest.Mode != config.ModeIsolated {
		t.Fatalf("unexpected runtime manifest: %+v", rtManifest)
	}
	// Default config selects libc6 + bash and skips unrelated Essential packages.
	if len(rtManifest.Packages) != 2 {
		t.Fatalf("expected 2 runtime packages, got %+v", rtManifest.Packages)
	}

	inspected, err := Inspect(rtPath)
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if len(inspected.Packages) != 2 {
		t.Fatalf("unexpected inspected manifest: %+v", inspected)
	}

	extractDir := filepath.Join(tmp, "extracted")
	_, debPaths, err := Extract(rtPath, extractDir)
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

func TestSelectCommonRuntimeRootsDeduplicatesT64Groups(t *testing.T) {
	avail := map[string]bool{
		"libc6":                        true,
		"libssl3t64":                   true,
		"libssl3":                      true,
		"libcurl4":                     true,
		"zlib1g":                       true,
		"ca-certificates":              true,
		"libgtk-3-0t64":                true,
		"libgtk-3-0":                   true,
		"libatspi2.0-0t64":             true,
		"libnotify4":                   true,
		"libnss3":                      true,
		"libxss1":                      true,
		"libxtst6":                     true,
		"xdg-utils":                    true,
		"libsecret-1-0":                true,
		"libwebkit2gtk-4.1-0":          true,
		"libsoup-3.0-0":                true,
		"libqt5core5t64":               true,
		"libqt5core5a":                 true,
		"libqt5xml5t64":                true,
		"libqt5xml5":                   true,
		"libqt5concurrent5t64":         true,
		"libqt5multimedia5":            true,
		"qt5-gtk-platformtheme":        true,
		"qt5-image-formats-plugins":    true,
		"libqt5quickcontrols2-5":       true,
		"qml-module-qtquick-controls2": true,
		"libqt5websockets5":            true,
		"libva2":                       true,
		"libva-drm2":                   true,
		"libva-x11-2":                  true,
		"libva-wayland2":               true,
		"libvdpau1":                    true,
		"libqt6gui6t64":                true,
		"libqt6svg6":                   true,
	}
	selected := make(map[string]bool)
	selectCommonRuntimeRoots(avail, selected)
	if !selected["libssl3t64"] || selected["libssl3"] {
		t.Fatalf("expected libssl3t64 preferred without libssl3 conflict, got %+v", selected)
	}
	if !selected["libgtk-3-0t64"] || selected["libgtk-3-0"] {
		t.Fatalf("expected libgtk-3-0t64 preferred without libgtk-3-0 conflict, got %+v", selected)
	}
	if !selected["libqt5core5t64"] || selected["libqt5core5a"] {
		t.Fatalf("expected libqt5core5t64 preferred without libqt5core5a conflict, got %+v", selected)
	}
	if !selected["libqt5xml5t64"] || selected["libqt5xml5"] {
		t.Fatalf("expected libqt5xml5t64 preferred without libqt5xml5 conflict, got %+v", selected)
	}
	for _, want := range []string{
		"libcurl4", "zlib1g", "ca-certificates",
		"libatspi2.0-0t64", "libnotify4", "libnss3", "libxss1", "libxtst6",
		"xdg-utils", "libsecret-1-0", "libwebkit2gtk-4.1-0", "libsoup-3.0-0",
		"libqt5concurrent5t64", "libqt5multimedia5", "qt5-gtk-platformtheme",
		"qt5-image-formats-plugins", "libqt5quickcontrols2-5", "qml-module-qtquick-controls2",
		"libqt5websockets5", "libva2", "libva-drm2", "libva-x11-2", "libva-wayland2", "libvdpau1",
		"libqt6gui6t64", "libqt6svg6",
	} {
		if !selected[want] {
			t.Fatalf("expected runtime dep %s selected, got %+v", want, selected)
		}
	}
}

func buildTestDebWithControl(t *testing.T, controlTxt string) []byte {
	t.Helper()
	var ctrlBuf bytes.Buffer
	cgw := gzip.NewWriter(&ctrlBuf)
	ctw := tar.NewWriter(cgw)
	_ = ctw.WriteHeader(&tar.Header{Name: "./control", Mode: 0o644, Size: int64(len(controlTxt))})
	_, _ = ctw.Write([]byte(controlTxt))
	_ = ctw.Close()
	_ = cgw.Close()

	var dataBuf bytes.Buffer
	dgw := gzip.NewWriter(&dataBuf)
	dtw := tar.NewWriter(dgw)
	_ = dtw.WriteHeader(&tar.Header{Name: "./usr/share/doc/pkg/README", Mode: 0o644, Size: 2})
	_, _ = dtw.Write([]byte("ok"))
	_ = dtw.Close()
	_ = dgw.Close()

	raw, err := deb.BuildAr([]deb.ArMember{
		{Name: "debian-binary", Data: []byte("2.0\n")},
		{Name: "control.tar.gz", Data: ctrlBuf.Bytes()},
		{Name: "data.tar.gz", Data: dataBuf.Bytes()},
	})
	if err != nil {
		t.Fatalf("BuildAr: %v", err)
	}
	return raw
}

func TestRuntimeDeltaPackAndSequentialBaseline(t *testing.T) {
	libcOld := buildTestDebWithControl(t, "Package: libc6\nVersion: 2.39-0ubuntu8\nArchitecture: amd64\n")
	libcNew := buildTestDebWithControl(t, "Package: libc6\nVersion: 2.40-0ubuntu1\nArchitecture: amd64\n")
	bashDeb := buildTestDebWithControl(t, "Package: bash\nVersion: 5.2-1\nArchitecture: amd64\nDepends: libc6 (>= 2.38)\n")
	libfooDeb := buildTestDebWithControl(t, "Package: libfoo1\nVersion: 1.0-1\nArchitecture: amd64\nProvides: libfoo-abi (= 1)\n")
	sslOld := buildTestDebWithControl(t, "Package: libssl3t64\nVersion: 3.0.13-1\nArchitecture: amd64\n")
	sslNew := buildTestDebWithControl(t, "Package: libssl3t64\nVersion: 3.0.13-2\nArchitecture: amd64\n")
	pyDeb := buildTestDebWithControl(t, "Package: python3\nVersion: 3.12.3-1\nArchitecture: amd64\nDepends: libc6 (>= 2.38), libssl3t64 (>= 3.0.13-2), libfoo-abi\n")
	ffmpegDeb := buildTestDebWithControl(t, "Package: ffmpeg\nVersion: 6.1-1\nArchitecture: amd64\nDepends: python3, libssl3t64 (>= 3.0.13-2)\n")
	badNewLibcApp := buildTestDebWithControl(t, "Package: futuristic\nVersion: 1.0-1\nArchitecture: amd64\nDepends: libc6 (>= 2.40)\n")

	sumHex := func(b []byte) string {
		s := sha256.Sum256(b)
		return hex.EncodeToString(s[:])
	}

	makeIdx := func(entries []struct {
		stanza string
		data   []byte
	}) []byte {
		var txt strings.Builder
		for _, e := range entries {
			txt.WriteString(e.stanza)
			txt.WriteString(fmt.Sprintf("Size: %d\nSHA256: %s\n\n", len(e.data), sumHex(e.data)))
		}
		var gzBuf bytes.Buffer
		gw := gzip.NewWriter(&gzBuf)
		_, _ = gw.Write([]byte(txt.String()))
		_ = gw.Close()
		return gzBuf.Bytes()
	}

	baseIdx := makeIdx([]struct {
		stanza string
		data   []byte
	}{
		{"Package: libc6\nVersion: 2.39-0ubuntu8\nArchitecture: amd64\nFilename: pool/libc6_old.deb\n", libcOld},
		{"Package: bash\nVersion: 5.2-1\nArchitecture: amd64\nDepends: libc6 (>= 2.38)\nFilename: pool/bash.deb\n", bashDeb},
		{"Package: libfoo1\nVersion: 1.0-1\nArchitecture: amd64\nProvides: libfoo-abi (= 1)\nFilename: pool/libfoo1.deb\n", libfooDeb},
		{"Package: libssl3t64\nVersion: 3.0.13-1\nArchitecture: amd64\nFilename: pool/ssl_old.deb\n", sslOld},
	})
	baseRel := fmt.Sprintf("Suite: noble\nSHA256:\n %s %d main/binary-amd64/Packages.gz\n", sumHex(baseIdx), len(baseIdx))

	updateIdx := makeIdx([]struct {
		stanza string
		data   []byte
	}{
		{"Package: libc6\nVersion: 2.40-0ubuntu1\nArchitecture: amd64\nFilename: pool/libc6_new.deb\n", libcNew},
		{"Package: bash\nVersion: 5.2-1\nArchitecture: amd64\nDepends: libc6 (>= 2.38)\nFilename: pool/bash.deb\n", bashDeb},
		{"Package: libfoo1\nVersion: 1.0-1\nArchitecture: amd64\nProvides: libfoo-abi (= 1)\nFilename: pool/libfoo1.deb\n", libfooDeb},
		{"Package: libssl3t64\nVersion: 3.0.13-2\nArchitecture: amd64\nFilename: pool/ssl_new.deb\n", sslNew},
		{"Package: python3\nVersion: 3.12.3-1\nArchitecture: amd64\nDepends: libc6 (>= 2.38), libssl3t64 (>= 3.0.13-2), libfoo-abi\nFilename: pool/python3.deb\n", pyDeb},
		{"Package: ffmpeg\nVersion: 6.1-1\nArchitecture: amd64\nDepends: python3, libssl3t64 (>= 3.0.13-2)\nFilename: pool/ffmpeg.deb\n", ffmpegDeb},
		{"Package: futuristic\nVersion: 1.0-1\nArchitecture: amd64\nDepends: libc6 (>= 2.40)\nFilename: pool/futuristic.deb\n", badNewLibcApp},
	})
	updateRel := fmt.Sprintf("Suite: noble\nSHA256:\n %s %d main/binary-amd64/Packages.gz\n", sumHex(updateIdx), len(updateIdx))

	useUpdatedRepo := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dists/noble/Release":
			if useUpdatedRepo {
				_, _ = w.Write([]byte(updateRel))
			} else {
				_, _ = w.Write([]byte(baseRel))
			}
		case "/dists/noble/main/binary-amd64/Packages.gz":
			if useUpdatedRepo {
				_, _ = w.Write(updateIdx)
			} else {
				_, _ = w.Write(baseIdx)
			}
		case "/pool/libc6_old.deb":
			_, _ = w.Write(libcOld)
		case "/pool/libc6_new.deb":
			_, _ = w.Write(libcNew)
		case "/pool/bash.deb":
			_, _ = w.Write(bashDeb)
		case "/pool/libfoo1.deb":
			_, _ = w.Write(libfooDeb)
		case "/pool/ssl_old.deb":
			_, _ = w.Write(sslOld)
		case "/pool/ssl_new.deb":
			_, _ = w.Write(sslNew)
		case "/pool/python3.deb":
			_, _ = w.Write(pyDeb)
		case "/pool/ffmpeg.deb":
			_, _ = w.Write(ffmpegDeb)
		case "/pool/futuristic.deb":
			_, _ = w.Write(badNewLibcApp)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	tmp := t.TempDir()
	emptyDelta := filepath.Join(tmp, "empty-delta.list")
	if err := os.WriteFile(emptyDelta, []byte("# empty\n"), 0o644); err != nil {
		t.Fatalf("write empty delta config: %v", err)
	}
	baseRT := filepath.Join(tmp, "noble.runtime.tar.zst")
	_, err := Pack(context.Background(), PackOptions{
		Kind:            KindRuntime,
		Distro:          "noble",
		DeltaConfigPath: emptyDelta,
		Roots:           []string{"libfoo1", "libssl3t64"},
		Sources:         []repo.Source{{URI: srv.URL, Suite: "noble", Components: []string{"main"}, Arch: "amd64", Trusted: true}},
		ClientOpts:      repo.ClientOptions{AllowUnsigned: true},
		CacheDir:        filepath.Join(tmp, "cache1"),
		OutputPath:      baseRT,
	})
	if err != nil {
		t.Fatalf("Pack base runtime: %v", err)
	}

	// Switch repo to later state with newer libssl3t64, python3, ffmpeg, and libc6 2.40.
	useUpdatedRepo = true

	patch1Path := filepath.Join(tmp, "patch1.runtime-delta.tar.zst")
	patch1, err := Pack(context.Background(), PackOptions{
		Kind:             KindRuntimeDelta,
		DeltaConfigPath:  emptyDelta,
		BaseRuntimePaths: []string{baseRT},
		Roots:            []string{"python3"},
		ExposeShims:      []string{"python3"},
		Sources:          []repo.Source{{URI: srv.URL, Suite: "noble", Components: []string{"main"}, Arch: "amd64", Trusted: true}},
		ClientOpts:       repo.ClientOptions{AllowUnsigned: true},
		CacheDir:         filepath.Join(tmp, "cache2"),
		OutputPath:       patch1Path,
	})
	if err != nil {
		t.Fatalf("Pack runtime-delta patch1: %v", err)
	}
	if patch1.Kind != KindRuntimeDelta || patch1.Distro != "noble" {
		t.Fatalf("unexpected patch1 manifest: %+v", patch1)
	}
	if len(patch1.ExposeShims) != 1 || patch1.ExposeShims[0] != "python3" {
		t.Fatalf("unexpected ExposeShims: %v", patch1.ExposeShims)
	}
	// Expect only libssl3t64 (upgraded non-core) + python3 (libc6, bash, libfoo1 omitted).
	if len(patch1.Packages) != 2 || patch1.Packages[0].Package != "libssl3t64" || patch1.Packages[1].Package != "python3" {
		t.Fatalf("unexpected patch1 packages: %+v", patch1.Packages)
	}

	// Sequential delta: baseRT + patch1 -> pack ffmpeg (must omit python3 and libssl3t64).
	patch2Path := filepath.Join(tmp, "patch2.runtime-delta.tar.zst")
	patch2, err := Pack(context.Background(), PackOptions{
		Kind:             KindRuntimeDelta,
		DeltaConfigPath:  emptyDelta,
		BaseRuntimePaths: []string{baseRT, patch1Path},
		Roots:            []string{"ffmpeg"},
		Sources:          []repo.Source{{URI: srv.URL, Suite: "noble", Components: []string{"main"}, Arch: "amd64", Trusted: true}},
		ClientOpts:       repo.ClientOptions{AllowUnsigned: true},
		CacheDir:         filepath.Join(tmp, "cache3"),
		OutputPath:       patch2Path,
	})
	if err != nil {
		t.Fatalf("Pack runtime-delta patch2: %v", err)
	}
	if len(patch2.Packages) != 1 || patch2.Packages[0].Package != "ffmpeg" {
		t.Fatalf("expected only ffmpeg in sequential patch2, got %+v", patch2.Packages)
	}

	// Explicitly requesting an upgraded non-core package (libssl3t64 3.0.13-2 > 3.0.13-1 in baseRT) must pack it.
	sslUpgradePath := filepath.Join(tmp, "ssl-upgrade.runtime-delta.tar.zst")
	sslUpgrade, err := Pack(context.Background(), PackOptions{
		Kind:             KindRuntimeDelta,
		DeltaConfigPath:  emptyDelta,
		BaseRuntimePaths: []string{baseRT},
		Roots:            []string{"libssl3t64"},
		Sources:          []repo.Source{{URI: srv.URL, Suite: "noble", Components: []string{"main"}, Arch: "amd64", Trusted: true}},
		ClientOpts:       repo.ClientOptions{AllowUnsigned: true},
		CacheDir:         filepath.Join(tmp, "cache-ssl"),
		OutputPath:       sslUpgradePath,
	})
	if err != nil {
		t.Fatalf("Pack libssl3t64 upgrade delta: %v", err)
	}
	if len(sslUpgrade.Packages) != 1 || sslUpgrade.Packages[0].Package != "libssl3t64" || sslUpgrade.Packages[0].Version != "3.0.13-2" {
		t.Fatalf("expected upgraded libssl3t64 3.0.13-2 in delta, got %+v", sslUpgrade.Packages)
	}

	// Incompatible package requiring locked libc6 >= 2.40 must fail with full rebuild guidance.
	_, err = Pack(context.Background(), PackOptions{
		Kind:             KindRuntimeDelta,
		DeltaConfigPath:  emptyDelta,
		BaseRuntimePaths: []string{baseRT},
		Roots:            []string{"futuristic"},
		Sources:          []repo.Source{{URI: srv.URL, Suite: "noble", Components: []string{"main"}, Arch: "amd64", Trusted: true}},
		ClientOpts:       repo.ClientOptions{AllowUnsigned: true},
		CacheDir:         filepath.Join(tmp, "cache4"),
		OutputPath:       filepath.Join(tmp, "bad.runtime-delta.tar.zst"),
	})
	if err == nil || !strings.Contains(err.Error(), "runtime pack") {
		t.Fatalf("expected full runtime rebuild guidance error, got: %v", err)
	}
}

func TestParseAndPackRuntimeDefaultPlusDeltaConfigs(t *testing.T) {
	// Verify parser supports # comments, inline comments, a|b groups, [desktop], [expose_shims], and CRLF.
	cfgData := []byte("# header\r\nlibc6\r\nbash # shell\r\nlibssl3t64 | libssl3\r\n\r\n[desktop]\r\nlibx11-6\r\nlibgtk-3-0t64|libgtk-3-0\r\n\r\n[expose_shims]\r\npython3, ffmpeg\r\n")
	parsed, err := ParseRuntimePackageList(cfgData)
	if err != nil {
		t.Fatalf("ParseRuntimePackageList: %v", err)
	}
	if len(parsed.Entries) != 5 {
		t.Fatalf("unexpected parsed entries: %+v", parsed)
	}
	if len(parsed.ExposeShims) != 2 || parsed.ExposeShims[0] != "ffmpeg" || parsed.ExposeShims[1] != "python3" {
		t.Fatalf("unexpected expose shims: %v", parsed.ExposeShims)
	}

	libcDeb := buildTestDebWithControl(t, "Package: libc6\nVersion: 2.39-0ubuntu8\nArchitecture: amd64\n")
	bashDeb := buildTestDebWithControl(t, "Package: bash\nVersion: 5.2-1\nArchitecture: amd64\nDepends: libc6 (>= 2.38)\n")
	sslDeb := buildTestDebWithControl(t, "Package: libssl3t64\nVersion: 3.0.13-1\nArchitecture: amd64\n")
	x11Deb := buildTestDebWithControl(t, "Package: libx11-6\nVersion: 1.8.7-1\nArchitecture: amd64\nDepends: libc6 (>= 2.38)\n")
	pyDepDeb := buildTestDebWithControl(t, "Package: libpython3\nVersion: 3.12-1\nArchitecture: amd64\nDepends: libc6 (>= 2.38), libssl3t64\n")
	pyDeb := buildTestDebWithControl(t, "Package: python3\nVersion: 3.12-1\nArchitecture: amd64\nDepends: libpython3, bash\n")

	sumHex := func(b []byte) string {
		s := sha256.Sum256(b)
		return hex.EncodeToString(s[:])
	}
	var idxTxt strings.Builder
	entries := []struct {
		stanza string
		data   []byte
	}{
		{"Package: libc6\nVersion: 2.39-0ubuntu8\nArchitecture: amd64\nFilename: pool/libc6.deb\n", libcDeb},
		{"Package: bash\nVersion: 5.2-1\nArchitecture: amd64\nDepends: libc6 (>= 2.38)\nFilename: pool/bash.deb\n", bashDeb},
		{"Package: libssl3t64\nVersion: 3.0.13-1\nArchitecture: amd64\nFilename: pool/ssl.deb\n", sslDeb},
		{"Package: libx11-6\nVersion: 1.8.7-1\nArchitecture: amd64\nDepends: libc6 (>= 2.38)\nFilename: pool/libx11.deb\n", x11Deb},
		{"Package: libpython3\nVersion: 3.12-1\nArchitecture: amd64\nDepends: libc6 (>= 2.38), libssl3t64\nFilename: pool/libpython3.deb\n", pyDepDeb},
		{"Package: python3\nVersion: 3.12-1\nArchitecture: amd64\nDepends: libpython3, bash\nFilename: pool/python3.deb\n", pyDeb},
	}
	for _, e := range entries {
		idxTxt.WriteString(e.stanza)
		idxTxt.WriteString(fmt.Sprintf("Size: %d\nSHA256: %s\n\n", len(e.data), sumHex(e.data)))
	}
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte(idxTxt.String()))
	_ = gw.Close()
	gzBytes := gzBuf.Bytes()
	relTxt := fmt.Sprintf("Suite: noble\nSHA256:\n %s %d main/binary-amd64/Packages.gz\n", sumHex(gzBytes), len(gzBytes))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dists/noble/Release":
			_, _ = w.Write([]byte(relTxt))
		case "/dists/noble/main/binary-amd64/Packages.gz":
			_, _ = w.Write(gzBytes)
		case "/pool/libc6.deb":
			_, _ = w.Write(libcDeb)
		case "/pool/bash.deb":
			_, _ = w.Write(bashDeb)
		case "/pool/ssl.deb":
			_, _ = w.Write(sslDeb)
		case "/pool/libx11.deb":
			_, _ = w.Write(x11Deb)
		case "/pool/libpython3.deb":
			_, _ = w.Write(pyDepDeb)
		case "/pool/python3.deb":
			_, _ = w.Write(pyDeb)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	tmp := t.TempDir()
	defCfgPath := filepath.Join(tmp, "runtime-default.list")
	deltaCfgPath := filepath.Join(tmp, "runtime-delta.list")
	if err := os.WriteFile(defCfgPath, []byte("libc6\nbash\nlibssl3t64|libssl3\n[desktop]\nlibx11-6\n"), 0o644); err != nil {
		t.Fatalf("write defCfg: %v", err)
	}
	// Include bash in deltaCfg too to verify already-in-default roots are skipped cleanly in delta pack!
	if err := os.WriteFile(deltaCfgPath, []byte("bash\npython3\n[expose_shims]\npython3\n"), 0o644); err != nil {
		t.Fatalf("write deltaCfg: %v", err)
	}

	// 1) Full runtime pack must include BOTH default + delta packages.
	fullOut := filepath.Join(tmp, "full.runtime.tar.zst")
	fullManifest, err := Pack(context.Background(), PackOptions{
		Kind:              KindRuntime,
		Distro:            "noble",
		DefaultConfigPath: defCfgPath,
		DeltaConfigPath:   deltaCfgPath,
		Sources:           []repo.Source{{URI: srv.URL, Suite: "noble", Components: []string{"main"}, Arch: "amd64", Trusted: true}},
		ClientOpts:        repo.ClientOptions{AllowUnsigned: true},
		CacheDir:          filepath.Join(tmp, "cache-full"),
		OutputPath:        fullOut,
	})
	if err != nil {
		t.Fatalf("Pack full runtime: %v", err)
	}
	if len(fullManifest.Packages) != 6 {
		t.Fatalf("expected all 6 packages (default + desktop + delta) in full runtime, got %+v", fullManifest.Packages)
	}

	// 2) Incremental runtime-delta pack WITHOUT --against uses default config as baseline and packs ONLY delta packages.
	deltaOut := filepath.Join(tmp, "extra.runtime-delta.tar.zst")
	deltaManifest, err := Pack(context.Background(), PackOptions{
		Kind:              KindRuntimeDelta,
		Distro:            "noble",
		DefaultConfigPath: defCfgPath,
		DeltaConfigPath:   deltaCfgPath,
		Sources:           []repo.Source{{URI: srv.URL, Suite: "noble", Components: []string{"main"}, Arch: "amd64", Trusted: true}},
		ClientOpts:        repo.ClientOptions{AllowUnsigned: true},
		CacheDir:          filepath.Join(tmp, "cache-delta"),
		OutputPath:        deltaOut,
	})
	if err != nil {
		t.Fatalf("Pack delta runtime without --against: %v", err)
	}
	if deltaManifest.Kind != KindRuntimeDelta || deltaManifest.AgainstHostGlibc != "GLIBC_2.39" {
		t.Fatalf("unexpected delta manifest metadata: %+v", deltaManifest)
	}
	if len(deltaManifest.ExposeShims) != 1 || deltaManifest.ExposeShims[0] != "python3" {
		t.Fatalf("expected ExposeShims=[python3] from delta config, got %v", deltaManifest.ExposeShims)
	}
	if len(deltaManifest.Packages) != 2 || deltaManifest.Packages[0].Package != "libpython3" || deltaManifest.Packages[1].Package != "python3" {
		t.Fatalf("expected only [libpython3, python3] in delta pack, got %+v", deltaManifest.Packages)
	}
	if len(deltaManifest.Roots) != 1 || deltaManifest.Roots[0] != "python3" {
		t.Fatalf("expected filtered delta manifest.Roots=[python3] (bash omitted), got %v", deltaManifest.Roots)
	}
}

func TestPackCompatFallbackForMissingDefaultPackage(t *testing.T) {
	libcDeb := buildTestDebWithControl(t, "Package: libc6\nVersion: 2.39-0ubuntu8\nArchitecture: amd64\n")
	gtkT64Deb := buildTestDebWithControl(t, "Package: libgtk-3-0t64\nVersion: 3.24.41-4\nArchitecture: amd64\nProvides: libgtk-3-0 (= 3.24.41-4)\nDepends: libc6 (>= 2.38)\n")
	icuDeb := buildTestDebWithControl(t, "Package: libicu70\nVersion: 70.1-2\nArchitecture: amd64\nDepends: libc6 (>= 2.34)\n")
	webkit40Deb := buildTestDebWithControl(t, "Package: libwebkit2gtk-4.0-37\nVersion: 2.50.4-0ubuntu0.22.04.1\nArchitecture: amd64\nDepends: libc6 (>= 2.34), libgtk-3-0 (>= 3.22), libicu70 (>= 70.1)\n")
	appDeb := buildTestDebWithControl(t, "Package: tinyrdm\nVersion: 1.2.7\nArchitecture: amd64\nDepends: libwebkit2gtk-4.0-37\n")

	sumHex := func(b []byte) string {
		s := sha256.Sum256(b)
		return hex.EncodeToString(s[:])
	}
	makeIdx := func(entries []struct {
		stanza string
		data   []byte
	}) []byte {
		var txt strings.Builder
		for _, e := range entries {
			txt.WriteString(e.stanza)
			txt.WriteString(fmt.Sprintf("Size: %d\nSHA256: %s\n\n", len(e.data), sumHex(e.data)))
		}
		var gzBuf bytes.Buffer
		gw := gzip.NewWriter(&gzBuf)
		_, _ = gw.Write([]byte(txt.String()))
		_ = gw.Close()
		return gzBuf.Bytes()
	}

	nobleIdx := makeIdx([]struct {
		stanza string
		data   []byte
	}{
		{"Package: libc6\nVersion: 2.39-0ubuntu8\nArchitecture: amd64\nFilename: pool/libc6.deb\n", libcDeb},
		{"Package: libgtk-3-0t64\nVersion: 3.24.41-4\nArchitecture: amd64\nProvides: libgtk-3-0 (= 3.24.41-4)\nDepends: libc6 (>= 2.38)\nFilename: pool/gtk.deb\n", gtkT64Deb},
	})
	nobleRel := fmt.Sprintf("Suite: noble\nSHA256:\n %s %d main/binary-amd64/Packages.gz\n", sumHex(nobleIdx), len(nobleIdx))

	jammyIdx := makeIdx([]struct {
		stanza string
		data   []byte
	}{
		{"Package: libicu70\nVersion: 70.1-2\nArchitecture: amd64\nDepends: libc6 (>= 2.34)\nFilename: pool/icu70.deb\n", icuDeb},
		{"Package: libwebkit2gtk-4.0-37\nVersion: 2.50.4-0ubuntu0.22.04.1\nArchitecture: amd64\nDepends: libc6 (>= 2.34), libgtk-3-0 (>= 3.22), libicu70 (>= 70.1)\nFilename: pool/webkit40.deb\n", webkit40Deb},
		{"Package: tinyrdm\nVersion: 1.2.7\nArchitecture: amd64\nDepends: libwebkit2gtk-4.0-37\nFilename: pool/tinyrdm.deb\n", appDeb},
	})
	jammyRel := fmt.Sprintf("Suite: jammy\nSHA256:\n %s %d universe/binary-amd64/Packages.gz\n", sumHex(jammyIdx), len(jammyIdx))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dists/noble/Release":
			_, _ = w.Write([]byte(nobleRel))
		case "/dists/noble/main/binary-amd64/Packages.gz":
			_, _ = w.Write(nobleIdx)
		case "/dists/jammy/Release":
			_, _ = w.Write([]byte(jammyRel))
		case "/dists/jammy/universe/binary-amd64/Packages.gz":
			_, _ = w.Write(jammyIdx)
		case "/pool/libc6.deb":
			_, _ = w.Write(libcDeb)
		case "/pool/gtk.deb":
			_, _ = w.Write(gtkT64Deb)
		case "/pool/icu70.deb":
			_, _ = w.Write(icuDeb)
		case "/pool/webkit40.deb":
			_, _ = w.Write(webkit40Deb)
		case "/pool/tinyrdm.deb":
			_, _ = w.Write(appDeb)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	tmp := t.TempDir()
	defCfgPath := filepath.Join(tmp, "runtime-default.list")
	deltaCfgPath := filepath.Join(tmp, "runtime-delta.list")
	if err := os.WriteFile(defCfgPath, []byte("libc6\nlibgtk-3-0t64|libgtk-3-0\nlibwebkit2gtk-4.0-37\n"), 0o644); err != nil {
		t.Fatalf("write defCfg: %v", err)
	}
	if err := os.WriteFile(deltaCfgPath, []byte("# empty\n"), 0o644); err != nil {
		t.Fatalf("write deltaCfg: %v", err)
	}

	fullOut := filepath.Join(tmp, "noble.runtime.tar.zst")
	manifest, err := Pack(context.Background(), PackOptions{
		Kind:              KindRuntime,
		Distro:            "noble",
		DefaultConfigPath: defCfgPath,
		DeltaConfigPath:   deltaCfgPath,
		Sources:           []repo.Source{{URI: srv.URL, Suite: "noble", Components: []string{"main"}, Arch: "amd64", Trusted: true}},
		CompatSources:     []repo.Source{{URI: srv.URL, Suite: "jammy", Components: []string{"universe"}, Arch: "amd64", Trusted: true}},
		ClientOpts:        repo.ClientOptions{AllowUnsigned: true},
		CacheDir:          filepath.Join(tmp, "cache"),
		OutputPath:        fullOut,
	})
	if err != nil {
		t.Fatalf("Pack with compat fallback: %v", err)
	}
	got := make(map[string]bool)
	for _, p := range manifest.Packages {
		got[p.Package] = true
	}
	for _, want := range []string{"libc6", "libgtk-3-0t64", "libicu70", "libwebkit2gtk-4.0-37"} {
		if !got[want] {
			t.Fatalf("expected package %s in packed runtime, got %+v", want, manifest.Packages)
		}
	}
	if got["tinyrdm"] {
		t.Fatalf("unexpected unrelated package tinyrdm in packed runtime")
	}

	// Verify delta pack without --against treats compat-resolved libwebkit2gtk-4.0-37 as already in baseline.
	nobleIdx = makeIdx([]struct {
		stanza string
		data   []byte
	}{
		{"Package: libc6\nVersion: 2.39-0ubuntu8\nArchitecture: amd64\nFilename: pool/libc6.deb\n", libcDeb},
		{"Package: libgtk-3-0t64\nVersion: 3.24.41-4\nArchitecture: amd64\nProvides: libgtk-3-0 (= 3.24.41-4)\nDepends: libc6 (>= 2.38)\nFilename: pool/gtk.deb\n", gtkT64Deb},
		{"Package: tinyrdm\nVersion: 1.2.7\nArchitecture: amd64\nDepends: libwebkit2gtk-4.0-37\nFilename: pool/tinyrdm.deb\n", appDeb},
	})
	nobleRel = fmt.Sprintf("Suite: noble\nSHA256:\n %s %d main/binary-amd64/Packages.gz\n", sumHex(nobleIdx), len(nobleIdx))
	deltaOut := filepath.Join(tmp, "delta.runtime-delta.tar.zst")
	deltaManifest, err := Pack(context.Background(), PackOptions{
		Kind:              KindRuntimeDelta,
		Distro:            "noble",
		DefaultConfigPath: defCfgPath,
		DeltaConfigPath:   deltaCfgPath,
		Roots:             []string{"tinyrdm"},
		Sources:           []repo.Source{{URI: srv.URL, Suite: "noble", Components: []string{"main"}, Arch: "amd64", Trusted: true}},
		CompatSources:     []repo.Source{{URI: srv.URL, Suite: "jammy", Components: []string{"universe"}, Arch: "amd64", Trusted: true}},
		ClientOpts:        repo.ClientOptions{AllowUnsigned: true},
		CacheDir:          filepath.Join(tmp, "cache-delta"),
		OutputPath:        deltaOut,
	})
	if err != nil {
		t.Fatalf("Pack delta with compat baseline: %v", err)
	}
	if len(deltaManifest.Packages) != 1 || deltaManifest.Packages[0].Package != "tinyrdm" {
		t.Fatalf("expected only [tinyrdm] since libwebkit2gtk-4.0-37 is in compat baseline, got %+v", deltaManifest.Packages)
	}
}
