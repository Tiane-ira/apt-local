package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"

	"github.com/apt-local/apt-local/internal/bundle"
	"github.com/apt-local/apt-local/internal/config"
	"github.com/apt-local/apt-local/internal/deb"
	aptruntime "github.com/apt-local/apt-local/internal/runtime"
	"github.com/apt-local/apt-local/internal/shim"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "__internal-probe-userns":
			os.Exit(0)
		case "__internal-exec":
			if err := aptruntime.RunInternalExec(); err != nil {
				fmt.Fprintf(os.Stderr, "apt-local internal-exec: %v\n", err)
				os.Exit(1)
			}
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}

func makeTestDeb(t *testing.T, pkgName, ver, depends string, files map[string]string) string {
	t.Helper()
	raw := makeTestDebBytes(t, pkgName, ver, depends, files)
	out := filepath.Join(t.TempDir(), pkgName+"_"+ver+"_amd64.deb")
	if err := os.WriteFile(out, raw, 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	return out
}

func makeTestDebBytes(t *testing.T, pkgName, ver, depends string, files map[string]string) []byte {
	t.Helper()
	ctrl := "Package: " + pkgName + "\nVersion: " + ver + "\nArchitecture: amd64\n"
	if depends != "" {
		ctrl += "Depends: " + depends + "\n"
	}
	ctrlTar := tarGzBytes(t, map[string]string{"./control": ctrl})
	dataTar := tarGzBytes(t, files)
	raw, err := deb.BuildAr([]deb.ArMember{
		{Name: "debian-binary", Data: []byte("2.0\n")},
		{Name: "control.tar.gz", Data: ctrlTar},
		{Name: "data.tar.gz", Data: dataTar},
	})
	if err != nil {
		t.Fatalf("BuildAr: %v", err)
	}
	return raw
}

func tarGzBytes(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{
			Name: name,
			Mode: 0o755,
			Size: int64(len(body)),
		}); err != nil {
			t.Fatalf("WriteHeader: %v", err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}
	_ = tw.Close()
	_ = gw.Close()
	return buf.Bytes()
}

func TestCLIInstallListRemoveFlow(t *testing.T) {
	base := t.TempDir()
	t.Setenv("APT_LOCAL_CONFIG_DIR", filepath.Join(base, "cfg"))
	t.Setenv("APT_LOCAL_CACHE_DIR", filepath.Join(base, "cache"))
	t.Setenv("APT_LOCAL_DATA_DIR", filepath.Join(base, "data"))
	t.Setenv("APT_LOCAL_STATE_DIR", filepath.Join(base, "state"))

	libDeb := makeTestDeb(t, "libdemo1", "1.0-1", "", map[string]string{
		"./usr/lib/x86_64-linux-gnu/libdemo.so.1": "dummy-so",
	})
	appDeb := makeTestDeb(t, "demo-cli", "2.0-1", "libdemo1 (>= 1.0)", map[string]string{
		"./usr/bin/demo-cli": "#!/bin/sh\necho ok\n",
	})

	runCLI := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := buildRootCmd()
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(args)
		if err := cmd.Execute(); err != nil {
			t.Fatalf("apt-local %v failed: %v\noutput:\n%s", args, err, out.String())
		}
		return out.String()
	}

	out := runCLI("install", appDeb, libDeb)
	if !strings.Contains(out, "Unpacking libdemo1") || !strings.Contains(out, "Unpacking demo-cli") {
		t.Fatalf("unexpected install output:\n%s", out)
	}

	listOut := runCLI("list")
	if !strings.Contains(listOut, "demo-cli") || !strings.Contains(listOut, "libdemo1") {
		t.Fatalf("unexpected list output:\n%s", listOut)
	}

	runCLI("remove", "demo-cli")
	binPath := filepath.Join(base, "data", "envs", "default", "rootfs", "usr", "bin", "demo-cli")
	if _, err := os.Stat(binPath); !os.IsNotExist(err) {
		t.Fatalf("expected demo-cli binary removed, err=%v", err)
	}
}

func TestCLIDesktopIntegration(t *testing.T) {
	base := t.TempDir()
	t.Setenv("APT_LOCAL_CONFIG_DIR", filepath.Join(base, "cfg"))
	t.Setenv("APT_LOCAL_CACHE_DIR", filepath.Join(base, "cache"))
	t.Setenv("APT_LOCAL_DATA_DIR", filepath.Join(base, "data"))
	t.Setenv("APT_LOCAL_STATE_DIR", filepath.Join(base, "state"))
	t.Setenv("APT_LOCAL_HOST_XDG_DATA_HOME", filepath.Join(base, "host-xdg"))

	pkgDeb := makeTestDeb(t, "suite-app", "1.0-1", "", map[string]string{
		"./usr/bin/suite-app":                  "#!/bin/sh\necho hi\n",
		"./usr/share/applications/suite.desktop": "[Desktop Entry]\nName=Suite\nExec=/usr/bin/suite-app %U\nType=Application\n",
	})

	runCLI := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := buildRootCmd()
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(args)
		if err := cmd.Execute(); err != nil {
			t.Fatalf("apt-local %v failed: %v\noutput:\n%s", args, err, out.String())
		}
		return out.String()
	}

	out := runCLI("install", pkgDeb)
	if !strings.Contains(out, "Exported desktop entries") {
		t.Fatalf("expected desktop registration in output:\n%s", out)
	}

	deskList := runCLI("desktop", "list")
	if !strings.Contains(deskList, "apt-local-default-suite.desktop") {
		t.Fatalf("unexpected desktop list:\n%s", deskList)
	}

	runCLI("remove", "suite-app")
	if deskAfter := runCLI("desktop", "list"); strings.TrimSpace(deskAfter) != "" {
		t.Fatalf("expected desktop exports cleaned after remove, got:\n%s", deskAfter)
	}
}

func makeTestDebWithControl(t *testing.T, pkgName, ver, depends string, conffiles []string, files map[string]string) string {
	t.Helper()
	ctrl := "Package: " + pkgName + "\nVersion: " + ver + "\nArchitecture: amd64\n"
	if depends != "" {
		ctrl += "Depends: " + depends + "\n"
	}
	ctrlFiles := map[string]string{"./control": ctrl}
	if len(conffiles) > 0 {
		ctrlFiles["./conffiles"] = strings.Join(conffiles, "\n") + "\n"
	}
	ctrlTar := tarGzBytes(t, ctrlFiles)
	dataTar := tarGzBytes(t, files)
	raw, err := deb.BuildAr([]deb.ArMember{
		{Name: "debian-binary", Data: []byte("2.0\n")},
		{Name: "control.tar.gz", Data: ctrlTar},
		{Name: "data.tar.gz", Data: dataTar},
	})
	if err != nil {
		t.Fatalf("BuildAr: %v", err)
	}
	out := filepath.Join(t.TempDir(), pkgName+"_"+ver+"_amd64.deb")
	if err := os.WriteFile(out, raw, 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	return out
}

func TestCLIUpgradeConffileAutoremovePurge(t *testing.T) {
	base := t.TempDir()
	t.Setenv("APT_LOCAL_CONFIG_DIR", filepath.Join(base, "cfg"))
	t.Setenv("APT_LOCAL_CACHE_DIR", filepath.Join(base, "cache"))
	t.Setenv("APT_LOCAL_DATA_DIR", filepath.Join(base, "data"))
	t.Setenv("APT_LOCAL_STATE_DIR", filepath.Join(base, "state"))

	libDeb := makeTestDebWithControl(t, "libautodep", "1.0-1", "", nil, map[string]string{
		"./usr/lib/x86_64-linux-gnu/libauto.so.1": "v1",
	})
	appV1 := makeTestDebWithControl(t, "myapp", "1.0-1", "libautodep (>= 1.0)", []string{"/etc/myapp.conf"}, map[string]string{
		"./usr/bin/myapp":     "v1",
		"./usr/bin/myapp-old": "stale",
		"./etc/myapp.conf":    "default=1\n",
	})
	appV2 := makeTestDebWithControl(t, "myapp", "2.0-1", "libautodep (>= 1.0)", []string{"/etc/myapp.conf"}, map[string]string{
		"./usr/bin/myapp":  "v2",
		"./etc/myapp.conf": "default=2\n",
	})

	runCLI := func(args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := buildRootCmd()
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(args)
		err := cmd.Execute()
		return out.String(), err
	}

	// Install myapp v1 + libautodep via --bundle style root (or install appV1 + libDeb together -> both manual,
	// so test autoremove by marking libautodep as auto or testing reverse-dep protection first).
	if out, err := runCLI("install", appV1, libDeb); err != nil {
		t.Fatalf("install v1 failed: %v\n%s", err, out)
	}

	// Reverse-dep protection: removing libautodep while myapp depends on it must fail.
	if _, err := runCLI("remove", "libautodep"); err == nil {
		t.Fatalf("expected reverse dependency error when removing libautodep")
	}

	// Simulate user editing conffile before upgrading to v2.
	confPath := filepath.Join(base, "data", "envs", "default", "rootfs", "etc", "myapp.conf")
	if err := os.WriteFile(confPath, []byte("custom=true\n"), 0o644); err != nil {
		t.Fatalf("modify conffile: %v", err)
	}

	out, err := runCLI("install", appV2)
	if err != nil {
		t.Fatalf("upgrade v2 failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "Upgrading myapp (1.0-1 -> 2.0-1)") {
		t.Fatalf("expected upgrade message, got:\n%s", out)
	}
	// User-edited conffile preserved, new default written to .dpkg-dist, stale file removed.
	gotConf, _ := os.ReadFile(confPath)
	if string(gotConf) != "custom=true\n" {
		t.Fatalf("expected custom conffile preserved, got %q", string(gotConf))
	}
	if _, err := os.Stat(confPath + ".dpkg-dist"); err != nil {
		t.Fatalf("expected .dpkg-dist created on conffile conflict: %v", err)
	}
	stalePath := filepath.Join(base, "data", "envs", "default", "rootfs", "usr", "bin", "myapp-old")
	if _, err := os.Stat(stalePath); !os.IsNotExist(err) {
		t.Fatalf("expected stale file myapp-old removed on upgrade, err=%v", err)
	}

	// info
	infoOut, err := runCLI("info", "myapp")
	if err != nil || !strings.Contains(infoOut, "2.0-1") {
		t.Fatalf("info myapp = (%q, %v)", infoOut, err)
	}

	// remove preserves conffile; purge removes it completely.
	if _, err := runCLI("remove", "myapp"); err != nil {
		t.Fatalf("remove myapp: %v", err)
	}
	if _, err := os.Stat(confPath); err != nil {
		t.Fatalf("expected conffile preserved after remove: %v", err)
	}
	if _, err := runCLI("purge", "myapp"); err != nil {
		t.Fatalf("purge myapp: %v", err)
	}
	if _, err := os.Stat(confPath); !os.IsNotExist(err) {
		t.Fatalf("expected conffile deleted after purge, err=%v", err)
	}
}

func makeSyntheticELFWithGlibc(t *testing.T, verdefTag, verneedTag string) []byte {
	t.Helper()
	// Build a minimal 64-bit little-endian ELF with .dynstr and optional SHT_GNU_VERDEF / SHT_GNU_VERNEED.
	const (
		ehdrSize = 64
		shdrSize = 64
	)
	dynstr := []byte("\x00libc.so.6\x00")
	var defOff, needOff uint32
	if verdefTag != "" {
		defOff = uint32(len(dynstr))
		dynstr = append(dynstr, append([]byte(verdefTag), 0)...)
	}
	if verneedTag != "" {
		needOff = uint32(len(dynstr))
		dynstr = append(dynstr, append([]byte(verneedTag), 0)...)
	}

	var verdefBytes []byte
	if verdefTag != "" {
		var b bytes.Buffer
		_ = binary.Write(&b, binary.LittleEndian, uint16(1))  // vd_version
		_ = binary.Write(&b, binary.LittleEndian, uint16(0))  // vd_flags (non-base)
		_ = binary.Write(&b, binary.LittleEndian, uint16(2))  // vd_ndx
		_ = binary.Write(&b, binary.LittleEndian, uint16(1))  // vd_cnt
		_ = binary.Write(&b, binary.LittleEndian, uint32(0))  // vd_hash
		_ = binary.Write(&b, binary.LittleEndian, uint32(20)) // vd_aux
		_ = binary.Write(&b, binary.LittleEndian, uint32(0))  // vd_next
		_ = binary.Write(&b, binary.LittleEndian, defOff)     // vda_name
		_ = binary.Write(&b, binary.LittleEndian, uint32(0))  // vda_next
		verdefBytes = b.Bytes()
	}

	var verneedBytes []byte
	if verneedTag != "" {
		var b bytes.Buffer
		_ = binary.Write(&b, binary.LittleEndian, uint16(1))  // vn_version
		_ = binary.Write(&b, binary.LittleEndian, uint16(1))  // vn_cnt
		_ = binary.Write(&b, binary.LittleEndian, uint32(1))  // vn_file ("libc.so.6")
		_ = binary.Write(&b, binary.LittleEndian, uint32(16)) // vn_aux
		_ = binary.Write(&b, binary.LittleEndian, uint32(0))  // vn_next
		_ = binary.Write(&b, binary.LittleEndian, uint32(0))  // vna_hash
		_ = binary.Write(&b, binary.LittleEndian, uint16(0))  // vna_flags
		_ = binary.Write(&b, binary.LittleEndian, uint16(2))  // vna_other
		_ = binary.Write(&b, binary.LittleEndian, needOff)    // vna_name
		_ = binary.Write(&b, binary.LittleEndian, uint32(0))  // vna_next
		verneedBytes = b.Bytes()
	}

	shstrtab := []byte("\x00.dynstr\x00.gnu.version_d\x00.gnu.version_r\x00.shstrtab\x00")
	// Sections: 0=NULL, 1=.dynstr, 2=.gnu.version_d, 3=.gnu.version_r, 4=.shstrtab
	var body bytes.Buffer
	dynstrOffset := ehdrSize
	body.Write(dynstr)
	verdefOffset := ehdrSize + body.Len()
	body.Write(verdefBytes)
	verneedOffset := ehdrSize + body.Len()
	body.Write(verneedBytes)
	shstrOffset := ehdrSize + body.Len()
	body.Write(shstrtab)
	shoff := ehdrSize + body.Len()

	var elfBuf bytes.Buffer
	hdr := make([]byte, ehdrSize)
	copy(hdr[0:4], "\x7fELF")
	hdr[4] = 2 // ELFCLASS64
	hdr[5] = 1 // ELFDATA2LSB
	hdr[6] = 1
	binary.LittleEndian.PutUint16(hdr[16:18], 3) // ET_DYN
	binary.LittleEndian.PutUint16(hdr[18:20], 62)
	binary.LittleEndian.PutUint32(hdr[20:24], 1)
	binary.LittleEndian.PutUint64(hdr[40:48], uint64(shoff))
	binary.LittleEndian.PutUint16(hdr[52:54], ehdrSize)
	binary.LittleEndian.PutUint16(hdr[58:60], shdrSize)
	binary.LittleEndian.PutUint16(hdr[60:62], 5) // e_shnum
	binary.LittleEndian.PutUint16(hdr[62:64], 4) // e_shstrndx
	elfBuf.Write(hdr)
	elfBuf.Write(body.Bytes())

	writeShdr := func(nameIdx uint32, typ uint32, off, sz, link uint64) {
		sh := make([]byte, shdrSize)
		binary.LittleEndian.PutUint32(sh[0:4], nameIdx)
		binary.LittleEndian.PutUint32(sh[4:8], typ)
		binary.LittleEndian.PutUint64(sh[24:32], off)
		binary.LittleEndian.PutUint64(sh[32:40], sz)
		binary.LittleEndian.PutUint32(sh[40:44], uint32(link))
		elfBuf.Write(sh)
	}
	writeShdr(0, 0, 0, 0, 0)
	writeShdr(1, uint32(elf.SHT_STRTAB), uint64(dynstrOffset), uint64(len(dynstr)), 0)
	if len(verdefBytes) > 0 {
		writeShdr(9, uint32(elf.SHT_GNU_VERDEF), uint64(verdefOffset), uint64(len(verdefBytes)), 1)
	} else {
		writeShdr(9, uint32(elf.SHT_NULL), 0, 0, 0)
	}
	if len(verneedBytes) > 0 {
		writeShdr(24, uint32(elf.SHT_GNU_VERNEED), uint64(verneedOffset), uint64(len(verneedBytes)), 1)
	} else {
		writeShdr(24, uint32(elf.SHT_NULL), 0, 0, 0)
	}
	writeShdr(39, uint32(elf.SHT_STRTAB), uint64(shstrOffset), uint64(len(shstrtab)), 0)
	return elfBuf.Bytes()
}

func TestCLIRuntimeImportAndAutoRoute(t *testing.T) {
	base := t.TempDir()
	t.Setenv("APT_LOCAL_CONFIG_DIR", filepath.Join(base, "cfg"))
	t.Setenv("APT_LOCAL_CACHE_DIR", filepath.Join(base, "cache"))
	t.Setenv("APT_LOCAL_DATA_DIR", filepath.Join(base, "data"))
	t.Setenv("APT_LOCAL_STATE_DIR", filepath.Join(base, "state"))

	runCLI := func(args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := buildRootCmd()
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(args)
		err := cmd.Execute()
		return out.String(), err
	}

	origProbe := inspectHostGlibc
	inspectHostGlibc = func() (string, string, error) {
		return "/lib/x86_64-linux-gnu/libc.so.6", "GLIBC_2.30", nil
	}
	t.Cleanup(func() { inspectHostGlibc = origProbe })

	// Build a synthetic runtime archive containing libc6 (GLIBC_2.39) and dash (/bin/sh).
	rtDir := filepath.Join(base, "rt-debs")
	_ = os.MkdirAll(rtDir, 0o755)
	libcBytes := makeSyntheticELFWithGlibc(t, "GLIBC_2.39", "")
	libcDebBytes := makeTestDebBytes(t, "libc6", "2.39-0ubuntu8", "", map[string]string{
		"./lib/x86_64-linux-gnu/libc.so.6": string(libcBytes),
		"./lib64/ld-linux-x86-64.so.2":     "linker",
		"./usr/bin/ldd":                    "#!/bin/sh\n",
	})
	dashDebBytes := makeTestDebBytes(t, "dash", "0.5.12-6", "libc6 (>= 2.34)", map[string]string{
		"./bin/sh": "#!/bin/sh\n",
	})
	libcLoosePath := filepath.Join(rtDir, "libc6.deb")
	_ = os.WriteFile(libcLoosePath, libcDebBytes, 0o644)
	_ = os.WriteFile(filepath.Join(rtDir, "dash.deb"), dashDebBytes, 0o644)

	sumHex := func(b []byte) string {
		s := sha256.Sum256(b)
		return hex.EncodeToString(s[:])
	}
	pkgIdx := fmt.Sprintf(
		"Package: libc6\nVersion: 2.39-0ubuntu8\nArchitecture: amd64\nFilename: pool/libc6.deb\nSize: %d\nSHA256: %s\n\n"+
			"Package: dash\nVersion: 0.5.12-6\nArchitecture: amd64\nDepends: libc6 (>= 2.34)\nFilename: pool/dash.deb\nSize: %d\nSHA256: %s\n\n",
		len(libcDebBytes), sumHex(libcDebBytes),
		len(dashDebBytes), sumHex(dashDebBytes),
	)
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte(pkgIdx))
	_ = gw.Close()
	gzBytes := gzBuf.Bytes()
	relTxt := fmt.Sprintf("Suite: noble\nSHA256:\n %s %d main/binary-amd64/Packages.gz\n", sumHex(gzBytes), len(gzBytes))

	rtSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dists/noble/Release":
			_, _ = w.Write([]byte(relTxt))
		case "/dists/noble/main/binary-amd64/Packages.gz":
			_, _ = w.Write(gzBytes)
		case "/pool/libc6.deb":
			_, _ = w.Write(libcDebBytes)
		case "/pool/dash.deb":
			_, _ = w.Write(dashDebBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer rtSrv.Close()

	emptyDelta := filepath.Join(base, "empty-delta.list")
	if err := os.WriteFile(emptyDelta, []byte("# empty\n"), 0o644); err != nil {
		t.Fatalf("write empty delta config: %v", err)
	}

	rtArchive := filepath.Join(base, "glibc-noble.runtime.tar.zst")
	if out, err := runCLI(
		"runtime", "pack", "dash",
		"--distro", "noble",
		"--delta-config", emptyDelta,
		"--source", fmt.Sprintf("deb [trusted=yes] %s noble main", rtSrv.URL),
		"--allow-unsigned",
		"-o", rtArchive,
	); err != nil {
		t.Fatalf("runtime pack failed: %v\n%s", err, out)
	}

	// Loose .deb directories and .deb files must be rejected by runtime import.
	if _, err := runCLI("runtime", "import", rtDir, "--skip-scripts"); err == nil {
		t.Fatalf("expected runtime import to reject deb directory")
	}
	if _, err := runCLI("runtime", "import", libcLoosePath, "--skip-scripts"); err == nil {
		t.Fatalf("expected runtime import to reject loose .deb file")
	}

	// An app requiring GLIBC_2.34 should fail cleanly with guidance before any runtime is imported.
	appELF := makeSyntheticELFWithGlibc(t, "", "GLIBC_2.34")
	appDeb := makeTestDeb(t, "modern-tool", "1.0-1", "libc6 (>= 2.34)", map[string]string{
		"./usr/bin/modern-tool": string(appELF),
	})
	if _, err := runCLI("install", "--skip-scripts", appDeb); err == nil || !strings.Contains(err.Error(), "runtime import") {
		t.Fatalf("expected missing runtime guidance error, got: %v", err)
	}

	// Import shared high-version GLIBC runtime archive.
	impOut, err := runCLI("runtime", "import", rtArchive, "--skip-scripts")
	if err != nil {
		t.Fatalf("runtime import failed: %v\n%s", err, impOut)
	}
	if !strings.Contains(impOut, "GLIBC_2.39") {
		t.Fatalf("expected GLIBC_2.39 in runtime import output:\n%s", impOut)
	}

	rtList, err := runCLI("runtime", "list")
	if err != nil {
		t.Fatalf("runtime list failed: %v\n%s", err, rtList)
	}
	if !strings.Contains(rtList, config.RuntimeEnvName) || !strings.Contains(rtList, "GLIBC_2.39") {
		t.Fatalf("unexpected runtime list:\n%s", rtList)
	}

	// Verify FindCompatibleRuntime selects runtime for GLIBC_2.34 and rejects GLIBC_2.99.
	mgr, err := newEnvManager()
	if err != nil {
		t.Fatalf("newEnvManager: %v", err)
	}
	if _, _, found, err := mgr.FindCompatibleRuntime("GLIBC_2.99"); err != nil || found {
		t.Fatalf("expected no runtime for GLIBC_2.99, got found=%v err=%v", found, err)
	}

	// Verify installing modern-tool WITHOUT --runtime automatically routes to runtime and binds shim.
	autoOut, err := runCLI("install", "--skip-scripts", appDeb)
	if err != nil {
		t.Fatalf("auto-routed install failed: %v\n%s", err, autoOut)
	}
	if !strings.Contains(autoOut, `routing install to shared runtime "runtime"`) {
		t.Fatalf("expected auto-routing message, got:\n%s", autoOut)
	}
	if bound := shim.LookupBinding(mgr.Paths.ShimsMapFile(), "modern-tool"); bound != config.RuntimeEnvName {
		t.Fatalf("LookupBinding(modern-tool) = %q, want %s", bound, config.RuntimeEnvName)
	}

	// Compatible older package (GLIBC_2.28 <= host GLIBC_2.30) must stay on host-aware "default".
	legacyELF := makeSyntheticELFWithGlibc(t, "", "GLIBC_2.28")
	legacyDeb := makeTestDeb(t, "legacy-tool", "1.0-1", "", map[string]string{
		"./usr/bin/legacy-tool": string(legacyELF),
	})
	legOut, err := runCLI("install", "--skip-scripts", legacyDeb)
	if err != nil {
		t.Fatalf("legacy install failed: %v\n%s", err, legOut)
	}
	if !strings.Contains(legOut, "into default") {
		t.Fatalf("expected legacy-tool installed into default host-aware env, got:\n%s", legOut)
	}

	// Verify resolveCommandEnvLayout routes modern-tool from "default" to "runtime",
	// while legacy-tool remains in "default".
	_, resolvedLayout, err := resolveCommandEnvLayout(false, "modern-tool", true)
	if err != nil {
		t.Fatalf("resolveCommandEnvLayout(modern-tool): %v", err)
	}
	if resolvedLayout.Config.Name != config.RuntimeEnvName || resolvedLayout.Config.Mode != config.ModeIsolated {
		t.Fatalf("expected routed layout runtime (isolated), got %+v", resolvedLayout.Config)
	}
	_, legacyLayout, err := resolveCommandEnvLayout(false, "legacy-tool", true)
	if err != nil {
		t.Fatalf("resolveCommandEnvLayout(legacy-tool): %v", err)
	}
	if legacyLayout.Config.Name != config.LocalEnvName {
		t.Fatalf("expected legacy-tool on default, got %+v", legacyLayout.Config)
	}
}

func TestCLIRuntimeDeltaPackImportAndSelectiveExpose(t *testing.T) {
	base := t.TempDir()
	t.Setenv("APT_LOCAL_CONFIG_DIR", filepath.Join(base, "cfg"))
	t.Setenv("APT_LOCAL_CACHE_DIR", filepath.Join(base, "cache"))
	t.Setenv("APT_LOCAL_DATA_DIR", filepath.Join(base, "data"))
	t.Setenv("APT_LOCAL_STATE_DIR", filepath.Join(base, "state"))

	runCLI := func(args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := buildRootCmd()
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(args)
		err := cmd.Execute()
		return out.String(), err
	}

	libcBytes := makeSyntheticELFWithGlibc(t, "GLIBC_2.39", "")
	libcOld := makeTestDebBytes(t, "libc6", "2.39-0ubuntu8", "", map[string]string{
		"./lib/x86_64-linux-gnu/libc.so.6": string(libcBytes),
		"./lib64/ld-linux-x86-64.so.2":     "linker",
	})
	libcNew := makeTestDebBytes(t, "libc6", "2.40-0ubuntu1", "", map[string]string{
		"./lib/x86_64-linux-gnu/libc.so.6": string(makeSyntheticELFWithGlibc(t, "GLIBC_2.40", "")),
		"./lib64/ld-linux-x86-64.so.2":     "linker",
	})
	dashDeb := makeTestDebBytes(t, "dash", "0.5.12-6", "libc6 (>= 2.34)", map[string]string{
		"./bin/sh": "#!/bin/sh\n",
	})
	sslOld := makeTestDebBytes(t, "libssl3t64", "3.0.13-1", "libc6 (>= 2.34)", map[string]string{
		"./usr/lib/x86_64-linux-gnu/libssl.so.3": "v1",
	})
	sslNew := makeTestDebBytes(t, "libssl3t64", "3.0.13-2", "libc6 (>= 2.34)", map[string]string{
		"./usr/lib/x86_64-linux-gnu/libssl.so.3": "v2",
	})
	pyTool := makeTestDebBytes(t, "pytool", "3.12-1", "libc6 (>= 2.34), libssl3t64 (>= 3.0.13-2)", map[string]string{
		"./usr/bin/pytool":   "#!/bin/sh\necho pytool\n",
		"./usr/bin/pyhelper": "#!/bin/sh\necho pyhelper\n",
	})
	badFuture := makeTestDebBytes(t, "future-lib", "1.0-1", "libc6 (>= 2.40)", map[string]string{
		"./usr/lib/x86_64-linux-gnu/libfuture.so.1": string(makeSyntheticELFWithGlibc(t, "", "GLIBC_2.40")),
	})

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
		{"Package: dash\nVersion: 0.5.12-6\nArchitecture: amd64\nDepends: libc6 (>= 2.34)\nFilename: pool/dash.deb\n", dashDeb},
		{"Package: libssl3t64\nVersion: 3.0.13-1\nArchitecture: amd64\nDepends: libc6 (>= 2.34)\nFilename: pool/ssl_old.deb\n", sslOld},
	})
	baseRel := fmt.Sprintf("Suite: noble\nSHA256:\n %s %d main/binary-amd64/Packages.gz\n", sumHex(baseIdx), len(baseIdx))

	updateIdx := makeIdx([]struct {
		stanza string
		data   []byte
	}{
		{"Package: libc6\nVersion: 2.40-0ubuntu1\nArchitecture: amd64\nFilename: pool/libc6_new.deb\n", libcNew},
		{"Package: dash\nVersion: 0.5.12-6\nArchitecture: amd64\nDepends: libc6 (>= 2.34)\nFilename: pool/dash.deb\n", dashDeb},
		{"Package: libssl3t64\nVersion: 3.0.13-2\nArchitecture: amd64\nDepends: libc6 (>= 2.34)\nFilename: pool/ssl_new.deb\n", sslNew},
		{"Package: pytool\nVersion: 3.12-1\nArchitecture: amd64\nDepends: libc6 (>= 2.34), libssl3t64 (>= 3.0.13-2)\nFilename: pool/pytool.deb\n", pyTool},
		{"Package: future-lib\nVersion: 1.0-1\nArchitecture: amd64\nDepends: libc6 (>= 2.40)\nFilename: pool/future.deb\n", badFuture},
	})
	updateRel := fmt.Sprintf("Suite: noble\nSHA256:\n %s %d main/binary-amd64/Packages.gz\n", sumHex(updateIdx), len(updateIdx))

	useUpdated := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dists/noble/Release":
			if useUpdated {
				_, _ = w.Write([]byte(updateRel))
			} else {
				_, _ = w.Write([]byte(baseRel))
			}
		case "/dists/noble/main/binary-amd64/Packages.gz":
			if useUpdated {
				_, _ = w.Write(updateIdx)
			} else {
				_, _ = w.Write(baseIdx)
			}
		case "/pool/libc6_old.deb":
			_, _ = w.Write(libcOld)
		case "/pool/libc6_new.deb":
			_, _ = w.Write(libcNew)
		case "/pool/dash.deb":
			_, _ = w.Write(dashDeb)
		case "/pool/ssl_old.deb":
			_, _ = w.Write(sslOld)
		case "/pool/ssl_new.deb":
			_, _ = w.Write(sslNew)
		case "/pool/pytool.deb":
			_, _ = w.Write(pyTool)
		case "/pool/future.deb":
			_, _ = w.Write(badFuture)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	emptyDelta := filepath.Join(base, "empty-delta.list")
	if err := os.WriteFile(emptyDelta, []byte("# empty\n"), 0o644); err != nil {
		t.Fatalf("write empty delta config: %v", err)
	}

	baseRT := filepath.Join(base, "glibc-noble.runtime.tar.zst")
	if out, err := runCLI(
		"runtime", "pack", "dash", "libssl3t64",
		"--distro", "noble",
		"--delta-config", emptyDelta,
		"--source", fmt.Sprintf("deb [trusted=yes] %s noble main", srv.URL),
		"--allow-unsigned",
		"-o", baseRT,
	); err != nil {
		t.Fatalf("pack base runtime: %v\n%s", err, out)
	}
	if out, err := runCLI("runtime", "import", baseRT, "--skip-scripts"); err != nil {
		t.Fatalf("import base runtime: %v\n%s", err, out)
	}

	// Online repo moves forward; build incremental patch against baseRT directly.
	useUpdated = true
	patch1 := filepath.Join(base, "pytool.runtime-delta.tar.zst")
	packOut, err := runCLI(
		"runtime", "pack",
		"--against", baseRT,
		"--delta-config", emptyDelta,
		"--expose-shim", "pytool",
		"--source", fmt.Sprintf("deb [trusted=yes] %s noble main", srv.URL),
		"--allow-unsigned",
		"-o", patch1,
		"pytool",
	)
	if err != nil {
		t.Fatalf("pack runtime-delta: %v\n%s", err, packOut)
	}
	if !strings.Contains(packOut, "Packed incremental runtime patch (2 packages") {
		t.Fatalf("unexpected delta pack output:\n%s", packOut)
	}

	// Default import must NOT expose any shims (neither pytool nor pyhelper).
	impOut, err := runCLI("runtime", "import", patch1, "--skip-scripts")
	if err != nil {
		t.Fatalf("import runtime-delta: %v\n%s", err, impOut)
	}
	if !strings.Contains(impOut, "Applied incremental runtime patch") {
		t.Fatalf("unexpected delta import output:\n%s", impOut)
	}
	binDir := filepath.Join(base, "data", "bin")
	if _, err := os.Lstat(filepath.Join(binDir, "pytool")); !os.IsNotExist(err) {
		t.Fatalf("expected pytool shim NOT exposed by default, err=%v", err)
	}
	if _, err := os.Lstat(filepath.Join(binDir, "pyhelper")); !os.IsNotExist(err) {
		t.Fatalf("expected pyhelper shim NOT exposed by default, err=%v", err)
	}

	// Selectively expose pytool via runtime expose, then unexpose it.
	if out, err := runCLI("runtime", "expose", "pytool"); err != nil {
		t.Fatalf("runtime expose pytool: %v\n%s", err, out)
	}
	if _, err := os.Lstat(filepath.Join(binDir, "pytool")); err != nil {
		t.Fatalf("expected pytool shim exposed after runtime expose: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(binDir, "pyhelper")); !os.IsNotExist(err) {
		t.Fatalf("expected pyhelper still unexposed, err=%v", err)
	}
	if out, err := runCLI("runtime", "unexpose", "pytool"); err != nil {
		t.Fatalf("runtime unexpose pytool: %v\n%s", err, out)
	}
	if _, err := os.Lstat(filepath.Join(binDir, "pytool")); !os.IsNotExist(err) {
		t.Fatalf("expected pytool shim removed after runtime unexpose, err=%v", err)
	}

	// Importing with --expose-manifest-shims exposes only pytool (manifest.expose_shims).
	if out, err := runCLI("runtime", "import", patch1, "--expose-manifest-shims", "--skip-scripts"); err != nil {
		t.Fatalf("re-import with --expose-manifest-shims: %v\n%s", err, out)
	}
	if _, err := os.Lstat(filepath.Join(binDir, "pytool")); err != nil {
		t.Fatalf("expected pytool shim exposed with --expose-manifest-shims: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(binDir, "pyhelper")); !os.IsNotExist(err) {
		t.Fatalf("expected pyhelper still NOT exposed, err=%v", err)
	}

	// Manual apt-local install --runtime ./manual.deb must still work normally.
	manualDeb := makeTestDeb(t, "manual-dep", "1.0-1", "libc6 (>= 2.34)", map[string]string{
		"./usr/bin/manual-dep": "#!/bin/sh\necho manual\n",
	})
	if out, err := runCLI("install", "--runtime", "--skip-scripts", manualDeb); err != nil {
		t.Fatalf("manual install into runtime failed: %v\n%s", err, out)
	}

	// Requiring locked libc6 >= 2.40 must fail with full rebuild hint.
	_, err = runCLI(
		"runtime", "pack",
		"--against", baseRT,
		"--delta-config", emptyDelta,
		"--source", fmt.Sprintf("deb [trusted=yes] %s noble main", srv.URL),
		"--allow-unsigned",
		"-o", filepath.Join(base, "bad.runtime-delta.tar.zst"),
		"future-lib",
	)
	if err == nil || !strings.Contains(err.Error(), "runtime pack") {
		t.Fatalf("expected locked core full rebuild guidance error, got: %v", err)
	}
}

func TestCLIRuntimeConfigFullAndDeltaPackWithoutAgainst(t *testing.T) {
	base := t.TempDir()
	t.Setenv("APT_LOCAL_CONFIG_DIR", filepath.Join(base, "cfg"))
	t.Setenv("APT_LOCAL_CACHE_DIR", filepath.Join(base, "cache"))
	t.Setenv("APT_LOCAL_DATA_DIR", filepath.Join(base, "data"))
	t.Setenv("APT_LOCAL_STATE_DIR", filepath.Join(base, "state"))

	runCLI := func(args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := buildRootCmd()
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(args)
		err := cmd.Execute()
		return out.String(), err
	}

	libcELF := makeSyntheticELFWithGlibc(t, "GLIBC_2.39", "")
	libcDeb := makeTestDebBytes(t, "libc6", "2.39-0ubuntu8", "", map[string]string{
		"./lib/x86_64-linux-gnu/libc.so.6": string(libcELF),
		"./lib64/ld-linux-x86-64.so.2":     "#!/bin/sh\n",
	})
	dashDeb := makeTestDebBytes(t, "dash", "0.5.12-6", "libc6 (>= 2.38)", map[string]string{
		"./bin/sh": "#!/bin/sh\n",
	})
	extraLibDeb := makeTestDebBytes(t, "libextra1", "1.0-1", "libc6 (>= 2.38)", map[string]string{
		"./usr/lib/x86_64-linux-gnu/libextra.so.1": "lib",
	})
	extraToolDeb := makeTestDebBytes(t, "extratool", "1.0-1", "libextra1, dash", map[string]string{
		"./usr/bin/extratool":   "#!/bin/sh\necho extratool\n",
		"./usr/bin/extrahelper": "#!/bin/sh\necho extrahelper\n",
	})

	sumHex := func(b []byte) string {
		s := sha256.Sum256(b)
		return hex.EncodeToString(s[:])
	}
	var idxTxt strings.Builder
	for _, item := range []struct {
		stanza string
		data   []byte
	}{
		{"Package: libc6\nVersion: 2.39-0ubuntu8\nArchitecture: amd64\nFilename: pool/libc6.deb\n", libcDeb},
		{"Package: dash\nVersion: 0.5.12-6\nArchitecture: amd64\nDepends: libc6 (>= 2.38)\nFilename: pool/dash.deb\n", dashDeb},
		{"Package: libextra1\nVersion: 1.0-1\nArchitecture: amd64\nDepends: libc6 (>= 2.38)\nFilename: pool/libextra1.deb\n", extraLibDeb},
		{"Package: extratool\nVersion: 1.0-1\nArchitecture: amd64\nDepends: libextra1, dash\nFilename: pool/extratool.deb\n", extraToolDeb},
	} {
		idxTxt.WriteString(item.stanza)
		idxTxt.WriteString(fmt.Sprintf("Size: %d\nSHA256: %s\n\n", len(item.data), sumHex(item.data)))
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
		case "/pool/dash.deb":
			_, _ = w.Write(dashDeb)
		case "/pool/libextra1.deb":
			_, _ = w.Write(extraLibDeb)
		case "/pool/extratool.deb":
			_, _ = w.Write(extraToolDeb)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfgDir := filepath.Join(base, "config")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatalf("mkdir config: %v", err)
	}
	defCfg := filepath.Join(cfgDir, "runtime-default.list")
	deltaCfg := filepath.Join(cfgDir, "runtime-delta.list")
	if err := os.WriteFile(defCfg, []byte("libc6\ndash\n"), 0o644); err != nil {
		t.Fatalf("write defCfg: %v", err)
	}
	if err := os.WriteFile(deltaCfg, []byte("# empty\n"), 0o644); err != nil {
		t.Fatalf("write deltaCfg: %v", err)
	}
	origWD, _ := os.Getwd()
	if err := os.Chdir(base); err != nil {
		t.Fatalf("Chdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	// 1) Import base runtime (default config only).
	baseOnly := filepath.Join(base, "base.runtime.tar.zst")
	if out, err := runCLI(
		"runtime", "pack",
		"--distro", "noble",
		"--source", fmt.Sprintf("deb [trusted=yes] %s noble main", srv.URL),
		"--allow-unsigned",
		"-o", baseOnly,
	); err != nil {
		t.Fatalf("base runtime pack failed: %v\n%s", err, out)
	}
	if out, err := runCLI("runtime", "import", baseOnly, "--skip-scripts"); err != nil {
		t.Fatalf("import baseOnly failed: %v\n%s", err, out)
	}

	// 2) Add extratool to config/runtime-delta.list: full pack packs all 4, --delta packs only extratool+libextra1.
	if err := os.WriteFile(deltaCfg, []byte("extratool\n[expose_shims]\nextratool\n"), 0o644); err != nil {
		t.Fatalf("write deltaCfg: %v", err)
	}

	fullCombined := filepath.Join(base, "combined.runtime.tar.zst")
	if out, err := runCLI(
		"runtime", "pack",
		"--distro", "noble",
		"--source", fmt.Sprintf("deb [trusted=yes] %s noble main", srv.URL),
		"--allow-unsigned",
		"-o", fullCombined,
	); err != nil {
		t.Fatalf("full combined runtime pack failed: %v\n%s", err, out)
	}
	fullM, err := bundle.Inspect(fullCombined)
	if err != nil {
		t.Fatalf("Inspect fullCombined: %v", err)
	}
	if len(fullM.Packages) != 4 {
		t.Fatalf("expected 4 packages in combined full runtime, got %+v", fullM.Packages)
	}

	deltaOnly := filepath.Join(base, "extra.runtime-delta.tar.zst")
	deltaOut, err := runCLI(
		"runtime", "pack",
		"--delta",
		"--distro", "noble",
		"--source", fmt.Sprintf("deb [trusted=yes] %s noble main", srv.URL),
		"--allow-unsigned",
		"-o", deltaOnly,
	)
	if err != nil {
		t.Fatalf("runtime pack --delta failed: %v\n%s", err, deltaOut)
	}
	if !strings.Contains(deltaOut, "Packed incremental runtime patch (2 packages") {
		t.Fatalf("unexpected delta pack output:\n%s", deltaOut)
	}

	// Incremental import with --expose-manifest-shims exposes extratool (declared in [expose_shims]) and omits extrahelper.
	impOut, err := runCLI("runtime", "import", deltaOnly, "--expose-manifest-shims", "--skip-scripts")
	if err != nil {
		t.Fatalf("incremental import failed: %v\n%s", err, impOut)
	}
	if !strings.Contains(impOut, "Applied incremental runtime patch") {
		t.Fatalf("unexpected incremental import output:\n%s", impOut)
	}
	binDir := filepath.Join(base, "data", "bin")
	if _, err := os.Lstat(filepath.Join(binDir, "extratool")); err != nil {
		t.Fatalf("expected extratool shim exposed: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(binDir, "extrahelper")); !os.IsNotExist(err) {
		t.Fatalf("expected extrahelper NOT exposed, err=%v", err)
	}
}

func TestCLIRuntimeExplicitConfigPackAndConsistentImportChecksOverwrite(t *testing.T) {
	base := t.TempDir()
	t.Setenv("APT_LOCAL_CONFIG_DIR", filepath.Join(base, "cfg"))
	t.Setenv("APT_LOCAL_CACHE_DIR", filepath.Join(base, "cache"))
	t.Setenv("APT_LOCAL_DATA_DIR", filepath.Join(base, "data"))
	t.Setenv("APT_LOCAL_STATE_DIR", filepath.Join(base, "state"))

	runCLI := func(args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := buildRootCmd()
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(args)
		err := cmd.Execute()
		return out.String(), err
	}

	libc239 := makeTestDebBytes(t, "libc6", "2.39-0ubuntu8", "", map[string]string{
		"./lib/x86_64-linux-gnu/libc.so.6": string(makeSyntheticELFWithGlibc(t, "GLIBC_2.39", "")),
		"./lib64/ld-linux-x86-64.so.2":     "linker",
	})
	libc235 := makeTestDebBytes(t, "libc6", "2.35-0ubuntu3", "", map[string]string{
		"./lib/x86_64-linux-gnu/libc.so.6": string(makeSyntheticELFWithGlibc(t, "GLIBC_2.35", "")),
		"./lib64/ld-linux-x86-64.so.2":     "linker",
	})
	dashDeb := makeTestDebBytes(t, "dash", "0.5.12-6", "libc6 (>= 2.34)", map[string]string{
		"./bin/sh": "#!/bin/sh\n",
	})
	libSharedV1 := makeTestDebBytes(t, "libshared1", "1.0-1", "libc6 (>= 2.34)", map[string]string{
		"./usr/lib/x86_64-linux-gnu/libshared.so.1": "v1",
		"./usr/share/libshared/old-only.txt":        "stale-v1",
	})
	libSharedV1Patched := makeTestDebBytes(t, "libshared1", "1.0-1", "libc6 (>= 2.34)", map[string]string{
		"./usr/lib/x86_64-linux-gnu/libshared.so.1": "v1-repacked",
	})
	libSharedV2 := makeTestDebBytes(t, "libshared1", "2.0-1", "libc6 (>= 2.34)", map[string]string{
		"./usr/lib/x86_64-linux-gnu/libshared.so.1": "v2",
	})
	deltaToolV1 := makeTestDebBytes(t, "deltatool", "1.0-1", "libshared1, dash", map[string]string{
		"./usr/bin/deltatool": "#!/bin/sh\necho v1\n",
	})

	sumHex := func(b []byte) string {
		s := sha256.Sum256(b)
		return hex.EncodeToString(s[:])
	}
	makeRepoServer := func(suite string, items []struct {
		stanza string
		path   string
		data   []byte
	}) *httptest.Server {
		var idxTxt strings.Builder
		byPath := make(map[string][]byte, len(items))
		for _, it := range items {
			idxTxt.WriteString(it.stanza)
			idxTxt.WriteString(fmt.Sprintf("Filename: %s\nSize: %d\nSHA256: %s\n\n", strings.TrimPrefix(it.path, "/"), len(it.data), sumHex(it.data)))
			byPath[it.path] = it.data
		}
		var gzBuf bytes.Buffer
		gw := gzip.NewWriter(&gzBuf)
		_, _ = gw.Write([]byte(idxTxt.String()))
		_ = gw.Close()
		gzBytes := gzBuf.Bytes()
		relTxt := fmt.Sprintf("Suite: %s\nSHA256:\n %s %d main/binary-amd64/Packages.gz\n", suite, sumHex(gzBytes), len(gzBytes))

		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/dists/" + suite + "/Release":
				_, _ = w.Write([]byte(relTxt))
			case "/dists/" + suite + "/main/binary-amd64/Packages.gz":
				_, _ = w.Write(gzBytes)
			default:
				if body, ok := byPath[r.URL.Path]; ok {
					_, _ = w.Write(body)
					return
				}
				http.NotFound(w, r)
			}
		}))
	}

	repoState := "v1"
	var srv1 *httptest.Server
	{
		srv1 = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var items []struct {
				stanza string
				path   string
				data   []byte
			}
			switch repoState {
			case "v1":
				items = []struct {
					stanza string
					path   string
					data   []byte
				}{
					{"Package: libc6\nVersion: 2.39-0ubuntu8\nArchitecture: amd64\n", "/pool/libc6.deb", libc239},
					{"Package: dash\nVersion: 0.5.12-6\nArchitecture: amd64\nDepends: libc6 (>= 2.34)\n", "/pool/dash.deb", dashDeb},
					{"Package: libshared1\nVersion: 1.0-1\nArchitecture: amd64\nDepends: libc6 (>= 2.34)\n", "/pool/libshared.deb", libSharedV1},
					{"Package: deltatool\nVersion: 1.0-1\nArchitecture: amd64\nDepends: libshared1, dash\n", "/pool/deltatool.deb", deltaToolV1},
				}
			case "v1-repack":
				items = []struct {
					stanza string
					path   string
					data   []byte
				}{
					{"Package: libc6\nVersion: 2.39-0ubuntu8\nArchitecture: amd64\n", "/pool/libc6.deb", libc239},
					{"Package: dash\nVersion: 0.5.12-6\nArchitecture: amd64\nDepends: libc6 (>= 2.34)\n", "/pool/dash.deb", dashDeb},
					{"Package: libshared1\nVersion: 1.0-1\nArchitecture: amd64\nDepends: libc6 (>= 2.34)\n", "/pool/libshared.deb", libSharedV1Patched},
					{"Package: deltatool\nVersion: 1.0-1\nArchitecture: amd64\nDepends: libshared1, dash\n", "/pool/deltatool.deb", deltaToolV1},
				}
			case "v2":
				items = []struct {
					stanza string
					path   string
					data   []byte
				}{
					{"Package: libc6\nVersion: 2.39-0ubuntu8\nArchitecture: amd64\n", "/pool/libc6.deb", libc239},
					{"Package: dash\nVersion: 0.5.12-6\nArchitecture: amd64\nDepends: libc6 (>= 2.34)\n", "/pool/dash.deb", dashDeb},
					{"Package: libshared1\nVersion: 2.0-1\nArchitecture: amd64\nDepends: libc6 (>= 2.34)\n", "/pool/libshared.deb", libSharedV2},
					{"Package: deltatool\nVersion: 1.0-1\nArchitecture: amd64\nDepends: libshared1, dash\n", "/pool/deltatool.deb", deltaToolV1},
				}
			}
			makeRepoServer("noble", items).Config.Handler.ServeHTTP(w, r)
		}))
	}
	defer srv1.Close()

	jammySrv := makeRepoServer("jammy", []struct {
		stanza string
		path   string
		data   []byte
	}{
		{"Package: libc6\nVersion: 2.35-0ubuntu3\nArchitecture: amd64\n", "/pool/libc6.deb", libc235},
		{"Package: dash\nVersion: 0.5.12-6\nArchitecture: amd64\nDepends: libc6 (>= 2.34)\n", "/pool/dash.deb", dashDeb},
	})
	defer jammySrv.Close()

	baseCfg := filepath.Join(base, "my-base.list")
	deltaCfg := filepath.Join(base, "my-delta.list")
	if err := os.WriteFile(baseCfg, []byte("libc6\ndash\nlibshared1\n"), 0o644); err != nil {
		t.Fatalf("write baseCfg: %v", err)
	}
	if err := os.WriteFile(deltaCfg, []byte("deltatool\n[expose_shims]\ndeltatool\n"), 0o644); err != nil {
		t.Fatalf("write deltaCfg: %v", err)
	}

	// 1. Pack full & delta using explicit short flags (-d, -b, -c, -s, -U, -o, -D).
	fullV1 := filepath.Join(base, "full-v1.runtime.tar.zst")
	if out, err := runCLI(
		"runtime", "pack",
		"-d", "noble",
		"-b", baseCfg,
		"-c", deltaCfg,
		"-s", fmt.Sprintf("deb [trusted=yes] %s noble main", srv1.URL),
		"-U",
		"-o", fullV1,
	); err != nil {
		t.Fatalf("full pack v1 failed: %v\n%s", err, out)
	}
	fullV1M, err := bundle.Inspect(fullV1)
	if err != nil || len(fullV1M.Packages) != 4 {
		t.Fatalf("expected 4 packages in fullV1, got (%+v, %v)", fullV1M.Packages, err)
	}

	deltaV1 := filepath.Join(base, "delta-v1.runtime-delta.tar.zst")
	if out, err := runCLI(
		"runtime", "pack",
		"-D",
		"-d", "noble",
		"-b", baseCfg,
		"-c", deltaCfg,
		"-s", fmt.Sprintf("deb [trusted=yes] %s noble main", srv1.URL),
		"-U",
		"-o", deltaV1,
	); err != nil {
		t.Fatalf("delta pack v1 failed: %v\n%s", err, out)
	}
	deltaV1M, err := bundle.Inspect(deltaV1)
	if err != nil || len(deltaV1M.Packages) != 1 || deltaV1M.Packages[0].Package != "deltatool" {
		t.Fatalf("expected only deltatool in deltaV1, got (%+v, %v)", deltaV1M.Packages, err)
	}

	// 2. Check: delta import before full runtime must fail and not create runtime dir.
	if _, err := runCLI("runtime", "import", deltaV1, "--skip-scripts"); err == nil {
		t.Fatalf("expected delta import before base runtime to fail")
	}
	if _, err := os.Stat(filepath.Join(base, "data", "envs", "runtime")); !os.IsNotExist(err) {
		t.Fatalf("expected no leftover runtime env dir on failed import, err=%v", err)
	}

	// 3. Check: invalid format_version / arch / empty archive must fail cleanly.
	rewriteArchiveManifest := func(srcArchive, dstArchive string, mutate func(m *bundle.Manifest)) {
		t.Helper()
		sf, err := os.Open(srcArchive)
		if err != nil {
			t.Fatalf("open %s: %v", srcArchive, err)
		}
		defer sf.Close()
		zr, err := zstd.NewReader(sf)
		if err != nil {
			t.Fatalf("zstd reader: %v", err)
		}
		defer zr.Close()

		df, err := os.OpenFile(dstArchive, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			t.Fatalf("create %s: %v", dstArchive, err)
		}
		zw, err := zstd.NewWriter(df)
		if err != nil {
			t.Fatalf("zstd writer: %v", err)
		}
		tr := tar.NewReader(zr)
		tw := tar.NewWriter(zw)
		for {
			hdr, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatalf("tar next: %v", err)
			}
			data, err := io.ReadAll(tr)
			if err != nil {
				t.Fatalf("read tar entry %s: %v", hdr.Name, err)
			}
			if hdr.Name == "manifest.json" {
				var m bundle.Manifest
				if err := json.Unmarshal(data, &m); err != nil {
					t.Fatalf("unmarshal manifest: %v", err)
				}
				mutate(&m)
				data, err = json.MarshalIndent(m, "", "  ")
				if err != nil {
					t.Fatalf("marshal manifest: %v", err)
				}
			}
			newHdr := *hdr
			newHdr.Size = int64(len(data))
			if err := tw.WriteHeader(&newHdr); err != nil {
				t.Fatalf("write header: %v", err)
			}
			if _, err := tw.Write(data); err != nil {
				t.Fatalf("write body: %v", err)
			}
		}
		_ = tw.Close()
		_ = zw.Close()
		_ = df.Close()
	}

	badFormat := filepath.Join(base, "bad-format.runtime.tar.zst")
	rewriteArchiveManifest(fullV1, badFormat, func(m *bundle.Manifest) {
		m.FormatVersion = 99
	})
	if _, err := runCLI("runtime", "import", badFormat, "--skip-scripts"); err == nil || !strings.Contains(err.Error(), "format_version") {
		t.Fatalf("expected format_version check error, got: %v", err)
	}
	if _, err := os.Stat(filepath.Join(base, "data", "envs", "runtime")); !os.IsNotExist(err) {
		t.Fatalf("expected no leftover runtime env dir on bad format_version, err=%v", err)
	}

	badArch := filepath.Join(base, "bad-arch.runtime.tar.zst")
	rewriteArchiveManifest(fullV1, badArch, func(m *bundle.Manifest) {
		m.Arch = "arm64"
	})
	if _, err := runCLI("runtime", "import", badArch, "--skip-scripts"); err == nil || !strings.Contains(err.Error(), "architecture") {
		t.Fatalf("expected architecture check error, got: %v", err)
	}

	// 4. Import fullV1 and install a separate manual app into runtime.
	if out, err := runCLI("runtime", "import", fullV1, "--skip-scripts"); err != nil {
		t.Fatalf("import fullV1 failed: %v\n%s", err, out)
	}
	manualDeb := makeTestDeb(t, "manual-keep", "1.0-1", "libc6 (>= 2.34)", map[string]string{
		"./usr/bin/manual-keep": "#!/bin/sh\necho keep\n",
	})
	if out, err := runCLI("install", "-r", "-s", manualDeb); err != nil {
		t.Fatalf("install manual-keep failed: %v\n%s", err, out)
	}

	// 5. Check: importing a jammy full runtime over noble runtime must fail distro & GLIBC downgrade checks unless --force-abi.
	jammyFull := filepath.Join(base, "jammy.runtime.tar.zst")
	if out, err := runCLI(
		"runtime", "pack",
		"--distro", "jammy",
		"--base-config", baseCfg,
		"--delta-config", filepath.Join(base, "missing-delta-fallback"), // use embedded? no, let's pass an empty delta
		"--source", fmt.Sprintf("deb [trusted=yes] %s jammy main", jammySrv.URL),
		"--allow-unsigned",
		"-o", jammyFull,
	); err == nil {
		t.Fatalf("expected nonexistent --delta-config error, got:\n%s", out)
	}
	emptyDelta := filepath.Join(base, "empty-delta.list")
	_ = os.WriteFile(emptyDelta, []byte("# empty\n"), 0o644)
	if out, err := runCLI(
		"runtime", "pack",
		"--distro", "jammy",
		"--base-config", baseCfg,
		"--delta-config", emptyDelta,
		"--source", fmt.Sprintf("deb [trusted=yes] %s jammy main", jammySrv.URL),
		"--allow-unsigned",
		"-o", jammyFull,
	); err != nil {
		t.Fatalf("pack jammyFull failed: %v\n%s", err, out)
	}
	if _, err := runCLI("runtime", "import", jammyFull, "--skip-scripts"); err == nil || !strings.Contains(err.Error(), "distro") {
		t.Fatalf("expected distro mismatch error on full re-import, got: %v", err)
	}

	// 6. Repack full runtime with same version libshared1 (updated content, removed old-only.txt) -> re-importing full runtime must overwrite same-version package AND keep manual-keep.
	repoState = "v1-repack"
	fullRepack := filepath.Join(base, "full-repack.runtime.tar.zst")
	if out, err := runCLI(
		"runtime", "pack",
		"--distro", "noble",
		"--base-config", baseCfg,
		"--delta-config", deltaCfg,
		"--source", fmt.Sprintf("deb [trusted=yes] %s noble main", srv1.URL),
		"--allow-unsigned",
		"-o", fullRepack,
	); err != nil {
		t.Fatalf("pack fullRepack failed: %v\n%s", err, out)
	}
	reimpOut, err := runCLI("runtime", "import", fullRepack, "--skip-scripts")
	if err != nil {
		t.Fatalf("re-import fullRepack failed: %v\n%s", err, reimpOut)
	}
	if !strings.Contains(reimpOut, "Reinstalling libshared1 (1.0-1)") {
		t.Fatalf("expected same-version overwrite message in full re-import, got:\n%s", reimpOut)
	}
	rtRoot := filepath.Join(base, "data", "envs", "runtime", "rootfs")
	gotSo, _ := os.ReadFile(filepath.Join(rtRoot, "usr", "lib", "x86_64-linux-gnu", "libshared.so.1"))
	if string(gotSo) != "v1-repacked" {
		t.Fatalf("expected libshared.so.1 overwritten to 'v1-repacked', got %q", string(gotSo))
	}
	if _, err := os.Stat(filepath.Join(rtRoot, "usr", "share", "libshared", "old-only.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected stale file old-only.txt removed on full overwrite, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(rtRoot, "usr", "bin", "manual-keep")); err != nil {
		t.Fatalf("expected manual-keep preserved on full re-import: %v", err)
	}

	// 7. Delta pack upgrading libshared1 (2.0-1) + deltatool (1.0-1) -> delta import overwrites both libshared1 (upgrade) and deltatool (same version).
	repoState = "v2"
	if err := os.WriteFile(deltaCfg, []byte("libshared1\ndeltatool\n[expose_shims]\ndeltatool\n"), 0o644); err != nil {
		t.Fatalf("update deltaCfg: %v", err)
	}
	deltaV2 := filepath.Join(base, "delta-v2.runtime-delta.tar.zst")
	if out, err := runCLI(
		"runtime", "pack",
		"-a", fullRepack,
		"-b", baseCfg,
		"-c", deltaCfg,
		"-s", fmt.Sprintf("deb [trusted=yes] %s noble main", srv1.URL),
		"-U",
		"-o", deltaV2,
	); err != nil {
		t.Fatalf("pack deltaV2 failed: %v\n%s", err, out)
	}
	deltaImpOut, err := runCLI("runtime", "import", deltaV2, "-E", "-s")
	if err != nil {
		t.Fatalf("import deltaV2 failed: %v\n%s", err, deltaImpOut)
	}
	if !strings.Contains(deltaImpOut, "Upgrading libshared1 (1.0-1 -> 2.0-1)") {
		t.Fatalf("expected libshared1 upgrade in delta import, got:\n%s", deltaImpOut)
	}
	gotSo2, _ := os.ReadFile(filepath.Join(rtRoot, "usr", "lib", "x86_64-linux-gnu", "libshared.so.1"))
	if string(gotSo2) != "v2" {
		t.Fatalf("expected libshared.so.1 overwritten to 'v2' by delta, got %q", string(gotSo2))
	}
	if _, err := os.Lstat(filepath.Join(base, "data", "bin", "deltatool")); err != nil {
		t.Fatalf("expected deltatool shim exposed: %v", err)
	}
}

func TestCLIRuntimeAutoDiscoverDefaultArchivesAndConfig(t *testing.T) {
	base := t.TempDir()
	t.Setenv("APT_LOCAL_CONFIG_DIR", filepath.Join(base, "cfg"))
	t.Setenv("APT_LOCAL_CACHE_DIR", filepath.Join(base, "cache"))
	t.Setenv("APT_LOCAL_DATA_DIR", filepath.Join(base, "data"))
	t.Setenv("APT_LOCAL_STATE_DIR", filepath.Join(base, "state"))

	runCLI := func(args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := buildRootCmd()
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(args)
		err := cmd.Execute()
		return out.String(), err
	}

	libc239 := makeTestDebBytes(t, "libc6", "2.39-0ubuntu8", "", map[string]string{
		"./lib/x86_64-linux-gnu/libc.so.6": string(makeSyntheticELFWithGlibc(t, "GLIBC_2.39", "")),
		"./lib64/ld-linux-x86-64.so.2":     "linker",
	})
	dashDeb := makeTestDebBytes(t, "dash", "0.5.12-6", "libc6 (>= 2.34)", map[string]string{
		"./bin/sh": "#!/bin/sh\n",
	})
	toolDeb := makeTestDebBytes(t, "qtool", "1.0-1", "dash", map[string]string{
		"./usr/bin/qtool": "#!/bin/sh\necho qtool\n",
	})

	sumHex := func(b []byte) string {
		s := sha256.Sum256(b)
		return hex.EncodeToString(s[:])
	}
	var idxTxt strings.Builder
	for _, item := range []struct {
		stanza string
		data   []byte
	}{
		{"Package: libc6\nVersion: 2.39-0ubuntu8\nArchitecture: amd64\nFilename: pool/libc6.deb\n", libc239},
		{"Package: dash\nVersion: 0.5.12-6\nArchitecture: amd64\nDepends: libc6 (>= 2.34)\nFilename: pool/dash.deb\n", dashDeb},
		{"Package: qtool\nVersion: 1.0-1\nArchitecture: amd64\nDepends: dash\nFilename: pool/qtool.deb\n", toolDeb},
	} {
		idxTxt.WriteString(item.stanza)
		idxTxt.WriteString(fmt.Sprintf("Size: %d\nSHA256: %s\n\n", len(item.data), sumHex(item.data)))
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
			_, _ = w.Write(libc239)
		case "/pool/dash.deb":
			_, _ = w.Write(dashDeb)
		case "/pool/qtool.deb":
			_, _ = w.Write(toolDeb)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	workDir := filepath.Join(base, "work")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatalf("mkdir workDir: %v", err)
	}
	// Put runtime-default.list and runtime-delta.list directly in CWD (fallback discovery without config/ subdir).
	if err := os.WriteFile(filepath.Join(workDir, "runtime-default.list"), []byte("libc6\ndash\n"), 0o644); err != nil {
		t.Fatalf("write runtime-default.list: %v", err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "runtime-delta.list"), []byte("qtool\n[expose_shims]\nqtool\n"), 0o644); err != nil {
		t.Fatalf("write runtime-delta.list: %v", err)
	}

	origWD, _ := os.Getwd()
	if err := os.Chdir(workDir); err != nil {
		t.Fatalf("Chdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	// Pack full & delta using default config discovery and default output filenames (no -b/-c/-o).
	if out, err := runCLI("runtime", "pack", "-s", fmt.Sprintf("deb [trusted=yes] %s noble main", srv.URL), "-U"); err != nil {
		t.Fatalf("default full pack failed: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(workDir, "glibc-noble.runtime.tar.zst")); err != nil {
		t.Fatalf("expected default glibc-noble.runtime.tar.zst: %v", err)
	}
	if out, err := runCLI("runtime", "pack", "-D", "-s", fmt.Sprintf("deb [trusted=yes] %s noble main", srv.URL), "-U"); err != nil {
		t.Fatalf("default delta pack failed: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(workDir, "glibc-noble.runtime-delta.tar.zst")); err != nil {
		t.Fatalf("expected default glibc-noble.runtime-delta.tar.zst: %v", err)
	}

	// Passing -D with a full archive explicitly must fail check.
	if _, err := runCLI("runtime", "import", "glibc-noble.runtime.tar.zst", "-D", "-s"); err == nil {
		t.Fatalf("expected -D with full archive to fail")
	}

	// Default import (no archive arg) when runtime absent auto-picks the full .runtime.tar.zst!
	impOut, err := runCLI("runtime", "import", "-s")
	if err != nil {
		t.Fatalf("default full import failed: %v\n%s", err, impOut)
	}
	if !strings.Contains(impOut, "Auto-selected runtime archive:") || !strings.Contains(impOut, "glibc-noble.runtime.tar.zst") {
		t.Fatalf("expected auto-selection of glibc-noble.runtime.tar.zst, got:\n%s", impOut)
	}

	// Default delta import (`runtime import -D`) auto-picks *.runtime-delta.tar.zst and exposes manifest shim with -E!
	deltaOut, err := runCLI("runtime", "import", "-D", "-E", "-s")
	if err != nil {
		t.Fatalf("default delta import -D failed: %v\n%s", err, deltaOut)
	}
	if !strings.Contains(deltaOut, "glibc-noble.runtime-delta.tar.zst") || !strings.Contains(deltaOut, "Reinstalling qtool") {
		t.Fatalf("expected auto-selection & overwrite of qtool, got:\n%s", deltaOut)
	}
	if _, err := os.Lstat(filepath.Join(base, "data", "bin", "qtool")); err != nil {
		t.Fatalf("expected qtool shim exposed with -E: %v", err)
	}
}

func TestCLIAutostartCommandsAndUninstallCleanup(t *testing.T) {
	base := t.TempDir()
	t.Setenv("APT_LOCAL_CONFIG_DIR", filepath.Join(base, "cfg"))
	t.Setenv("APT_LOCAL_CACHE_DIR", filepath.Join(base, "cache"))
	t.Setenv("APT_LOCAL_DATA_DIR", filepath.Join(base, "data"))
	t.Setenv("APT_LOCAL_STATE_DIR", filepath.Join(base, "state"))
	t.Setenv("APT_LOCAL_HOST_XDG_DATA_HOME", filepath.Join(base, "host-xdg-data"))
	t.Setenv("APT_LOCAL_HOST_XDG_CONFIG_HOME", filepath.Join(base, "host-xdg-config"))

	runCLI := func(args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := buildRootCmd()
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(args)
		err := cmd.Execute()
		return out.String(), err
	}

	mgr, err := newEnvManager()
	if err != nil {
		t.Fatalf("newEnvManager: %v", err)
	}
	rtLayout, err := mgr.EnsureRuntime("noble", config.BackendAuto)
	if err != nil {
		t.Fatalf("EnsureRuntime: %v", err)
	}
	appDeb := makeTestDebBytes(t, "shot-app", "1.0-1", "", map[string]string{
		"./usr/bin/shot-app":                           "#!/bin/sh\necho ok\n",
		"./usr/share/applications/shot-app.desktop":    "[Desktop Entry]\nType=Application\nName=Shot App\nExec=/usr/bin/shot-app %f\n",
	})
	debPath := filepath.Join(base, "shot-app.deb")
	if err := os.WriteFile(debPath, appDeb, 0o644); err != nil {
		t.Fatalf("write deb: %v", err)
	}
	if out, err := runCLI("install", "-r", "-s", debPath); err != nil {
		t.Fatalf("install -r failed: %v\n%s", err, out)
	}
	_ = rtLayout

	// Auto-detects runtime environment via shims.json / RootFS even without -r.
	enOut, err := runCLI("autostart", "enable", "shot-app", "--delay", "7", "--", "--background")
	if err != nil {
		t.Fatalf("autostart enable failed: %v\n%s", err, enOut)
	}
	if !strings.Contains(enOut, "Enabled autostart") || !strings.Contains(enOut, "delay=7s") {
		t.Fatalf("unexpected enable output:\n%s", enOut)
	}

	listOut, err := runCLI("autostart", "list")
	if err != nil {
		t.Fatalf("autostart list failed: %v\n%s", err, listOut)
	}
	if !strings.Contains(listOut, "runtime") || !strings.Contains(listOut, "shot-app") {
		t.Fatalf("unexpected list output:\n%s", listOut)
	}

	autostartFile := filepath.Join(base, "host-xdg-config", "autostart", "apt-local-runtime-shot-app.desktop")
	raw, err := os.ReadFile(autostartFile)
	if err != nil {
		t.Fatalf("read autostart file: %v", err)
	}
	if !strings.Contains(string(raw), "run --runtime --gui --delay 7 -- /usr/bin/shot-app --background") ||
		!strings.Contains(string(raw), "X-AptLocal-Package=shot-app") {
		t.Fatalf("unexpected autostart file contents:\n%s", string(raw))
	}

	// Uninstalling the package automatically cleans up its autostart entry.
	if out, err := runCLI("remove", "-r", "-s", "shot-app"); err != nil {
		t.Fatalf("remove -r failed: %v\n%s", err, out)
	}
	if _, err := os.Stat(autostartFile); !os.IsNotExist(err) {
		t.Fatalf("expected autostart entry removed on package uninstall, err=%v", err)
	}
}

func TestCLICompletionInstallAndDynamicArgs(t *testing.T) {
	base := t.TempDir()
	t.Setenv("APT_LOCAL_CONFIG_DIR", filepath.Join(base, "cfg"))
	t.Setenv("APT_LOCAL_CACHE_DIR", filepath.Join(base, "cache"))
	t.Setenv("APT_LOCAL_DATA_DIR", filepath.Join(base, "data"))
	t.Setenv("APT_LOCAL_STATE_DIR", filepath.Join(base, "state"))
	t.Setenv("APT_LOCAL_HOST_XDG_DATA_HOME", filepath.Join(base, "host-xdg-data"))
	t.Setenv("APT_LOCAL_HOST_XDG_CONFIG_HOME", filepath.Join(base, "host-xdg-config"))
	t.Setenv("BASH_COMPLETION_USER_DIR", "")

	runCLI := func(args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := buildRootCmd()
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(args)
		err := cmd.Execute()
		return out.String(), err
	}

	mgr, err := newEnvManager()
	if err != nil {
		t.Fatalf("newEnvManager: %v", err)
	}
	if _, err := mgr.EnsureRuntime("noble", config.BackendAuto); err != nil {
		t.Fatalf("EnsureRuntime: %v", err)
	}

	appDeb := makeTestDebBytes(t, "demo-cli", "1.0-1", "", map[string]string{
		"./usr/bin/demo-cli": "#!/bin/sh\necho ok\n",
	})
	debPath := filepath.Join(base, "demo-cli.deb")
	if err := os.WriteFile(debPath, appDeb, 0o644); err != nil {
		t.Fatalf("write deb: %v", err)
	}
	if out, err := runCLI("install", "-r", "-s", debPath); err != nil {
		t.Fatalf("install -r failed: %v\n%s", err, out)
	}

	// Dynamic completion for `remove -r` returns installed runtime package names.
	compPkg, err := runCLI("__complete", "remove", "-r", "")
	if err != nil {
		t.Fatalf("__complete remove -r failed: %v\n%s", err, compPkg)
	}
	if !strings.Contains(compPkg, "demo-cli") {
		t.Fatalf("expected demo-cli in remove -r completions, got:\n%s", compPkg)
	}

	// Dynamic completion for `run -r` returns runtime commands.
	compRun, err := runCLI("__complete", "run", "-r", "demo")
	if err != nil {
		t.Fatalf("__complete run -r failed: %v\n%s", err, compRun)
	}
	if !strings.Contains(compRun, "demo-cli") {
		t.Fatalf("expected demo-cli in run -r completions, got:\n%s", compRun)
	}

	// Dynamic completion for `run --backend` returns backend options.
	compBackend, err := runCLI("__complete", "run", "--backend", "")
	if err != nil {
		t.Fatalf("__complete run --backend failed: %v\n%s", err, compBackend)
	}
	if !strings.Contains(compBackend, "userns") || !strings.Contains(compBackend, "prefix") {
		t.Fatalf("expected backend choices in completions, got:\n%s", compBackend)
	}

	// `completion install --shell bash` writes XDG user bash completion file.
	instOut, err := runCLI("completion", "install", "--shell", "bash")
	if err != nil {
		t.Fatalf("completion install failed: %v\n%s", err, instOut)
	}
	bashCompFile := filepath.Join(base, "host-xdg-data", "bash-completion", "completions", "apt-local")
	data, err := os.ReadFile(bashCompFile)
	if err != nil {
		t.Fatalf("read installed bash completion %s: %v", bashCompFile, err)
	}
	if !strings.Contains(string(data), "__start_apt-local") && !strings.Contains(string(data), "apt-local") {
		t.Fatalf("unexpected bash completion content:\n%s", string(data))
	}
}
