package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apt-local/apt-local/internal/deb"
)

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

	snapPath := filepath.Join(base, "host.snap")
	runCLI("snapshot", "export", snapPath)
	if _, err := os.Stat(snapPath); err != nil {
		t.Fatalf("expected snapshot file: %v", err)
	}

	runCLI("remove", "demo-cli")
	binPath := filepath.Join(base, "data", "envs", "default", "rootfs", "usr", "bin", "demo-cli")
	if _, err := os.Stat(binPath); !os.IsNotExist(err) {
		t.Fatalf("expected demo-cli binary removed, err=%v", err)
	}
}

func TestCLIBundlePackInspectInstallFlow(t *testing.T) {
	base := t.TempDir()
	t.Setenv("APT_LOCAL_CONFIG_DIR", filepath.Join(base, "cfg"))
	t.Setenv("APT_LOCAL_CACHE_DIR", filepath.Join(base, "cache"))
	t.Setenv("APT_LOCAL_DATA_DIR", filepath.Join(base, "data"))
	t.Setenv("APT_LOCAL_STATE_DIR", filepath.Join(base, "state"))

	appBytes := makeTestDebBytes(t, "offline-app", "1.5-1", "", map[string]string{
		"./usr/bin/offline-app": "#!/bin/sh\necho offline\n",
	})
	sumHex := func(b []byte) string {
		s := sha256.Sum256(b)
		return hex.EncodeToString(s[:])
	}
	pkgIdx := fmt.Sprintf("Package: offline-app\nVersion: 1.5-1\nArchitecture: amd64\nFilename: pool/offline-app_1.5-1_amd64.deb\nSize: %d\nSHA256: %s\n\n",
		len(appBytes), sumHex(appBytes))
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte(pkgIdx))
	_ = gw.Close()
	gzBytes := gzBuf.Bytes()
	relTxt := fmt.Sprintf("Suite: bookworm\nSHA256:\n %s %d main/binary-amd64/Packages.gz\n", sumHex(gzBytes), len(gzBytes))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dists/bookworm/Release":
			_, _ = w.Write([]byte(relTxt))
		case "/dists/bookworm/main/binary-amd64/Packages.gz":
			_, _ = w.Write(gzBytes)
		case "/pool/offline-app_1.5-1_amd64.deb":
			_, _ = w.Write(appBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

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

	bundlePath := filepath.Join(base, "offline-app.bundle.tar.zst")
	packOut := runCLI(
		"bundle", "pack", "offline-app",
		"--source", fmt.Sprintf("deb [trusted=yes] %s bookworm main", srv.URL),
		"--allow-unsigned",
		"-o", bundlePath,
	)
	if !strings.Contains(packOut, "Packed 1 packages") {
		t.Fatalf("unexpected bundle pack output:\n%s", packOut)
	}

	inspectOut := runCLI("bundle", "inspect", bundlePath)
	if !strings.Contains(inspectOut, "offline-app 1.5-1") {
		t.Fatalf("unexpected bundle inspect output:\n%s", inspectOut)
	}

	installOut := runCLI("bundle", "install", bundlePath)
	if !strings.Contains(installOut, "Unpacking offline-app (1.5-1)") {
		t.Fatalf("unexpected bundle install output:\n%s", installOut)
	}
}

func TestCLIServiceAndDesktopIntegration(t *testing.T) {
	base := t.TempDir()
	t.Setenv("APT_LOCAL_CONFIG_DIR", filepath.Join(base, "cfg"))
	t.Setenv("APT_LOCAL_CACHE_DIR", filepath.Join(base, "cache"))
	t.Setenv("APT_LOCAL_DATA_DIR", filepath.Join(base, "data"))
	t.Setenv("APT_LOCAL_STATE_DIR", filepath.Join(base, "state"))
	t.Setenv("APT_LOCAL_HOST_XDG_DATA_HOME", filepath.Join(base, "host-xdg"))

	pkgDeb := makeTestDeb(t, "suite-app", "1.0-1", "", map[string]string{
		"./usr/bin/suite-app":                  "#!/bin/sh\necho hi\n",
		"./lib/systemd/system/suite.service":   "[Unit]\nDescription=Suite Daemon\n[Service]\nExecStart=/usr/bin/suite-app --daemon\nRestart=always\n",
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
	if !strings.Contains(out, "Registered services") || !strings.Contains(out, "Exported desktop entries") {
		t.Fatalf("expected service & desktop registration in output:\n%s", out)
	}

	svcList := runCLI("service", "list")
	if !strings.Contains(svcList, "suite") || !strings.Contains(svcList, "stopped") {
		t.Fatalf("unexpected service list:\n%s", svcList)
	}

	deskList := runCLI("desktop", "list")
	if !strings.Contains(deskList, "apt-local-default-suite.desktop") {
		t.Fatalf("unexpected desktop list:\n%s", deskList)
	}

	runCLI("remove", "suite-app")
	if svcAfter := runCLI("service", "list"); strings.Contains(svcAfter, "suite") {
		t.Fatalf("expected service unregistered after remove, got:\n%s", svcAfter)
	}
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

	// info / files / env vars
	infoOut, err := runCLI("info", "myapp")
	if err != nil || !strings.Contains(infoOut, "2.0-1") {
		t.Fatalf("info myapp = (%q, %v)", infoOut, err)
	}
	varsOut, err := runCLI("env", "vars", "--dev")
	if err != nil || !strings.Contains(varsOut, "PKG_CONFIG_PATH") {
		t.Fatalf("env vars = (%q, %v)", varsOut, err)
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
