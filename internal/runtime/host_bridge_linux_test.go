//go:build linux

package runtime

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apt-local/apt-local/internal/config"
)

func TestHostBridgePingAndShutdown(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "bridge.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}
	defer os.Remove(sockPath)

	srv := &hostBridgeServer{
		ln:         ln,
		exe:        "/usr/local/bin/apt-local",
		modTime:    12345,
		hostEnv:    []string{"PATH=/usr/bin:/bin"},
		uid:        uint32(os.Getuid()),
		shutdownCh: make(chan struct{}),
	}
	done := make(chan error, 1)
	go func() { done <- srv.serve() }()

	resp, err := pingHostBridge(sockPath)
	if err != nil {
		t.Fatalf("pingHostBridge: %v", err)
	}
	if !resp.OK || resp.Exe != srv.exe || resp.ModTimeUnixNano != 12345 {
		t.Fatalf("unexpected ping response: %+v", resp)
	}

	if err := shutdownHostBridge(sockPath); err != nil {
		t.Fatalf("shutdownHostBridge: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("serve returned error: %v", err)
	}
}

func TestHostBridgeExecSanitizesEnvAndPassesStdio(t *testing.T) {
	tmp := t.TempDir()
	fakeExe := filepath.Join(tmp, "fake-apt-local")
	script := `#!/bin/sh
printf "ARGS=%s\n" "$*"
printf "FONTCONFIG=%s\n" "${FONTCONFIG_FILE:-UNSET}"
printf "ACTIVE=%s\n" "${APT_LOCAL_ACTIVE_ENV:-UNSET}"
printf "MODE=%s\n" "${APT_LOCAL_MODE:-UNSET}"
printf "BRIDGE=%s\n" "${APT_LOCAL_HOST_BRIDGE:-UNSET}"
printf "DEBUG=%s\n" "${APT_LOCAL_DEBUG:-UNSET}"
exit 7
`
	if err := os.WriteFile(fakeExe, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake exe: %v", err)
	}

	sockPath := filepath.Join(tmp, "bridge.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}
	defer os.Remove(sockPath)

	srv := &hostBridgeServer{
		ln:      ln,
		exe:     fakeExe,
		modTime: fileModTimeUnixNano(fakeExe),
		hostEnv: []string{
			"PATH=/usr/local/bin:/usr/bin:/bin",
			"DISPLAY=:0",
			"FONTCONFIG_FILE=/run/apt-local-fonts.conf",
			"APT_LOCAL_ACTIVE_ENV=runtime",
			"APT_LOCAL_MODE=isolated",
		},
		uid:        uint32(os.Getuid()),
		shutdownCh: make(chan struct{}),
	}
	done := make(chan error, 1)
	go func() { done <- srv.serve() }()
	defer func() {
		srv.stop()
		<-done
	}()

	// Simulate calling ExecViaHostBridge from inside an isolated runtime.
	t.Setenv("APT_LOCAL_MODE", config.ModeIsolated)
	t.Setenv("APT_LOCAL_ACTIVE_ENV", config.RuntimeEnvName)
	t.Setenv(HostBridgeEnv, sockPath)
	t.Setenv("FONTCONFIG_FILE", "/run/apt-local-fonts.conf")
	t.Setenv("APT_LOCAL_DEBUG", "1")

	origStdout := os.Stdout
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = pw
	handled, exitCode, execErr := ExecViaHostBridge(context.Background(), []string{"run", "--gui", "--", "winc", "/tmp/a.sql"}, tmp)
	os.Stdout = origStdout
	_ = pw.Close()

	var outBuf bytes.Buffer
	_, _ = outBuf.ReadFrom(pr)
	_ = pr.Close()

	if execErr != nil {
		t.Fatalf("ExecViaHostBridge error: %v", execErr)
	}
	if !handled || exitCode != 7 {
		t.Fatalf("ExecViaHostBridge = (handled=%v, code=%d), want (true, 7)", handled, exitCode)
	}
	out := outBuf.String()
	for _, want := range []string{
		"ARGS=run --gui -- winc /tmp/a.sql",
		"FONTCONFIG=UNSET",
		"ACTIVE=UNSET",
		"MODE=UNSET",
		"BRIDGE=UNSET",
		"DEBUG=1",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in bridged stdout:\n%s", want, out)
		}
	}
}

func TestHostBridgeHostExecRunsArbitraryHostBinaryWithCleanEnv(t *testing.T) {
	tmp := t.TempDir()
	fakeApp := filepath.Join(tmp, "fake-idea")
	script := `#!/bin/sh
printf "APP_ARGS=%s\n" "$*"
printf "LANG=%s\n" "${LANG:-UNSET}"
printf "CUSTOM=%s\n" "${CUSTOM_FLAG:-UNSET}"
printf "FONTCONFIG=%s\n" "${FONTCONFIG_FILE:-UNSET}"
printf "ACTIVE=%s\n" "${APT_LOCAL_ACTIVE_ENV:-UNSET}"
printf "STARTUP=%s\n" "${DESKTOP_STARTUP_ID:-UNSET}"
printf "PWD_ENV=%s\n" "${PWD:-UNSET}"
exit 0
`
	if err := os.WriteFile(fakeApp, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake app: %v", err)
	}

	sockPath := filepath.Join(tmp, "bridge.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}
	defer os.Remove(sockPath)

	srv := &hostBridgeServer{
		ln:      ln,
		exe:     "/unused/apt-local",
		modTime: 1,
		hostEnv: []string{
			"PATH=/usr/local/bin:/usr/bin:/bin",
			"LANG=zh_CN.UTF-8",
			"DISPLAY=:0",
			"PWD=/stale/dir",
		},
		uid:        uint32(os.Getuid()),
		shutdownCh: make(chan struct{}),
	}
	done := make(chan error, 1)
	go func() { done <- srv.serve() }()
	defer func() {
		srv.stop()
		<-done
	}()

	t.Setenv("APT_LOCAL_MODE", config.ModeIsolated)
	t.Setenv("APT_LOCAL_ACTIVE_ENV", config.RuntimeEnvName)
	t.Setenv(HostBridgeEnv, sockPath)
	t.Setenv("FONTCONFIG_FILE", "/run/apt-local-fonts.conf")
	t.Setenv("LANG", "C.UTF-8")
	t.Setenv("DESKTOP_STARTUP_ID", "utools-launch-123")

	origStdout := os.Stdout
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = pw
	code, execErr := RunInternalHostExec(context.Background(), []string{"--", "CUSTOM_FLAG=yes", fakeApp, "/home/u/proj"})
	os.Stdout = origStdout
	_ = pw.Close()

	var outBuf bytes.Buffer
	_, _ = outBuf.ReadFrom(pr)
	_ = pr.Close()

	if execErr != nil || code != 0 {
		t.Fatalf("RunInternalHostExec = (code=%d, err=%v), want (0, nil)", code, execErr)
	}
	out := outBuf.String()
	for _, want := range []string{
		"APP_ARGS=/home/u/proj",
		"LANG=zh_CN.UTF-8",
		"CUSTOM=yes",
		"FONTCONFIG=UNSET",
		"ACTIVE=UNSET",
		"STARTUP=utools-launch-123",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in host-exec stdout:\n%s", want, out)
		}
	}
	if strings.Contains(out, "PWD_ENV=/stale/dir") {
		t.Fatalf("expected stale PWD replaced with resolved working directory:\n%s", out)
	}
}
