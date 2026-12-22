//go:build linux

package runtime

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
)

const (
	hostBridgeMaxMsgBytes = 256 * 1024
	hostBridgeIdleTimeout = 5 * time.Minute
)

// EnsureHostBridge ensures a host-namespace launch bridge daemon is running and returns its Unix socket path.
// Must only spawn when executing on the real host (never nested inside an apt-local namespace).
func EnsureHostBridge(stateDir string) string {
	if HostBridgeDisabled() {
		return ""
	}
	// Never spawn a nested bridge from inside an apt-local runtime environment.
	if os.Getenv("APT_LOCAL_ACTIVE_ENV") != "" || os.Getenv(HostBridgeEnv) != "" {
		if existing := os.Getenv(HostBridgeEnv); existing != "" {
			if resp, err := pingHostBridge(existing); err == nil && resp.OK {
				return existing
			}
		}
		return ""
	}

	sockPath := resolveHostBridgeSocketPath(stateDir)
	exe, err := os.Executable()
	if err != nil {
		Debugf("host-bridge resolve executable failed: %v", err)
		return ""
	}
	modTime := fileModTimeUnixNano(exe)

	if resp, err := pingHostBridge(sockPath); err == nil && resp.OK {
		if resp.Exe == exe && resp.ModTimeUnixNano == modTime {
			return sockPath
		}
		Debugf("host-bridge binary changed (running=%s, current=%s); restarting bridge", resp.Exe, exe)
		_ = shutdownHostBridge(sockPath)
		deadline := time.Now().Add(500 * time.Millisecond)
		for time.Now().Before(deadline) {
			if _, pErr := pingHostBridge(sockPath); pErr != nil {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
	}

	pr, pw, err := os.Pipe()
	if err != nil {
		Debugf("host-bridge readiness pipe failed: %v", err)
		return ""
	}
	defer pr.Close()

	cmd := exec.Command(exe, "__internal-host-bridge")
	cmd.Stdin = nil
	cmd.Stdout = nil
	if DebugEnabled() {
		cmd.Stderr = os.Stderr
	} else {
		cmd.Stderr = nil
	}
	cmd.ExtraFiles = []*os.File{pw}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Env = append(sanitizeHostBridgeEnv(os.Environ()),
		hostBridgeSockEnv+"="+sockPath,
		hostBridgeReadyFDEnv+"=3",
	)

	if err := cmd.Start(); err != nil {
		_ = pw.Close()
		Debugf("host-bridge spawn failed: %v", err)
		return ""
	}
	_ = pw.Close()
	go func() { _ = cmd.Wait() }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		r := bufio.NewReader(pr)
		_, _ = r.ReadString('\n')
	}()
	select {
	case <-done:
		if resp, err := pingHostBridge(sockPath); err == nil && resp.OK {
			Debugf("host-bridge ready sock=%s pid=%d", sockPath, resp.PID)
			return sockPath
		}
	case <-time.After(2 * time.Second):
		Debugf("host-bridge readiness timed out")
	}
	return ""
}

// RunInternalHostBridge serves host-namespace apt-local launch requests over a per-user Unix socket.
func RunInternalHostBridge() error {
	readyFile := openBridgeReadyPipe()
	notifyReady := func() {
		if readyFile != nil {
			_, _ = readyFile.WriteString("ready\n")
			_ = readyFile.Close()
			readyFile = nil
		}
	}
	defer func() {
		if readyFile != nil {
			_ = readyFile.Close()
		}
	}()

	sockPath := os.Getenv(hostBridgeSockEnv)
	_ = os.Unsetenv(hostBridgeSockEnv)
	if sockPath == "" {
		sockPath = resolveHostBridgeSocketPath("")
	}

	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable: %w", err)
	}
	modTime := fileModTimeUnixNano(exe)

	if resp, err := pingHostBridge(sockPath); err == nil && resp.OK {
		notifyReady()
		return nil
	}

	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		return fmt.Errorf("create bridge socket dir: %w", err)
	}
	_ = os.Remove(sockPath)

	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		return fmt.Errorf("listen host bridge %s: %w", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return fmt.Errorf("chmod host bridge socket: %w", err)
	}
	createdInfo, _ := os.Stat(sockPath)
	defer func() {
		_ = ln.Close()
		if createdInfo != nil {
			if curInfo, statErr := os.Stat(sockPath); statErr == nil && os.SameFile(createdInfo, curInfo) {
				_ = os.Remove(sockPath)
			}
		}
	}()

	srv := &hostBridgeServer{
		ln:          ln,
		exe:         exe,
		modTime:     modTime,
		hostEnv:     sanitizeHostBridgeEnv(os.Environ()),
		uid:         uint32(os.Getuid()),
		lastActive:  time.Now().UnixNano(),
		shutdownCh:  make(chan struct{}),
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sigCh)
	go func() {
		select {
		case <-sigCh:
			srv.stop()
		case <-srv.shutdownCh:
		}
	}()

	var dbusConn *dbus.Conn
	if busAddr := EffectiveDBusSessionAddress(); busAddr != "" {
		if conn, dErr := dbus.Connect(busAddr); dErr == nil {
			dbusConn = conn
			go func() {
				select {
				case <-conn.Context().Done():
					srv.stop()
				case <-srv.shutdownCh:
				}
			}()
		}
	}
	defer func() {
		if dbusConn != nil {
			_ = dbusConn.Close()
		}
	}()

	// Without a session D-Bus lifetime anchor (e.g. headless CLI), exit automatically after idle period.
	if dbusConn == nil {
		go srv.watchIdleTimeout(hostBridgeIdleTimeout)
	}

	notifyReady()
	return srv.serve()
}

// ExecViaHostBridge forwards an apt-local command from inside an isolated runtime back to the real host.
func ExecViaHostBridge(ctx context.Context, args []string, cwd string) (bool, int, error) {
	if !ShouldForwardToHostBridge() {
		return false, 0, nil
	}
	return sendExecToHostBridge(ctx, bridgeRequest{
		Op:       "exec",
		Args:     args,
		Cwd:      cwd,
		ExtraEnv: collectSafeBridgeCallerEnv(),
	})
}

// RunInternalHostExec executes a host-side application command (typically triggered from a
// proxied ~/.local/share/applications/*.desktop entry inside an isolated runtime).
// When running inside an isolated runtime with an active Host Launch Bridge, it forwards the
// command to the real host mount/user namespace; otherwise it executes locally as a fallback.
func RunInternalHostExec(ctx context.Context, rawArgs []string) (int, error) {
	cmdEnv, command, args, err := ParseHostExecArgs(rawArgs)
	if err != nil {
		return 1, err
	}
	cwd, _ := os.Getwd()
	if ShouldForwardToHostBridge() {
		handled, code, bErr := sendExecToHostBridge(ctx, bridgeRequest{
			Op:         "host-exec",
			Command:    command,
			Args:       args,
			Cwd:        cwd,
			ExtraEnv:   collectSafeBridgeCallerEnv(),
			CommandEnv: cmdEnv,
		})
		if handled {
			return code, bErr
		}
	}

	cmd := exec.CommandContext(ctx, command, args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if cwd != "" {
		cmd.Dir = cwd
	}
	if len(cmdEnv) > 0 {
		cmd.Env = mergeEnv(os.Environ(), cmdEnv)
	}
	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return exitErr.ExitCode(), nil
		}
		return 1, err
	}
	return 0, nil
}

func sendExecToHostBridge(ctx context.Context, req bridgeRequest) (bool, int, error) {
	sockPath := os.Getenv(HostBridgeEnv)
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		Debugf("host-bridge dial %s failed: %v; falling back to local exec", sockPath, err)
		return false, 0, nil
	}
	defer conn.Close()

	payload, err := json.Marshal(req)
	if err != nil {
		return false, 0, nil
	}

	var oob []byte
	if stdioFDs, ok := collectOpenStdioFDs(); ok {
		oob = syscall.UnixRights(stdioFDs...)
	}

	if _, _, err := conn.WriteMsgUnix(payload, oob, nil); err != nil {
		Debugf("host-bridge send failed: %v; falling back to local exec", err)
		return false, 0, nil
	}

	// Unblock Read if caller context is canceled.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.SetReadDeadline(time.Now())
		case <-done:
		}
	}()

	var resp bridgeResponse
	dec := json.NewDecoder(conn)
	if err := dec.Decode(&resp); err != nil {
		if ctx.Err() != nil {
			return true, 1, ctx.Err()
		}
		return true, 1, fmt.Errorf("read host-bridge response: %w", err)
	}
	if !resp.OK {
		return true, 1, fmt.Errorf("host-bridge exec failed: %s", resp.Error)
	}
	return true, resp.ExitCode, nil
}

type hostBridgeServer struct {
	ln           *net.UnixListener
	exe          string
	modTime      int64
	hostEnv      []string
	uid          uint32
	active       atomic.Int64
	lastActive   int64
	shutdownOnce sync.Once
	shutdownCh   chan struct{}
}

func (s *hostBridgeServer) touch() {
	atomic.StoreInt64(&s.lastActive, time.Now().UnixNano())
}

func (s *hostBridgeServer) stop() {
	s.shutdownOnce.Do(func() {
		close(s.shutdownCh)
		_ = s.ln.Close()
	})
}

func (s *hostBridgeServer) watchIdleTimeout(timeout time.Duration) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.shutdownCh:
			return
		case <-ticker.C:
			if s.active.Load() > 0 {
				s.touch()
				continue
			}
			last := time.Unix(0, atomic.LoadInt64(&s.lastActive))
			if time.Since(last) >= timeout {
				s.stop()
				return
			}
		}
	}
}

func (s *hostBridgeServer) serve() error {
	for {
		conn, err := s.ln.AcceptUnix()
		if err != nil {
			select {
			case <-s.shutdownCh:
				return nil
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue
		}
		s.touch()
		go s.handleConn(conn)
	}
}

func (s *hostBridgeServer) handleConn(conn *net.UnixConn) {
	defer conn.Close()

	if err := verifyUnixPeerUID(conn, s.uid); err != nil {
		writeBridgeResponse(conn, bridgeResponse{OK: false, Error: "unauthorized peer"})
		return
	}

	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, hostBridgeMaxMsgBytes)
	oob := make([]byte, syscall.CmsgSpace(4*4))
	n, oobn, _, _, err := conn.ReadMsgUnix(buf, oob)
	if err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	receivedFDs := parseReceivedFDs(oob[:oobn])
	closeReceivedFDs := func() {
		for _, fd := range receivedFDs {
			if fd >= 0 {
				_ = syscall.Close(fd)
			}
		}
		receivedFDs = nil
	}
	defer closeReceivedFDs()

	var req bridgeRequest
	if err := json.Unmarshal(buf[:n], &req); err != nil {
		writeBridgeResponse(conn, bridgeResponse{OK: false, Error: "invalid request"})
		return
	}

	switch req.Op {
	case "ping":
		writeBridgeResponse(conn, bridgeResponse{
			OK:              true,
			Exe:             s.exe,
			ModTimeUnixNano: s.modTime,
			PID:             os.Getpid(),
		})
	case "shutdown":
		writeBridgeResponse(conn, bridgeResponse{OK: true})
		s.stop()
	case "exec":
		if err := validateBridgeExecArgs(req.Args); err != nil {
			writeBridgeResponse(conn, bridgeResponse{OK: false, Error: err.Error()})
			return
		}
		s.handleExec(conn, s.exe, req.Args, req.Cwd, buildBridgeExecEnv(s.hostEnv, req.ExtraEnv), receivedFDs)
		// Ownership of receivedFDs was transferred to os.File handles inside handleExec.
		receivedFDs = nil
	case "host-exec":
		if req.Command == "" {
			writeBridgeResponse(conn, bridgeResponse{OK: false, Error: "missing host-exec command"})
			return
		}
		s.handleExec(conn, req.Command, req.Args, req.Cwd, buildBridgeHostCommandEnv(s.hostEnv, req.ExtraEnv, req.CommandEnv), receivedFDs)
		receivedFDs = nil
	default:
		writeBridgeResponse(conn, bridgeResponse{OK: false, Error: fmt.Sprintf("unknown op %q", req.Op)})
	}
}

func (s *hostBridgeServer) handleExec(conn *net.UnixConn, targetExe string, args []string, cwd string, env []string, fds []int) {
	var files []*os.File
	closeFiles := func() {
		for _, f := range files {
			if f != nil {
				_ = f.Close()
			}
		}
		files = nil
	}
	defer closeFiles()

	workDir := resolveHostWorkDir(cwd)
	cmd := exec.Command(targetExe, args...)
	cmd.Dir = workDir
	cmd.Env = withWorkDirEnv(env, workDir)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	if len(fds) >= 3 {
		inF := os.NewFile(uintptr(fds[0]), "bridge-stdin")
		outF := os.NewFile(uintptr(fds[1]), "bridge-stdout")
		errF := os.NewFile(uintptr(fds[2]), "bridge-stderr")
		files = append(files, inF, outF, errF)
		for _, extraFD := range fds[3:] {
			_ = syscall.Close(extraFD)
		}
		cmd.Stdin = inF
		cmd.Stdout = outF
		cmd.Stderr = errF
	} else {
		for _, fd := range fds {
			_ = syscall.Close(fd)
		}
	}

	if err := cmd.Start(); err != nil {
		writeBridgeResponse(conn, bridgeResponse{OK: false, Error: err.Error()})
		return
	}
	// Close parent's copy of passed stdio FDs immediately so pipes observe EOF cleanly.
	closeFiles()

	s.active.Add(1)
	defer func() {
		s.active.Add(-1)
		s.touch()
	}()

	err := cmd.Wait()
	exitCode := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		} else {
			writeBridgeResponse(conn, bridgeResponse{OK: false, Error: err.Error()})
			return
		}
	}
	writeBridgeResponse(conn, bridgeResponse{OK: true, ExitCode: exitCode})
}

func writeBridgeResponse(conn *net.UnixConn, resp bridgeResponse) {
	data, err := json.Marshal(resp)
	if err != nil {
		return
	}
	data = append(data, '\n')
	_, _ = conn.Write(data)
}

func pingHostBridge(sockPath string) (bridgeResponse, error) {
	return sendSimpleBridgeOp(sockPath, "ping")
}

func shutdownHostBridge(sockPath string) error {
	_, err := sendSimpleBridgeOp(sockPath, "shutdown")
	return err
}

func sendSimpleBridgeOp(sockPath, op string) (bridgeResponse, error) {
	conn, err := net.DialTimeout("unix", sockPath, 500*time.Millisecond)
	if err != nil {
		return bridgeResponse{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))

	payload, err := json.Marshal(bridgeRequest{Op: op})
	if err != nil {
		return bridgeResponse{}, err
	}
	if _, err := conn.Write(payload); err != nil {
		return bridgeResponse{}, err
	}
	var resp bridgeResponse
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return bridgeResponse{}, err
	}
	return resp, nil
}

func verifyUnixPeerUID(conn *net.UnixConn, expectedUID uint32) error {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var ucred *unix.Ucred
	var sockErr error
	if err := rawConn.Control(func(fd uintptr) {
		ucred, sockErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return err
	}
	if sockErr != nil {
		return sockErr
	}
	if ucred == nil || ucred.Uid != expectedUID {
		return fmt.Errorf("peer uid mismatch")
	}
	return nil
}

func parseReceivedFDs(oob []byte) []int {
	if len(oob) == 0 {
		return nil
	}
	scms, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return nil
	}
	var fds []int
	for _, scm := range scms {
		got, err := syscall.ParseUnixRights(&scm)
		if err != nil {
			continue
		}
		fds = append(fds, got...)
	}
	return fds
}

func collectOpenStdioFDs() ([]int, bool) {
	fds := []int{int(os.Stdin.Fd()), int(os.Stdout.Fd()), int(os.Stderr.Fd())}
	for _, fd := range fds {
		if fd < 0 {
			return nil, false
		}
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != nil {
			return nil, false
		}
	}
	return fds, true
}

func openBridgeReadyPipe() *os.File {
	raw := os.Getenv(hostBridgeReadyFDEnv)
	_ = os.Unsetenv(hostBridgeReadyFDEnv)
	if raw == "" {
		return nil
	}
	fd, err := strconv.Atoi(raw)
	if err != nil || fd < 3 {
		return nil
	}
	return os.NewFile(uintptr(fd), "host-bridge-ready")
}

func fileModTimeUnixNano(path string) int64 {
	if info, err := os.Stat(path); err == nil {
		return info.ModTime().UnixNano()
	}
	return 0
}
