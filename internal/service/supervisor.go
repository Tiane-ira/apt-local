package service

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/apt-local/apt-local/internal/config"
	aptruntime "github.com/apt-local/apt-local/internal/runtime"
)

// StatusInfo describes the runtime state of a registered service.
type StatusInfo struct {
	Unit    Unit
	Running bool
	PID     int
	LogPath string
}

func PIDFilePath(layout config.EnvLayout, svcName string) string {
	return filepath.Join(layout.RunDir, "apt-local-svc-"+svcName+".pid")
}

func LogFilePath(layout config.EnvLayout, svcName string) string {
	return filepath.Join(layout.LogsDir, svcName+".log")
}

// GetStatus inspects PID file and process liveness for a service.
func GetStatus(layout config.EnvLayout, unit Unit) StatusInfo {
	info := StatusInfo{
		Unit:    unit,
		LogPath: LogFilePath(layout, unit.Name),
	}
	data, err := os.ReadFile(PIDFilePath(layout, unit.Name))
	if err != nil {
		return info
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return info
	}
	if isProcessAlive(pid) {
		info.Running = true
		info.PID = pid
	}
	return info
}

// StartDetached spawns a detached supervisor process for svcName.
func StartDetached(layout config.EnvLayout, selfExe, svcName string) (int, error) {
	unit, err := LoadUnit(layout.DBDir, svcName)
	if err != nil {
		return 0, err
	}
	st := GetStatus(layout, unit)
	if st.Running {
		return st.PID, fmt.Errorf("service %q is already running (pid %d)", unit.Name, st.PID)
	}

	if err := os.MkdirAll(layout.RunDir, 0o755); err != nil {
		return 0, err
	}
	if err := os.MkdirAll(layout.LogsDir, 0o755); err != nil {
		return 0, err
	}

	logFile, err := os.OpenFile(LogFilePath(layout, unit.Name), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return 0, fmt.Errorf("open service log: %w", err)
	}
	defer logFile.Close()

	cmd := exec.Command(selfExe, "__internal-service-run", "--env", layout.Config.Name, unit.Name)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.Stdin = nil
	configureDetachedProc(cmd)

	if err := cmd.Start(); err != nil {
		return 0, fmt.Errorf("start detached supervisor for %s: %w", unit.Name, err)
	}
	pid := cmd.Process.Pid
	_ = os.WriteFile(PIDFilePath(layout, unit.Name), []byte(strconv.Itoa(pid)+"\n"), 0o644)
	_ = cmd.Process.Release()
	return pid, nil
}

// Stop terminates a running detached service supervisor.
func Stop(layout config.EnvLayout, svcName string) error {
	unit, err := LoadUnit(layout.DBDir, svcName)
	if err != nil {
		return err
	}
	st := GetStatus(layout, unit)
	if !st.Running {
		_ = os.Remove(PIDFilePath(layout, unit.Name))
		return fmt.Errorf("service %q is not running", unit.Name)
	}

	if err := terminateProcessGroup(st.PID); err != nil {
		return fmt.Errorf("stop service %q (pid %d): %w", unit.Name, st.PID, err)
	}
	_ = os.Remove(PIDFilePath(layout, unit.Name))
	return nil
}

// RunForeground executes ExecStartPre and ExecStart inside backend, honoring Restart policy.
func RunForeground(ctx context.Context, layout config.EnvLayout, backend aptruntime.Backend, unit Unit) error {
	if err := os.MkdirAll(layout.RunDir, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(layout.LogsDir, 0o755); err != nil {
		return err
	}

	pidPath := PIDFilePath(layout, unit.Name)
	_ = os.WriteFile(pidPath, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o644)
	defer os.Remove(pidPath)

	runCtx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	envVars := resolveUnitEnv(layout.RootFS, unit)
	cwd := unit.WorkingDirectory
	if cwd == "" {
		cwd = "/"
	}

	for _, pre := range unit.ExecStartPre {
		code, err := backend.Exec(runCtx, aptruntime.ExecSpec{
			Layout:  layout,
			Command: pre[0],
			Args:    pre[1:],
			Cwd:     cwd,
			EnvVars: envVars,
		})
		if err != nil || code != 0 {
			return fmt.Errorf("ExecStartPre %v failed (code=%d, err=%v)", pre, code, err)
		}
	}

	restartAlways := strings.EqualFold(unit.Restart, "always")
	restartOnFail := strings.EqualFold(unit.Restart, "on-failure")

	for {
		fmt.Fprintf(os.Stderr, "[apt-local service %s] starting: %s\n", unit.Name, strings.Join(unit.ExecStart, " "))
		code, err := backend.Exec(runCtx, aptruntime.ExecSpec{
			Layout:  layout,
			Command: unit.ExecStart[0],
			Args:    unit.ExecStart[1:],
			Cwd:     cwd,
			EnvVars: envVars,
		})
		if runCtx.Err() != nil {
			return nil
		}
		fmt.Fprintf(os.Stderr, "[apt-local service %s] exited (code=%d, err=%v)\n", unit.Name, code, err)

		if !(restartAlways || (restartOnFail && (code != 0 || err != nil))) {
			if err != nil {
				return err
			}
			if code != 0 {
				return fmt.Errorf("service %s exited with code %d", unit.Name, code)
			}
			return nil
		}

		select {
		case <-runCtx.Done():
			return nil
		case <-time.After(2 * time.Second):
		}
	}
}

// TailLogs reads the last n lines from the service's log file.
func TailLogs(layout config.EnvLayout, svcName string, lines int) (string, error) {
	if lines <= 0 {
		lines = 50
	}
	f, err := os.Open(LogFilePath(layout, svcName))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	defer f.Close()

	var ring []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		ring = append(ring, scanner.Text())
		if len(ring) > lines {
			ring = ring[1:]
		}
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}
	if len(ring) == 0 {
		return "", nil
	}
	return strings.Join(ring, "\n") + "\n", nil
}

// ExportSystemdUserUnit writes a systemd --user service unit wrapping apt-local service run.
func ExportSystemdUserUnit(paths config.Paths, layout config.EnvLayout, selfExe string, unit Unit) (string, error) {
	userUnitDir := filepath.Join(filepath.Dir(paths.ConfigDir), "systemd", "user")
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		userUnitDir = filepath.Join(xdg, "systemd", "user")
	}
	if err := os.MkdirAll(userUnitDir, 0o755); err != nil {
		return "", fmt.Errorf("create systemd user unit dir: %w", err)
	}

	unitFile := filepath.Join(userUnitDir, fmt.Sprintf("apt-local-%s-%s.service", layout.Config.Name, unit.Name))
	desc := unit.Description
	if desc == "" {
		desc = unit.Name + " (managed by apt-local)"
	}
	content := fmt.Sprintf(`[Unit]
Description=%s

[Service]
Type=simple
ExecStart=%s service run --env %s %s
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
`, desc, selfExe, layout.Config.Name, unit.Name)

	if err := os.WriteFile(unitFile, []byte(content), 0o644); err != nil {
		return "", fmt.Errorf("write systemd user unit: %w", err)
	}
	return unitFile, nil
}

func resolveUnitEnv(rootfs string, unit Unit) []string {
	merged := make(map[string]string)
	for _, envFile := range unit.EnvironmentFiles {
		p := filepath.Join(rootfs, filepath.FromSlash(strings.TrimPrefix(envFile, "/")))
		if data, err := os.ReadFile(p); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				if eq := strings.IndexByte(line, '='); eq > 0 {
					merged[strings.TrimSpace(line[:eq])] = strings.Trim(strings.TrimSpace(line[eq+1:]), `"'`)
				}
			}
		}
	}
	for k, v := range unit.Environment {
		merged[k] = v
	}
	out := make([]string, 0, len(merged))
	for k, v := range merged {
		out = append(out, k+"="+v)
	}
	return out
}
