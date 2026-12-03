//go:build !linux

package service

import (
	"os"
	"os/exec"
)

func configureDetachedProc(_ *exec.Cmd) {}

func isProcessAlive(pid int) bool {
	proc, err := os.FindProcess(pid)
	return err == nil && proc != nil
}

func terminateProcessGroup(pid int) error {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return proc.Kill()
}
