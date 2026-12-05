//go:build linux

package runtime

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// detectRunningUserIMProcess scans /proc for an active input method daemon owned by the current user.
func detectRunningUserIMProcess() string {
	uid := uint32(os.Getuid())
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return ""
	}
	var hasFcitx5, hasFcitx, hasIBus bool
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}
		procDir := filepath.Join("/proc", entry.Name())
		info, err := os.Stat(procDir)
		if err != nil {
			continue
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != uid {
			continue
		}
		commBytes, err := os.ReadFile(filepath.Join(procDir, "comm"))
		if err != nil {
			continue
		}
		switch strings.TrimSpace(string(commBytes)) {
		case "fcitx5":
			hasFcitx5 = true
		case "fcitx":
			hasFcitx = true
		case "ibus-daemon":
			hasIBus = true
		}
	}
	switch {
	case hasFcitx5:
		return "fcitx5"
	case hasFcitx:
		return "fcitx"
	case hasIBus:
		return "ibus"
	default:
		return ""
	}
}
