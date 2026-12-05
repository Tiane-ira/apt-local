//go:build !linux

package runtime

func detectRunningUserIMProcess() string {
	return ""
}
