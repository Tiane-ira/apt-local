//go:build !linux

package runtime

import (
	"context"
	"fmt"
)

// UserNSBackend is only supported on Linux.
type UserNSBackend struct {
	UseKernelOverlay bool
	FuseOverlayBin   string
}

func (u *UserNSBackend) Name() string {
	if u.UseKernelOverlay {
		return "userns+overlayfs"
	}
	if u.FuseOverlayBin != "" {
		return "userns+fuse-overlayfs"
	}
	return "userns+bind-merge"
}

func (u *UserNSBackend) Exec(ctx context.Context, spec ExecSpec) (int, error) {
	return 1, fmt.Errorf("userns backend is only supported on Linux")
}

// RunInternalExec is a no-op stub on non-Linux hosts.
func RunInternalExec() error {
	return fmt.Errorf("__internal-exec is only supported on Linux")
}
