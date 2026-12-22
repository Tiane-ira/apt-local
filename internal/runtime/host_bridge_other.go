//go:build !linux

package runtime

import "context"

// EnsureHostBridge is a no-op on non-Linux hosts.
func EnsureHostBridge(stateDir string) string {
	return ""
}

// RunInternalHostBridge is a no-op on non-Linux hosts.
func RunInternalHostBridge() error {
	return nil
}

// ExecViaHostBridge is a no-op on non-Linux hosts.
func ExecViaHostBridge(ctx context.Context, args []string, cwd string) (bool, int, error) {
	return false, 0, nil
}

// RunInternalHostExec is a no-op on non-Linux hosts.
func RunInternalHostExec(ctx context.Context, rawArgs []string) (int, error) {
	return 1, nil
}
