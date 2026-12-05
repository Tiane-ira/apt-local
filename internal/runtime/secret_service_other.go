//go:build !linux

package runtime

// EnsureSecretService is a no-op outside Linux.
func EnsureSecretService(dataDir string) {}

// RunInternalSecretService is unsupported outside Linux.
func RunInternalSecretService() error {
	return nil
}
