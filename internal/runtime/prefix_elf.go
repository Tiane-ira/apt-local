package runtime

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/apt-local/apt-local/internal/config"
	"github.com/apt-local/apt-local/internal/deb"
)

// resolvePrefixLinkerInvocation determines whether target should be executed through
// an isolated/side-by-side guest dynamic linker (ld-linux-x86-64.so.2 --library-path ...)
// under PrefixBackend so binaries needing newer GLIBC run safely without polluting LD_LIBRARY_PATH.
func resolvePrefixLinkerInvocation(rootfs, displayCmd, resolvedTarget string, args []string) (execPath string, execArgs []string, useGuestLinker bool) {
	linkerEntry := config.FindGuestLinker(rootfs)
	if linkerEntry == "" {
		return resolvedTarget, args, false
	}

	f, err := os.Open(resolvedTarget)
	if err != nil {
		return resolvedTarget, args, false
	}
	info, isELF, parseErr := deb.InspectELF(f)
	_ = f.Close()
	if parseErr != nil || !isELF || info.Interpreter == "" {
		return resolvedTarget, args, false
	}

	linkerBin := resolveSymlinkInRootFS(rootfs, linkerEntry)
	if st, err := os.Stat(linkerBin); err != nil || st.IsDir() {
		return resolvedTarget, args, false
	}

	libDirs := guestLibraryDirs(rootfs)
	ldArgs := make([]string, 0, len(args)+6)
	ldArgs = append(ldArgs, "--library-path", strings.Join(libDirs, string(os.PathListSeparator)))

	// --argv0 was introduced in GLIBC 2.33.
	if _, provided, err := deb.InspectGlibcInRoot(rootfs); err == nil && deb.CompareGlibcTags(provided, "GLIBC_2.33") >= 0 {
		if displayCmd != "" {
			ldArgs = append(ldArgs, "--argv0", displayCmd)
		}
	}

	ldArgs = append(ldArgs, resolvedTarget)
	ldArgs = append(ldArgs, args...)
	return linkerBin, ldArgs, true
}

func guestLibraryDirs(rootfs string) []string {
	candidates := []string{
		filepath.Join(rootfs, "usr", "lib", "x86_64-linux-gnu"),
		filepath.Join(rootfs, "lib", "x86_64-linux-gnu"),
		filepath.Join(rootfs, "usr", "lib64"),
		filepath.Join(rootfs, "lib64"),
		filepath.Join(rootfs, "usr", "lib"),
		filepath.Join(rootfs, "lib"),
	}
	var out []string
	seen := make(map[string]bool, len(candidates))
	for _, d := range candidates {
		if info, err := os.Stat(d); err == nil && info.IsDir() && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	if len(out) == 0 {
		return candidates[:4]
	}
	return out
}

func stripEnvKey(envVars []string, key string) []string {
	prefix := key + "="
	out := make([]string, 0, len(envVars))
	for _, e := range envVars {
		if !strings.HasPrefix(e, prefix) {
			out = append(out, e)
		}
	}
	return out
}
