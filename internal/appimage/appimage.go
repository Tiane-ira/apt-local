package appimage

import (
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/CalebQ42/squashfs"

	"github.com/apt-local/apt-local/internal/deb"
)

const (
	FormatAppImage         = "appimage"
	AppImagesRootRel       = "/opt/apt-local-appimages"
	ControlFieldFormat     = "X-AptLocal-Format"
	ControlFieldSourceFile = "X-AptLocal-Source-File"
	ControlFieldAppDir     = "X-AptLocal-AppDir"
	ControlFieldCommand    = "X-AptLocal-Command"

	squashFSMagic       = "hsqs"
	squashFSSuperSize   = 96
	fallbackScanWindow  = 2 * 1024 * 1024
	arMagic             = "!<arch>\n"
	elfMagic            = "\x7fELF"
	appImageType1Header = "AI\x01"
	appImageType2Header = "AI\x02"
)

var (
	validDebPkgNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]+$`)
	filenameVersionRe = regexp.MustCompile(`(?:^|[-_])v?(\d+(?:\.\d+)+(?:[-.+~][0-9A-Za-z.+~]+)?)$`)
)

// StagedAppImage captures an extracted AppImage in its temporary staging directory
// along with inferred Debian-compatible metadata and ELF GLIBC requirements.
type StagedAppImage struct {
	SourcePath        string
	SourceName        string
	StageDir          string
	PackageName       string
	CommandName       string
	Version           string
	DisplayName       string
	Description       string
	MaxGlibc          string
	BundledGlibc      string
	DesktopMeta       DesktopMetadata
	DesktopSourcePath string
	HasDesktop        bool
}

// DetectFileKind reports whether path points to an AppImage (true) or a .deb / other file (false).
// It inspects file headers first and falls back to filename extension checks for clearer diagnostics.
func DetectFileKind(filePath string) (bool, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return false, fmt.Errorf("open package file %s: %w", filePath, err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return false, fmt.Errorf("stat package file %s: %w", filePath, err)
	}
	if info.IsDir() {
		return false, fmt.Errorf("%s is a directory", filePath)
	}

	var hdr [16]byte
	n, _ := io.ReadFull(f, hdr[:])
	isAppImageExt := strings.HasSuffix(strings.ToLower(filePath), ".appimage")

	if n >= len(arMagic) && string(hdr[:len(arMagic)]) == arMagic {
		return false, nil
	}
	if n >= 11 && string(hdr[:4]) == elfMagic {
		aiTag := string(hdr[8:11])
		switch aiTag {
		case appImageType1Header:
			return false, fmt.Errorf("%s is an AppImage Type 1 (ISO9660) image; only Type 2 (SquashFS) AppImages are supported", filePath)
		case appImageType2Header:
			return true, nil
		}
		if isAppImageExt {
			if _, sqErr := FindSquashFSOffset(f, info.Size()); sqErr == nil {
				return true, nil
			} else {
				return false, fmt.Errorf("%s does not contain a valid Type 2 AppImage SquashFS payload: %w", filePath, sqErr)
			}
		}
		return false, nil
	}

	if isAppImageExt {
		return false, fmt.Errorf("%s is not a valid Type 2 AppImage ELF executable", filePath)
	}
	return false, nil
}

// FindSquashFSOffset validates that the AppImage ELF targets x86_64/amd64 and locates
// the appended SquashFS v4 superblock offset.
func FindSquashFSOffset(r io.ReaderAt, fileSize int64) (int64, error) {
	var ehdr [64]byte
	if _, err := r.ReadAt(ehdr[:], 0); err != nil {
		return 0, fmt.Errorf("read ELF header: %w", err)
	}
	if string(ehdr[:4]) != elfMagic {
		return 0, fmt.Errorf("missing ELF magic")
	}

	ef, err := elf.NewFile(r)
	if err != nil {
		return 0, fmt.Errorf("parse ELF header: %w", err)
	}
	if ef.Machine != elf.EM_X86_64 {
		return 0, fmt.Errorf("unsupported AppImage architecture %s (only x86_64/amd64 is supported)", ef.Machine)
	}
	if ef.Class != elf.ELFCLASS64 || ef.ByteOrder != binary.LittleEndian {
		return 0, fmt.Errorf("unsupported AppImage ELF class/endianness (%s, %s)", ef.Class, ef.ByteOrder)
	}

	// Standard AppImage Type 2 places SquashFS immediately after the ELF section header table.
	shoff := binary.LittleEndian.Uint64(ehdr[40:48])
	shentsize := uint64(binary.LittleEndian.Uint16(ehdr[58:60]))
	shnum := uint64(binary.LittleEndian.Uint16(ehdr[60:62]))
	if shoff > 0 && shentsize > 0 && shnum > 0 {
		candidate := shoff + shnum*shentsize
		if candidate < uint64(fileSize) && isValidSquashFSSuperblock(r, int64(candidate), fileSize) {
			return int64(candidate), nil
		}
	}

	// Fallback for stripped or padded runtimes: scan forward from the end of ELF PT_LOAD segments.
	var startScan int64 = 64
	for _, prog := range ef.Progs {
		end := int64(prog.Off + prog.Filesz)
		if end > startScan {
			startScan = end
		}
	}
	if startScan >= fileSize {
		return 0, fmt.Errorf("AppImage ELF reaches EOF without SquashFS payload")
	}

	limit := startScan + fallbackScanWindow
	if limit > fileSize-squashFSSuperSize {
		limit = fileSize - squashFSSuperSize
	}
	const chunkSize = 64 * 1024
	buf := make([]byte, chunkSize+squashFSSuperSize)
	for pos := startScan; pos <= limit; pos += chunkSize {
		toRead := len(buf)
		if pos+int64(toRead) > fileSize {
			toRead = int(fileSize - pos)
		}
		if toRead < squashFSSuperSize {
			break
		}
		n, rErr := r.ReadAt(buf[:toRead], pos)
		if rErr != nil && !errors.Is(rErr, io.EOF) {
			break
		}
		for i := 0; i <= n-squashFSSuperSize; i++ {
			if string(buf[i:i+4]) == squashFSMagic && validateSuperblockBytes(buf[i:i+squashFSSuperSize], pos+int64(i), fileSize) {
				return pos + int64(i), nil
			}
		}
	}

	return 0, fmt.Errorf("SquashFS v4 superblock not found in AppImage")
}

func isValidSquashFSSuperblock(r io.ReaderAt, offset, fileSize int64) bool {
	if offset < 0 || offset+squashFSSuperSize > fileSize {
		return false
	}
	var sb [squashFSSuperSize]byte
	if _, err := r.ReadAt(sb[:], offset); err != nil {
		return false
	}
	return validateSuperblockBytes(sb[:], offset, fileSize)
}

func validateSuperblockBytes(sb []byte, offset, fileSize int64) bool {
	if len(sb) < squashFSSuperSize || string(sb[:4]) != squashFSMagic {
		return false
	}
	blockSize := binary.LittleEndian.Uint32(sb[12:16])
	sMajor := binary.LittleEndian.Uint16(sb[28:30])
	sMinor := binary.LittleEndian.Uint16(sb[30:32])
	bytesUsed := binary.LittleEndian.Uint64(sb[40:48])
	if sMajor != 4 || sMinor != 0 {
		return false
	}
	if blockSize < 4096 || blockSize > 1048576 || (blockSize&(blockSize-1)) != 0 {
		return false
	}
	if bytesUsed == 0 || uint64(offset)+bytesUsed > uint64(fileSize)+4096 {
		return false
	}
	return true
}

// ValidatePackageName verifies that name conforms to Debian package naming rules.
func ValidatePackageName(name string) error {
	if !validDebPkgNameRe.MatchString(name) {
		return fmt.Errorf("invalid package name %q: must match ^[a-z0-9][a-z0-9+.-]+$", name)
	}
	return nil
}

// ExtractToStaging unpacks a Type 2 AppImage's SquashFS payload into a fresh staging directory
// under stagingParentDir, infers metadata, and scans internal ELFs for GLIBC requirements.
// On error, any created staging directory is removed before returning.
func ExtractToStaging(appImagePath, stagingParentDir, nameOverride string) (*StagedAppImage, error) {
	if nameOverride != "" {
		if err := ValidatePackageName(nameOverride); err != nil {
			return nil, err
		}
	}

	f, err := os.Open(appImagePath)
	if err != nil {
		return nil, fmt.Errorf("open AppImage %s: %w", appImagePath, err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat AppImage %s: %w", appImagePath, err)
	}

	sqOffset, err := FindSquashFSOffset(f, fi.Size())
	if err != nil {
		return nil, fmt.Errorf("inspect AppImage %s: %w", appImagePath, err)
	}

	rdr, err := squashfs.NewReaderAtOffset(f, sqOffset)
	if err != nil {
		return nil, fmt.Errorf("open SquashFS payload in %s (offset %d): %w", appImagePath, sqOffset, err)
	}

	if err := os.MkdirAll(stagingParentDir, 0o755); err != nil {
		return nil, fmt.Errorf("create staging dir %s: %w", stagingParentDir, err)
	}
	stageDir, err := os.MkdirTemp(stagingParentDir, "appimage-stage-*")
	if err != nil {
		return nil, fmt.Errorf("create temp staging dir: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(stageDir)
		}
	}()

	if err := extractSquashFS(rdr.FS, stageDir); err != nil {
		return nil, fmt.Errorf("extract AppImage %s: %w", appImagePath, err)
	}

	if err := ensureAppRunExecutable(stageDir); err != nil {
		return nil, fmt.Errorf("invalid AppImage %s: %w", appImagePath, err)
	}

	deskMeta, hasDesktop, err := FindDesktopMetadata(stageDir)
	if err != nil {
		return nil, fmt.Errorf("inspect desktop metadata in %s: %w", appImagePath, err)
	}

	pkgName, version, displayName, desc := inferMetadata(appImagePath, nameOverride, deskMeta, hasDesktop, f)

	maxGlibc, bundledGlibc, err := ScanDirGlibc(stageDir)
	if err != nil {
		return nil, fmt.Errorf("scan ELF GLIBC in %s: %w", appImagePath, err)
	}

	cleanup = false
	return &StagedAppImage{
		SourcePath:        appImagePath,
		SourceName:        filepath.Base(appImagePath),
		StageDir:          stageDir,
		PackageName:       pkgName,
		CommandName:       pkgName,
		Version:           version,
		DisplayName:       displayName,
		Description:       desc,
		MaxGlibc:          maxGlibc,
		BundledGlibc:      bundledGlibc,
		DesktopMeta:       deskMeta,
		DesktopSourcePath: deskMeta.RelPath,
		HasDesktop:        hasDesktop,
	}, nil
}

func extractSquashFS(root squashfs.FS, dstDir string) error {
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return err
	}
	return extractSquashFSDir(root, ".", dstDir)
}

func extractSquashFSDir(fsys squashfs.FS, relDir, dstRoot string) error {
	entries, err := fsys.ReadDir(relDir)
	if err != nil {
		return fmt.Errorf("readdir %s: %w", relDir, err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
			return fmt.Errorf("unsafe squashfs entry name %q in %s", name, relDir)
		}

		childRel := name
		if relDir != "." && relDir != "" {
			childRel = relDir + "/" + name
		}
		cleanRel := path.Clean("/" + childRel)
		cleanRel = strings.TrimPrefix(cleanRel, "/")
		if cleanRel == "" || cleanRel == ".." || strings.HasPrefix(cleanRel, "../") {
			return fmt.Errorf("unsafe squashfs path traversal %q", childRel)
		}

		sqFile, err := fsys.OpenFile(childRel)
		if err != nil {
			return fmt.Errorf("open squashfs entry %s: %w", childRel, err)
		}

		dstPath := filepath.Join(dstRoot, filepath.FromSlash(cleanRel))
		if !isWithinDir(dstRoot, dstPath) {
			_ = sqFile.Close()
			return fmt.Errorf("squashfs path escapes destination: %s", childRel)
		}

		switch {
		case sqFile.IsDir():
			mode := sqFile.Mode().Perm()
			if mode == 0 {
				mode = 0o755
			}
			// Ensure user-writable+searchable directory in rootless environments.
			if err := os.MkdirAll(dstPath, mode|0o700); err != nil {
				_ = sqFile.Close()
				return fmt.Errorf("mkdir %s: %w", dstPath, err)
			}
			subFS, err := sqFile.FS()
			_ = sqFile.Close()
			if err != nil {
				return fmt.Errorf("subfs %s: %w", childRel, err)
			}
			if err := extractSquashFSDir(subFS, ".", dstPath); err != nil {
				return err
			}

		case sqFile.IsSymlink():
			linkTarget := sqFile.SymlinkPath()
			_ = sqFile.Close()
			if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
				return err
			}
			_ = os.RemoveAll(dstPath)
			if err := os.Symlink(linkTarget, dstPath); err != nil {
				return fmt.Errorf("symlink %s -> %s: %w", dstPath, linkTarget, err)
			}

		case sqFile.IsRegular():
			if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
				_ = sqFile.Close()
				return err
			}
			_ = os.RemoveAll(dstPath)
			mode := sqFile.Mode().Perm()
			if mode == 0 {
				mode = 0o644
			}
			out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode|0o200)
			if err != nil {
				_ = sqFile.Close()
				return fmt.Errorf("create %s: %w", dstPath, err)
			}
			var cpErr error
			if sqFile.Low.Inode.Size() > 0 {
				_, cpErr = io.Copy(out, sqFile)
			}
			closeOutErr := out.Close()
			_ = sqFile.Close()
			if cpErr != nil {
				return fmt.Errorf("write %s: %w", dstPath, cpErr)
			}
			if closeOutErr != nil {
				return fmt.Errorf("close %s: %w", dstPath, closeOutErr)
			}

		default:
			// Skip FIFOs, sockets, and device nodes in rootless mode.
			_ = sqFile.Close()
		}
	}
	return nil
}

func ensureAppRunExecutable(stageDir string) error {
	appRun := filepath.Join(stageDir, "AppRun")
	info, err := os.Lstat(appRun)
	if err != nil {
		return fmt.Errorf("AppRun not found in AppImage root: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		resolved, ok := resolveInDir(stageDir, "AppRun", 16)
		if !ok {
			return fmt.Errorf("AppRun symlink escapes or cannot be resolved inside AppDir")
		}
		targetInfo, statErr := os.Stat(resolved)
		if statErr != nil || targetInfo.IsDir() {
			return fmt.Errorf("AppRun symlink target is missing or a directory")
		}
		return os.Chmod(resolved, targetInfo.Mode().Perm()|0o755)
	}
	if info.IsDir() {
		return fmt.Errorf("AppRun is a directory, expected executable file")
	}
	return os.Chmod(appRun, info.Mode().Perm()|0o755)
}

func inferMetadata(appImagePath, nameOverride string, desk DesktopMetadata, hasDesktop bool, f *os.File) (pkgName, version, displayName, desc string) {
	if nameOverride != "" {
		pkgName = nameOverride
	} else {
		var candidates []string
		if hasDesktop {
			if stem := desktopStemCandidate(desk.RelPath); stem != "" {
				candidates = append(candidates, stem)
			}
			if desk.XAppImageName != "" {
				candidates = append(candidates, desk.XAppImageName)
			}
			if desk.Name != "" {
				candidates = append(candidates, desk.Name)
			}
		}
		baseStem, _ := parseAppImageFilename(filepath.Base(appImagePath))
		if baseStem != "" {
			candidates = append(candidates, baseStem)
		}
		for _, c := range candidates {
			if norm := normalizePackageName(c); ValidatePackageName(norm) == nil {
				pkgName = norm
				break
			}
		}
		if pkgName == "" {
			pkgName = "appimage-app"
		}
	}

	_, fnVer := parseAppImageFilename(filepath.Base(appImagePath))
	rawVer := ""
	if hasDesktop && desk.XAppImageVersion != "" {
		rawVer = desk.XAppImageVersion
	} else if fnVer != "" {
		rawVer = fnVer
	}
	version = normalizeDebianVersion(rawVer, f)

	if hasDesktop && desk.Name != "" {
		displayName = desk.Name
	} else {
		displayName = pkgName
	}

	if hasDesktop && desk.Comment != "" {
		desc = desk.Comment
	} else if hasDesktop && desk.Name != "" {
		desc = desk.Name + " (AppImage)"
	} else {
		desc = "AppImage application (" + filepath.Base(appImagePath) + ")"
	}
	return pkgName, version, displayName, desc
}

func desktopStemCandidate(relPath string) string {
	base := filepath.Base(relPath)
	stem := strings.TrimSuffix(base, ".desktop")
	parts := strings.Split(stem, ".")
	// Handle reverse-DNS IDs such as md.obsidian.Obsidian or org.chromium.Chromium.
	if len(parts) >= 3 {
		last := parts[len(parts)-1]
		if norm := normalizePackageName(last); ValidatePackageName(norm) == nil {
			return norm
		}
	}
	return stem
}

func parseAppImageFilename(base string) (nameStem, ver string) {
	trimmed := base
	for _, ext := range []string{".AppImage", ".appimage"} {
		if strings.HasSuffix(trimmed, ext) {
			trimmed = strings.TrimSuffix(trimmed, ext)
			break
		}
	}
	if idx := strings.LastIndexAny(base, "."); idx > 0 && strings.EqualFold(base[idx:], ".appimage") {
		trimmed = base[:idx]
	}

	// Iteratively strip trailing architecture/platform tokens (e.g. -x86_64, _amd64, -linux).
	archTokens := map[string]bool{
		"x86_64": true,
		"x86-64": true,
		"amd64":  true,
		"x64":    true,
		"linux":  true,
	}
	for {
		stripped := false
		for tok := range archTokens {
			for _, sep := range []string{"-", "_", "."} {
				suffix := sep + tok
				if len(trimmed) > len(suffix) && strings.EqualFold(trimmed[len(trimmed)-len(suffix):], suffix) {
					trimmed = trimmed[:len(trimmed)-len(suffix)]
					stripped = true
					break
				}
			}
			if stripped {
				break
			}
		}
		if !stripped {
			break
		}
	}

	if m := filenameVersionRe.FindStringSubmatchIndex(trimmed); m != nil {
		ver = trimmed[m[2]:m[3]]
		nameStem = strings.TrimRight(trimmed[:m[0]], "-_.")
		if nameStem == "" {
			nameStem = trimmed
		}
		return nameStem, ver
	}
	return trimmed, ""
}

func normalizePackageName(raw string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			prevDash = false
		case r == '+' || r == '.' || r == '-':
			if b.Len() > 0 && !prevDash {
				b.WriteRune(r)
				prevDash = r == '-'
			}
		case unicode.IsSpace(r) || r == '_':
			if b.Len() > 0 && !prevDash {
				b.WriteByte('-')
				prevDash = true
			}
		}
	}
	out := strings.Trim(b.String(), "-+.")
	if len(out) < 2 {
		return ""
	}
	if out[0] < '0' || (out[0] > '9' && (out[0] < 'a' || out[0] > 'z')) {
		return ""
	}
	return out
}

func normalizeDebianVersion(raw string, f *os.File) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")
	var b strings.Builder
	for _, r := range s {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '.' || r == '+' || r == '~' || r == '-' || r == ':' {
			b.WriteRune(r)
		}
	}
	cleaned := strings.Trim(b.String(), ".-+~:")
	if cleaned != "" {
		if cleaned[0] < '0' || cleaned[0] > '9' {
			cleaned = "0~" + cleaned
		}
		return cleaned
	}
	return "0.0.0+appimage." + shortFileHash(f)
}

func shortFileHash(f *os.File) string {
	if f == nil {
		return "00000000"
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "00000000"
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "00000000"
	}
	return hex.EncodeToString(h.Sum(nil))[:8]
}

// ScanDirGlibc walks an extracted AppDir on disk without following symlinks and
// returns (effectiveRequiredGLIBC, bundledProvidedGLIBC, error).
func ScanDirGlibc(appDir string) (string, string, error) {
	var maxReq string
	var bundledProvided string
	var appRunReq string
	var hdr [4]byte

	err := filepath.WalkDir(appDir, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() < 64 {
			return nil
		}

		f, err := os.Open(p)
		if err != nil {
			return nil
		}
		n, rErr := io.ReadFull(f, hdr[:])
		if rErr != nil || n < 4 || string(hdr[:]) != elfMagic {
			_ = f.Close()
			return nil
		}

		var elfInfo deb.ELFInfo
		var isELF bool
		var inspectErr error
		if d.Name() == "libc.so.6" {
			elfInfo, isELF, inspectErr = deb.InspectLibcELF(f)
		} else {
			elfInfo, isELF, inspectErr = deb.InspectELF(f)
		}
		_ = f.Close()
		if inspectErr != nil || !isELF {
			return nil
		}

		if elfInfo.RequiredGLIBC != "" && deb.CompareGlibcTags(elfInfo.RequiredGLIBC, maxReq) > 0 {
			maxReq = elfInfo.RequiredGLIBC
		}
		if elfInfo.ProvidedGLIBC != "" && deb.CompareGlibcTags(elfInfo.ProvidedGLIBC, bundledProvided) > 0 {
			bundledProvided = elfInfo.ProvidedGLIBC
		}
		if p == filepath.Join(appDir, "AppRun") && elfInfo.RequiredGLIBC != "" {
			appRunReq = elfInfo.RequiredGLIBC
		}
		return nil
	})
	if err != nil {
		return "", "", err
	}

	// If the AppImage bundles its own libc.so.6 that satisfies internal ELFs,
	// only AppRun's host linker requirement constrains the target environment.
	effectiveReq := maxReq
	if bundledProvided != "" && deb.CompareGlibcTags(bundledProvided, maxReq) >= 0 {
		effectiveReq = appRunReq
	}
	return effectiveReq, bundledProvided, nil
}

// BuildWrapperScript generates the /usr/bin/<cmd> POSIX wrapper script that executes AppRun
// inside UserNS and Prefix backends without setting APPIMAGE.
func BuildWrapperScript(pkgName string) []byte {
	appDirGuest := AppImagesRootRel + "/" + pkgName
	script := fmt.Sprintf(`#!/bin/sh
if [ -e "%s/AppRun" ]; then
  APPDIR="%s"
else
  SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
  APPDIR="$SCRIPT_DIR/../..%s"
fi
export APPDIR
export ARGV0="${ARGV0:-$0}"
export OWD="${OWD:-$PWD}"
exec "$APPDIR/AppRun" "$@"
`, appDirGuest, appDirGuest, appDirGuest)
	return []byte(script)
}

// BuildControlArchive synthesizes a Debian control stanza for an installed AppImage
// so it integrates cleanly with db/status, list, info, files, remove, and purge.
func BuildControlArchive(staged *StagedAppImage) (deb.ControlArchive, error) {
	appDirGuest := AppImagesRootRel + "/" + staged.PackageName
	st := deb.Stanza{
		Fields: map[string]string{
			"package":                  staged.PackageName,
			"version":                  staged.Version,
			"architecture":             "amd64",
			"section":                  "appimage",
			"maintainer":               "AppImage (managed by apt-local)",
			"description":              staged.Description,
			"x-aptlocal-format":        FormatAppImage,
			"x-aptlocal-source-file":   staged.SourceName,
			"x-aptlocal-appdir":        appDirGuest,
			"x-aptlocal-command":       staged.CommandName,
		},
		Order: []string{
			"package",
			"version",
			"architecture",
			"section",
			"maintainer",
			"description",
			"x-aptlocal-format",
			"x-aptlocal-source-file",
			"x-aptlocal-appdir",
			"x-aptlocal-command",
		},
	}
	meta, err := deb.MetaFromStanza(st)
	if err != nil {
		return deb.ControlArchive{}, err
	}
	return deb.ControlArchive{Meta: meta}, nil
}

// IsAppImageMeta reports whether meta represents an apt-local-managed AppImage package.
func IsAppImageMeta(meta deb.PackageMeta) bool {
	return strings.EqualFold(meta.Raw.Get(ControlFieldFormat), FormatAppImage)
}

// CollectTrackedPaths gathers all file and directory paths belonging to an installed AppImage
// inside rootfsDir (under appDirRel plus extraPaths), returning a sorted deduplicated dpkg-style list.
func CollectTrackedPaths(rootfsDir, appDirRel string, extraPaths []string) ([]string, error) {
	seen := make(map[string]bool)
	add := func(p string) {
		p = path.Clean("/" + strings.TrimPrefix(filepath.ToSlash(p), "/"))
		if p != "/" && p != "" {
			seen[p] = true
		}
	}

	appDirHost := filepath.Join(rootfsDir, filepath.FromSlash(strings.TrimPrefix(appDirRel, "/")))
	err := filepath.WalkDir(appDirHost, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(rootfsDir, p)
		if err != nil {
			return err
		}
		if rel != "." {
			add("/" + filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	for _, ep := range extraPaths {
		add(ep)
	}

	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out, nil
}

func isWithinDir(root, target string) bool {
	rel, err := filepath.Rel(filepath.Clean(root), filepath.Clean(target))
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func resolveInDir(root, relPath string, maxHops int) (string, bool) {
	absRoot := filepath.Clean(root)
	curRel := filepath.ToSlash(filepath.Clean(relPath))
	for hop := 0; hop < maxHops; hop++ {
		if strings.HasPrefix(curRel, "/") || curRel == ".." || strings.HasPrefix(curRel, "../") {
			return "", false
		}
		candidate := filepath.Join(absRoot, filepath.FromSlash(curRel))
		if !isWithinDir(absRoot, candidate) {
			return "", false
		}
		info, err := os.Lstat(candidate)
		if err != nil {
			return "", false
		}
		if info.Mode()&os.ModeSymlink == 0 {
			return candidate, true
		}
		target, err := os.Readlink(candidate)
		if err != nil {
			return "", false
		}
		if filepath.IsAbs(target) || strings.HasPrefix(target, "/") {
			curRel = strings.TrimPrefix(filepath.ToSlash(target), "/")
		} else {
			curRel = path.Clean(path.Join(path.Dir(curRel), filepath.ToSlash(target)))
		}
	}
	return "", false
}
