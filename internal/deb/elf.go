package deb

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

var glibcBannerRe = regexp.MustCompile(`GNU C Library [^\x00\n]{0,200}release version (\d+\.\d+(?:\.\d+)?)`)

// ELFInfo captures dynamic linking and GLIBC symbol-version requirements for an ELF binary/library.
type ELFInfo struct {
	Interpreter      string
	Needed           []string
	RequiredGLIBC    string
	ProvidedGLIBC    string
	AllRequiredGlibc []string
}

// InspectELF inspects ELF metadata from an io.ReaderAt (e.g. file or bytes.Reader).
// Returns (info, true, nil) for ELF files, or (zero, false, nil) if data is not an ELF file.
func InspectELF(r io.ReaderAt) (ELFInfo, bool, error) {
	return inspectELF(r, false)
}

// InspectLibcELF inspects ELF metadata for a libc.so.6 image, combining SHT_GNU_VERDEF
// symbol versions with the embedded GNU C Library release banner.
func InspectLibcELF(r io.ReaderAt) (ELFInfo, bool, error) {
	return inspectELF(r, true)
}

func inspectELF(r io.ReaderAt, checkBanner bool) (ELFInfo, bool, error) {
	var magic [4]byte
	if _, err := r.ReadAt(magic[:], 0); err != nil {
		return ELFInfo{}, false, nil
	}
	if string(magic[:]) != elf.ELFMAG {
		return ELFInfo{}, false, nil
	}

	f, err := elf.NewFile(r)
	if err != nil {
		return ELFInfo{}, false, fmt.Errorf("parse elf: %w", err)
	}
	defer f.Close()

	var info ELFInfo
	for _, prog := range f.Progs {
		if prog.Type == elf.PT_INTERP {
			buf := make([]byte, prog.Filesz)
			if _, err := prog.ReadAt(buf, 0); err == nil {
				info.Interpreter = strings.TrimRight(string(buf), "\x00")
			}
			break
		}
	}

	if libs, err := f.ImportedLibraries(); err == nil {
		info.Needed = libs
	}

	if dynstr, err := readSectionByName(f, ".dynstr"); err == nil {
		if verneed, err := readSectionByType(f, elf.SHT_GNU_VERNEED); err == nil && len(verneed) > 0 {
			reqs := parseVerneed(f.ByteOrder, verneed, dynstr)
			for _, r := range reqs {
				if strings.HasPrefix(r, "GLIBC_") {
					info.AllRequiredGlibc = append(info.AllRequiredGlibc, r)
					if isNumericGlibcTag(r) && CompareGlibcTags(r, info.RequiredGLIBC) > 0 {
						info.RequiredGLIBC = r
					}
				}
			}
		}

		if verdef, err := readSectionByType(f, elf.SHT_GNU_VERDEF); err == nil && len(verdef) > 0 {
			defs := parseVerdef(f.ByteOrder, verdef, dynstr)
			for _, d := range defs {
				if isNumericGlibcTag(d) && CompareGlibcTags(d, info.ProvidedGLIBC) > 0 {
					info.ProvidedGLIBC = d
				}
			}
		}
	}

	if checkBanner {
		if bannerTag := readLibcBannerTag(f); bannerTag != "" && CompareGlibcTags(bannerTag, info.ProvidedGLIBC) > 0 {
			info.ProvidedGLIBC = bannerTag
		}
	}

	return info, true, nil
}

// InspectHostGlibc probes the host's amd64 glibc shared libraries to find the highest GLIBC_* version available.
func InspectHostGlibc() (string, string, error) {
	return InspectGlibcInRoot("/")
}

// InspectGlibcInRoot probes a rootfs (or "/" for host) for amd64 glibc shared libraries
// and returns the primary libc.so.6 path (if found) and the highest GLIBC_* version available.
func InspectGlibcInRoot(rootfs string) (string, string, error) {
	if rootfs == "" {
		rootfs = "/"
	}
	libDirs := []string{
		"lib/x86_64-linux-gnu",
		"usr/lib/x86_64-linux-gnu",
		"lib64",
		"usr/lib64",
	}
	libNames := []string{
		"libc.so.6",
		"libpthread.so.0",
		"libm.so.6",
		"librt.so.1",
		"libdl.so.2",
		"libresolv.so.2",
		"ld-linux-x86-64.so.2",
	}

	var seen []os.FileInfo
	isSeen := func(fi os.FileInfo) bool {
		for _, prev := range seen {
			if os.SameFile(prev, fi) {
				return true
			}
		}
		seen = append(seen, fi)
		return false
	}

	var libcPath string
	var bestPath string
	var bestVersion string

	for _, dir := range libDirs {
		for _, name := range libNames {
			relPath := dir + "/" + name
			resolvedPath, f, err := openInRoot(rootfs, relPath)
			if err != nil {
				continue
			}
			fi, statErr := f.Stat()
			if statErr == nil && isSeen(fi) {
				_ = f.Close()
				continue
			}
			isLibc := name == "libc.so.6"
			info, isELF, parseErr := inspectELF(f, isLibc)
			_ = f.Close()
			if parseErr != nil || !isELF {
				continue
			}
			if isLibc && libcPath == "" {
				libcPath = resolvedPath
			}
			if info.ProvidedGLIBC != "" && CompareGlibcTags(info.ProvidedGLIBC, bestVersion) > 0 {
				bestVersion = info.ProvidedGLIBC
				bestPath = resolvedPath
			}
		}
	}

	if bestVersion == "" {
		return "", "", os.ErrNotExist
	}
	if libcPath != "" {
		return libcPath, bestVersion, nil
	}
	return bestPath, bestVersion, nil
}

func openInRoot(rootfs, relPath string) (string, *os.File, error) {
	if rootfs == "/" {
		p := filepath.Join("/", filepath.FromSlash(relPath))
		f, err := os.Open(p)
		return p, f, err
	}

	rootfs = filepath.Clean(rootfs)
	cur := rootfs
	parts := strings.Split(strings.Trim(relPath, "/"), "/")
	for hop := 0; hop < 16; hop++ {
		escaped := false
		for i, part := range parts {
			if part == "" || part == "." {
				continue
			}
			next := filepath.Join(cur, part)
			fi, err := os.Lstat(next)
			if err != nil {
				return "", nil, err
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				target, err := os.Readlink(next)
				if err != nil {
					return "", nil, err
				}
				rem := parts[i+1:]
				if filepath.IsAbs(target) || strings.HasPrefix(target, "/") {
					cur = rootfs
					targetParts := strings.Split(strings.Trim(filepath.ToSlash(target), "/"), "/")
					parts = append(targetParts, rem...)
				} else {
					resolved := filepath.Clean(filepath.Join(cur, target))
					rel, relErr := filepath.Rel(rootfs, resolved)
					if relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
						return "", nil, os.ErrPermission
					}
					cur = rootfs
					var relParts []string
					if rel != "." {
						relParts = strings.Split(filepath.ToSlash(rel), "/")
					}
					parts = append(relParts, rem...)
				}
				escaped = true
				break
			}
			cur = next
		}
		if !escaped {
			f, err := os.Open(cur)
			return cur, f, err
		}
	}
	return "", nil, os.ErrInvalid
}

func readLibcBannerTag(f *elf.File) string {
	for _, sec := range f.Sections {
		if sec.Name != ".rodata" && !strings.HasPrefix(sec.Name, ".rodata.") {
			continue
		}
		data, err := sec.Data()
		if err != nil {
			continue
		}
		if m := glibcBannerRe.FindSubmatch(data); len(m) == 2 {
			tag := "GLIBC_" + string(m[1])
			if isNumericGlibcTag(tag) {
				return tag
			}
		}
	}
	return ""
}

func isNumericGlibcTag(tag string) bool {
	if !strings.HasPrefix(tag, "GLIBC_") {
		return false
	}
	s := strings.TrimPrefix(tag, "GLIBC_")
	if s == "" {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if part == "" {
			return false
		}
		for i := 0; i < len(part); i++ {
			if part[i] < '0' || part[i] > '9' {
				return false
			}
		}
	}
	return true
}

// CompareGlibcTags compares two GLIBC version tags (e.g., "GLIBC_2.34" vs "GLIBC_2.2.5").
func CompareGlibcTags(a, b string) int {
	if a == b {
		return 0
	}
	if a == "" {
		return -1
	}
	if b == "" {
		return 1
	}
	pa := parseGlibcVersionParts(a)
	pb := parseGlibcVersionParts(b)
	maxLen := len(pa)
	if len(pb) > maxLen {
		maxLen = len(pb)
	}
	for i := 0; i < maxLen; i++ {
		va, vb := 0, 0
		if i < len(pa) {
			va = pa[i]
		}
		if i < len(pb) {
			vb = pb[i]
		}
		if va < vb {
			return -1
		}
		if va > vb {
			return 1
		}
	}
	return 0
}

func parseGlibcVersionParts(tag string) []int {
	s := strings.TrimPrefix(tag, "GLIBC_")
	if s == "PRIVATE" {
		return []int{999, 0}
	}
	fields := strings.Split(s, ".")
	parts := make([]int, 0, len(fields))
	for _, field := range fields {
		n, err := strconv.Atoi(field)
		if err != nil {
			parts = append(parts, 0)
		} else {
			parts = append(parts, n)
		}
	}
	return parts
}

func readSectionByName(f *elf.File, name string) ([]byte, error) {
	sec := f.Section(name)
	if sec == nil {
		return nil, os.ErrNotExist
	}
	return sec.Data()
}

func readSectionByType(f *elf.File, typ elf.SectionType) ([]byte, error) {
	sec := f.SectionByType(typ)
	if sec == nil {
		return nil, os.ErrNotExist
	}
	return sec.Data()
}

func readDynString(dynstr []byte, off uint32) string {
	idx := int(off)
	if idx < 0 || idx >= len(dynstr) {
		return ""
	}
	end := bytes.IndexByte(dynstr[idx:], 0)
	if end < 0 {
		return string(dynstr[idx:])
	}
	return string(dynstr[idx : idx+end])
}

func parseVerneed(bo binary.ByteOrder, data, dynstr []byte) []string {
	var out []string
	off := 0
	for off+16 <= len(data) {
		cnt := int(bo.Uint16(data[off+2 : off+4]))
		auxOff := off + int(bo.Uint32(data[off+8:off+12]))
		nextOff := int(bo.Uint32(data[off+12 : off+16]))

		for i := 0; i < cnt && auxOff+16 <= len(data); i++ {
			nameOff := bo.Uint32(data[auxOff+8 : auxOff+12])
			if name := readDynString(dynstr, nameOff); name != "" {
				out = append(out, name)
			}
			vnaNext := int(bo.Uint32(data[auxOff+12 : auxOff+16]))
			if vnaNext <= 0 {
				break
			}
			auxOff += vnaNext
		}

		if nextOff <= 0 {
			break
		}
		off += nextOff
	}
	return out
}

func parseVerdef(bo binary.ByteOrder, data, dynstr []byte) []string {
	var out []string
	off := 0
	for off+20 <= len(data) {
		flags := bo.Uint16(data[off+2 : off+4])
		cnt := int(bo.Uint16(data[off+6 : off+8]))
		auxOff := off + int(bo.Uint32(data[off+12:off+16]))
		nextOff := int(bo.Uint32(data[off+16 : off+20]))

		// Skip VER_FLG_BASE (1), which holds the SONAME (e.g. libc.so.6).
		if flags&1 == 0 && cnt > 0 && auxOff+8 <= len(data) {
			nameOff := bo.Uint32(data[auxOff : auxOff+4])
			if name := readDynString(dynstr, nameOff); name != "" {
				out = append(out, name)
			}
		}

		if nextOff <= 0 {
			break
		}
		off += nextOff
	}
	return out
}
