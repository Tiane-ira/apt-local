package deb

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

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

	dynstr, err := readSectionByName(f, ".dynstr")
	if err != nil {
		return info, true, nil
	}

	if verneed, err := readSectionByType(f, elf.SHT_GNU_VERNEED); err == nil && len(verneed) > 0 {
		reqs := parseVerneed(f.ByteOrder, verneed, dynstr)
		for _, r := range reqs {
			if strings.HasPrefix(r, "GLIBC_") {
				info.AllRequiredGlibc = append(info.AllRequiredGlibc, r)
				if CompareGlibcTags(r, info.RequiredGLIBC) > 0 {
					info.RequiredGLIBC = r
				}
			}
		}
	}

	if verdef, err := readSectionByType(f, elf.SHT_GNU_VERDEF); err == nil && len(verdef) > 0 {
		defs := parseVerdef(f.ByteOrder, verdef, dynstr)
		for _, d := range defs {
			if strings.HasPrefix(d, "GLIBC_") && d != "GLIBC_PRIVATE" && CompareGlibcTags(d, info.ProvidedGLIBC) > 0 {
				info.ProvidedGLIBC = d
			}
		}
	}

	return info, true, nil
}

// InspectHostGlibc probes the host's amd64 libc.so.6 to find the highest GLIBC_* version provided.
func InspectHostGlibc() (string, string, error) {
	return InspectGlibcInRoot("/")
}

// InspectGlibcInRoot probes a rootfs (or "/" for host) for amd64 libc.so.6 and returns
// its path and the highest GLIBC_* version provided.
func InspectGlibcInRoot(rootfs string) (string, string, error) {
	if rootfs == "" {
		rootfs = "/"
	}
	candidates := []string{
		filepath.Join(rootfs, "lib", "x86_64-linux-gnu", "libc.so.6"),
		filepath.Join(rootfs, "usr", "lib", "x86_64-linux-gnu", "libc.so.6"),
		filepath.Join(rootfs, "lib64", "libc.so.6"),
	}
	for _, path := range candidates {
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		info, isELF, parseErr := InspectELF(f)
		_ = f.Close()
		if parseErr != nil || !isELF {
			continue
		}
		if info.ProvidedGLIBC != "" {
			return path, info.ProvidedGLIBC, nil
		}
	}
	return "", "", os.ErrNotExist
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
