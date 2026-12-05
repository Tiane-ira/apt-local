package deb

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// buildTestELF builds a minimal valid 64-bit little-endian ELF shared object with optional
// .dynstr, SHT_GNU_VERDEF, SHT_GNU_VERNEED, and .rodata sections.
func buildTestELF(t *testing.T, verdefs []string, verneeds []string, rodata []byte) []byte {
	t.Helper()

	var dynstr bytes.Buffer
	dynstr.WriteByte(0)
	addStr := func(s string) uint32 {
		off := uint32(dynstr.Len())
		dynstr.WriteString(s)
		dynstr.WriteByte(0)
		return off
	}

	var verdefBuf bytes.Buffer
	if len(verdefs) > 0 {
		for i, tag := range verdefs {
			nameOff := addStr(tag)
			nextOff := uint32(0)
			if i+1 < len(verdefs) {
				nextOff = 28 // 20-byte Verdef + 8-byte Verdaux
			}
			_ = binary.Write(&verdefBuf, binary.LittleEndian, uint16(1))       // vd_version
			_ = binary.Write(&verdefBuf, binary.LittleEndian, uint16(0))       // vd_flags
			_ = binary.Write(&verdefBuf, binary.LittleEndian, uint16(i+2))     // vd_ndx
			_ = binary.Write(&verdefBuf, binary.LittleEndian, uint16(1))       // vd_cnt
			_ = binary.Write(&verdefBuf, binary.LittleEndian, uint32(0))       // vd_hash
			_ = binary.Write(&verdefBuf, binary.LittleEndian, uint32(20))      // vd_aux
			_ = binary.Write(&verdefBuf, binary.LittleEndian, nextOff)         // vd_next
			_ = binary.Write(&verdefBuf, binary.LittleEndian, nameOff)         // vda_name
			_ = binary.Write(&verdefBuf, binary.LittleEndian, uint32(0))       // vda_next
		}
	}

	var verneedBuf bytes.Buffer
	if len(verneeds) > 0 {
		fileOff := addStr("libc.so.6")
		_ = binary.Write(&verneedBuf, binary.LittleEndian, uint16(1))              // vn_version
		_ = binary.Write(&verneedBuf, binary.LittleEndian, uint16(len(verneeds)))  // vn_cnt
		_ = binary.Write(&verneedBuf, binary.LittleEndian, fileOff)                // vn_file
		_ = binary.Write(&verneedBuf, binary.LittleEndian, uint32(16))             // vn_aux
		_ = binary.Write(&verneedBuf, binary.LittleEndian, uint32(0))              // vn_next
		for i, tag := range verneeds {
			nameOff := addStr(tag)
			vnaNext := uint32(0)
			if i+1 < len(verneeds) {
				vnaNext = 16
			}
			_ = binary.Write(&verneedBuf, binary.LittleEndian, uint32(0))   // vna_hash
			_ = binary.Write(&verneedBuf, binary.LittleEndian, uint16(0))   // vna_flags
			_ = binary.Write(&verneedBuf, binary.LittleEndian, uint16(i+2)) // vna_other
			_ = binary.Write(&verneedBuf, binary.LittleEndian, nameOff)     // vna_name
			_ = binary.Write(&verneedBuf, binary.LittleEndian, vnaNext)     // vna_next
		}
	}

	shstr := "\x00.shstrtab\x00.dynstr\x00.gnu.version_d\x00.gnu.version_r\x00.rodata\x00"
	const ehdrSize = 64
	const shdrSize = 64
	const shnum = 6

	var body bytes.Buffer
	shstrOff := ehdrSize + body.Len()
	body.WriteString(shstr)

	dynstrOff := ehdrSize + body.Len()
	body.Write(dynstr.Bytes())

	verdefOff := ehdrSize + body.Len()
	body.Write(verdefBuf.Bytes())

	verneedOff := ehdrSize + body.Len()
	body.Write(verneedBuf.Bytes())

	rodataOff := ehdrSize + body.Len()
	body.Write(rodata)

	shoff := ehdrSize + body.Len()

	var out bytes.Buffer
	// Elf64_Ehdr
	out.Write([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0})
	out.Write(make([]byte, 8))
	_ = binary.Write(&out, binary.LittleEndian, uint16(elf.ET_DYN))
	_ = binary.Write(&out, binary.LittleEndian, uint16(elf.EM_X86_64))
	_ = binary.Write(&out, binary.LittleEndian, uint32(1))
	_ = binary.Write(&out, binary.LittleEndian, uint64(0))
	_ = binary.Write(&out, binary.LittleEndian, uint64(0))
	_ = binary.Write(&out, binary.LittleEndian, uint64(shoff))
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	_ = binary.Write(&out, binary.LittleEndian, uint16(ehdrSize))
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))
	_ = binary.Write(&out, binary.LittleEndian, uint16(shdrSize))
	_ = binary.Write(&out, binary.LittleEndian, uint16(shnum))
	_ = binary.Write(&out, binary.LittleEndian, uint16(1))
	out.Write(body.Bytes())

	writeShdr := func(name, typ uint32, off, sz, link uint64) {
		_ = binary.Write(&out, binary.LittleEndian, name)
		_ = binary.Write(&out, binary.LittleEndian, typ)
		_ = binary.Write(&out, binary.LittleEndian, uint64(0))
		_ = binary.Write(&out, binary.LittleEndian, uint64(0))
		_ = binary.Write(&out, binary.LittleEndian, off)
		_ = binary.Write(&out, binary.LittleEndian, sz)
		_ = binary.Write(&out, binary.LittleEndian, uint32(link))
		_ = binary.Write(&out, binary.LittleEndian, uint32(0))
		_ = binary.Write(&out, binary.LittleEndian, uint64(1))
		_ = binary.Write(&out, binary.LittleEndian, uint64(0))
	}

	writeShdr(0, uint32(elf.SHT_NULL), 0, 0, 0)
	writeShdr(1, uint32(elf.SHT_STRTAB), uint64(shstrOff), uint64(len(shstr)), 0)
	writeShdr(11, uint32(elf.SHT_STRTAB), uint64(dynstrOff), uint64(dynstr.Len()), 0)
	if verdefBuf.Len() > 0 {
		writeShdr(19, uint32(elf.SHT_GNU_VERDEF), uint64(verdefOff), uint64(verdefBuf.Len()), 2)
	} else {
		writeShdr(19, uint32(elf.SHT_NULL), 0, 0, 0)
	}
	if verneedBuf.Len() > 0 {
		writeShdr(34, uint32(elf.SHT_GNU_VERNEED), uint64(verneedOff), uint64(verneedBuf.Len()), 2)
	} else {
		writeShdr(34, uint32(elf.SHT_NULL), 0, 0, 0)
	}
	if len(rodata) > 0 {
		writeShdr(49, uint32(elf.SHT_PROGBITS), uint64(rodataOff), uint64(len(rodata)), 0)
	} else {
		writeShdr(49, uint32(elf.SHT_NULL), 0, 0, 0)
	}

	return out.Bytes()
}

func TestInspectGlibcInRootAcrossSiblingLibsAndBanner(t *testing.T) {
	t.Run("picks higher GLIBC tag from libpthread.so.0", func(t *testing.T) {
		root := t.TempDir()
		libDir := filepath.Join(root, "lib", "x86_64-linux-gnu")
		if err := os.MkdirAll(libDir, 0o755); err != nil {
			t.Fatal(err)
		}
		libcPath := filepath.Join(libDir, "libc.so.6")
		if err := os.WriteFile(libcPath, buildTestELF(t, []string{"GLIBC_2.30"}, nil, nil), 0o644); err != nil {
			t.Fatal(err)
		}
		pthreadPath := filepath.Join(libDir, "libpthread.so.0")
		if err := os.WriteFile(pthreadPath, buildTestELF(t, []string{"GLIBC_2.30", "GLIBC_2.31"}, nil, nil), 0o644); err != nil {
			t.Fatal(err)
		}

		gotPath, gotVer, err := InspectGlibcInRoot(root)
		if err != nil {
			t.Fatalf("InspectGlibcInRoot: %v", err)
		}
		if gotPath != libcPath || gotVer != "GLIBC_2.31" {
			t.Fatalf("got (%q, %q), want (%q, %q)", gotPath, gotVer, libcPath, "GLIBC_2.31")
		}
	})

	t.Run("picks glibc release banner version when verdef stops earlier", func(t *testing.T) {
		root := t.TempDir()
		libDir := filepath.Join(root, "lib", "x86_64-linux-gnu")
		if err := os.MkdirAll(libDir, 0o755); err != nil {
			t.Fatal(err)
		}
		banner := []byte("GNU C Library (Ubuntu GLIBC 2.31-0ubuntu9.16) stable release version 2.31.\x00")
		libcPath := filepath.Join(libDir, "libc.so.6")
		if err := os.WriteFile(libcPath, buildTestELF(t, []string{"GLIBC_2.30", "GLIBC_ABI_DT_RELR"}, nil, banner), 0o644); err != nil {
			t.Fatal(err)
		}

		gotPath, gotVer, err := InspectGlibcInRoot(root)
		if err != nil {
			t.Fatalf("InspectGlibcInRoot: %v", err)
		}
		if gotPath != libcPath || gotVer != "GLIBC_2.31" {
			t.Fatalf("got (%q, %q), want (%q, %q)", gotPath, gotVer, libcPath, "GLIBC_2.31")
		}
	})

	t.Run("resolves usrmerge absolute symlink inside rootfs", func(t *testing.T) {
		root := t.TempDir()
		usrLibDir := filepath.Join(root, "usr", "lib", "x86_64-linux-gnu")
		if err := os.MkdirAll(usrLibDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/usr/lib", filepath.Join(root, "lib")); err != nil {
			t.Skipf("symlinks unsupported: %v", err)
		}
		libcPath := filepath.Join(usrLibDir, "libc.so.6")
		if err := os.WriteFile(libcPath, buildTestELF(t, []string{"GLIBC_2.38"}, nil, nil), 0o644); err != nil {
			t.Fatal(err)
		}

		gotPath, gotVer, err := InspectGlibcInRoot(root)
		if err != nil {
			t.Fatalf("InspectGlibcInRoot: %v", err)
		}
		if gotPath != libcPath || gotVer != "GLIBC_2.38" {
			t.Fatalf("got (%q, %q), want (%q, %q)", gotPath, gotVer, libcPath, "GLIBC_2.38")
		}
	})
}

func TestInspectELFIgnoresNonNumericGlibcTags(t *testing.T) {
	elfBytes := buildTestELF(t, []string{"GLIBC_ABI_DT_RELR", "GLIBC_PRIVATE"}, []string{"GLIBC_ABI_DT_RELR"}, nil)
	info, ok, err := InspectELF(bytes.NewReader(elfBytes))
	if err != nil || !ok {
		t.Fatalf("InspectELF: ok=%v err=%v", ok, err)
	}
	if info.ProvidedGLIBC != "" {
		t.Fatalf("ProvidedGLIBC = %q, want empty", info.ProvidedGLIBC)
	}
	if info.RequiredGLIBC != "" {
		t.Fatalf("RequiredGLIBC = %q, want empty", info.RequiredGLIBC)
	}
}
