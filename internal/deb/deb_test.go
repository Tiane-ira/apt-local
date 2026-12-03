package deb

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func buildTarGz(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for name, content := range entries {
		hdr := &tar.Header{
			Name: name,
			Mode: 0o755,
			Size: int64(len(content)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("WriteHeader %s: %v", name, err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatalf("Write %s: %v", name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar Close: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip Close: %v", err)
	}
	return buf.Bytes()
}

func buildTarZst(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatalf("zstd.NewWriter: %v", err)
	}
	tw := tar.NewWriter(zw)
	for name, content := range entries {
		hdr := &tar.Header{
			Name: name,
			Mode: 0o755,
			Size: int64(len(content)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("WriteHeader %s: %v", name, err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatalf("Write %s: %v", name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar Close: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zstd Close: %v", err)
	}
	return buf.Bytes()
}

func TestInspectAndExtractDebZstd(t *testing.T) {
	controlTxt := "Package: hello-local\n" +
		"Version: 1.2.3-1ubuntu1\n" +
		"Architecture: amd64\n" +
		"Depends: libc6 (>= 2.34), zlib1g | libz1\n" +
		"Description: test package\n" +
		" Multi-line description\n" +
		" .\n" +
		" Second paragraph.\n"

	controlTar := buildTarGz(t, map[string]string{
		"./control":   controlTxt,
		"./postinst":  "#!/bin/sh\necho ok\n",
		"./conffiles": "/etc/hello.conf\n",
	})
	dataTar := buildTarZst(t, map[string]string{
		"./usr/bin/hello-local": "#!/bin/sh\necho hello\n",
		"./etc/hello.conf":      "enabled=true\n",
	})

	debBytes, err := BuildAr([]ArMember{
		{Name: "debian-binary", Data: []byte("2.0\n")},
		{Name: "control.tar.gz", Data: controlTar},
		{Name: "data.tar.zst", Data: dataTar},
	})
	if err != nil {
		t.Fatalf("BuildAr: %v", err)
	}

	tmp := t.TempDir()
	debPath := filepath.Join(tmp, "hello-local_1.2.3_amd64.deb")
	if err := os.WriteFile(debPath, debBytes, 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	pkg, err := InspectFile(debPath)
	if err != nil {
		t.Fatalf("InspectFile: %v", err)
	}
	if pkg.FormatVersion != "2.0" {
		t.Fatalf("FormatVersion = %q, want 2.0", pkg.FormatVersion)
	}
	if pkg.Control.Meta.Package != "hello-local" || pkg.Control.Meta.Version != "1.2.3-1ubuntu1" {
		t.Fatalf("unexpected meta: %+v", pkg.Control.Meta)
	}
	if len(pkg.Control.Meta.Depends) != 2 {
		t.Fatalf("len(Depends) = %d, want 2", len(pkg.Control.Meta.Depends))
	}
	if pkg.Control.Meta.Depends[1][0].Name != "zlib1g" || pkg.Control.Meta.Depends[1][1].Name != "libz1" {
		t.Fatalf("unexpected OR depends: %+v", pkg.Control.Meta.Depends[1])
	}
	if string(pkg.Control.Scripts["postinst"]) == "" || len(pkg.Control.Conffiles) != 1 {
		t.Fatalf("expected postinst and conffiles, got scripts=%v conffiles=%v", len(pkg.Control.Scripts), pkg.Control.Conffiles)
	}

	rootfs := filepath.Join(tmp, "rootfs")
	res, err := ExtractData(debPath, rootfs)
	if err != nil {
		t.Fatalf("ExtractData: %v", err)
	}
	if len(res.Files) != 2 {
		t.Fatalf("extracted files = %v, want 2", res.Files)
	}
	got, err := os.ReadFile(filepath.Join(rootfs, "usr", "bin", "hello-local"))
	if err != nil || string(got) != "#!/bin/sh\necho hello\n" {
		t.Fatalf("unexpected extracted binary content: %q, err=%v", string(got), err)
	}
}

func TestCompareGlibcTagsAndVerneed(t *testing.T) {
	if CompareGlibcTags("GLIBC_2.34", "GLIBC_2.31") <= 0 {
		t.Fatalf("expected GLIBC_2.34 > GLIBC_2.31")
	}
	if CompareGlibcTags("GLIBC_2.2.5", "GLIBC_2.34") >= 0 {
		t.Fatalf("expected GLIBC_2.2.5 < GLIBC_2.34")
	}

	// Build a minimal synthetic dynstr + Verneed table and verify parseVerneed.
	dynstr := []byte("\x00libc.so.6\x00GLIBC_2.34\x00GLIBC_2.2.5\x00")
	var verneed bytes.Buffer
	// Verneed header: vn_version=1, vn_cnt=2, vn_file=1, vn_aux=16, vn_next=0
	_ = binary.Write(&verneed, binary.LittleEndian, uint16(1))
	_ = binary.Write(&verneed, binary.LittleEndian, uint16(2))
	_ = binary.Write(&verneed, binary.LittleEndian, uint32(1))
	_ = binary.Write(&verneed, binary.LittleEndian, uint32(16))
	_ = binary.Write(&verneed, binary.LittleEndian, uint32(0))
	// Vernaux 1: GLIBC_2.34 (offset 11), vna_next=16
	_ = binary.Write(&verneed, binary.LittleEndian, uint32(0))
	_ = binary.Write(&verneed, binary.LittleEndian, uint16(0))
	_ = binary.Write(&verneed, binary.LittleEndian, uint16(0))
	_ = binary.Write(&verneed, binary.LittleEndian, uint32(11))
	_ = binary.Write(&verneed, binary.LittleEndian, uint32(16))
	// Vernaux 2: GLIBC_2.2.5 (offset 22), vna_next=0
	_ = binary.Write(&verneed, binary.LittleEndian, uint32(0))
	_ = binary.Write(&verneed, binary.LittleEndian, uint16(0))
	_ = binary.Write(&verneed, binary.LittleEndian, uint16(0))
	_ = binary.Write(&verneed, binary.LittleEndian, uint32(22))
	_ = binary.Write(&verneed, binary.LittleEndian, uint32(0))

	got := parseVerneed(binary.LittleEndian, verneed.Bytes(), dynstr)
	if len(got) != 2 || got[0] != "GLIBC_2.34" || got[1] != "GLIBC_2.2.5" {
		t.Fatalf("parseVerneed = %v, want [GLIBC_2.34 GLIBC_2.2.5]", got)
	}
}
