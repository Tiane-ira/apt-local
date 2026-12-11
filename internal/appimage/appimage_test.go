package appimage

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// makeTestELFWithGlibc builds a minimal valid 64-bit x86_64 ELF containing a .gnu.version_r
// section requiring the specified GLIBC_* symbol version tag.
func makeTestELFWithGlibc(t *testing.T, glibcTag string) []byte {
	t.Helper()
	var dynstr bytes.Buffer
	dynstr.WriteByte(0)
	libOff := uint32(dynstr.Len())
	dynstr.WriteString("libc.so.6\x00")
	verOff := uint32(dynstr.Len())
	dynstr.WriteString(glibcTag + "\x00")

	// Verneed (16 bytes) + Vernaux (16 bytes)
	var verneed [32]byte
	binary.LittleEndian.PutUint16(verneed[0:2], 1)      // vn_version
	binary.LittleEndian.PutUint16(verneed[2:4], 1)      // vn_cnt
	binary.LittleEndian.PutUint32(verneed[4:8], libOff) // vn_file
	binary.LittleEndian.PutUint32(verneed[8:12], 16)    // vn_aux
	binary.LittleEndian.PutUint32(verneed[12:16], 0)    // vn_next
	binary.LittleEndian.PutUint32(verneed[16+8:16+12], verOff)

	shstr := "\x00.shstrtab\x00.dynstr\x00.gnu.version_r\x00"
	const ehdrSize = 64
	const shdrSize = 64
	const numShdr = 4

	dynstrOff := ehdrSize
	verneedOff := dynstrOff + dynstr.Len()
	shstrOff := verneedOff + len(verneed)
	shdrOff := shstrOff + len(shstr)

	buf := make([]byte, shdrOff+numShdr*shdrSize)
	copy(buf[0:4], elfMagic)
	buf[4] = byte(elf.ELFCLASS64)
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(buf[16:18], uint16(elf.ET_DYN))
	binary.LittleEndian.PutUint16(buf[18:20], uint16(elf.EM_X86_64))
	binary.LittleEndian.PutUint32(buf[20:24], 1)
	binary.LittleEndian.PutUint64(buf[40:48], uint64(shdrOff))
	binary.LittleEndian.PutUint16(buf[52:54], ehdrSize)
	binary.LittleEndian.PutUint16(buf[58:60], shdrSize)
	binary.LittleEndian.PutUint16(buf[60:62], numShdr)
	binary.LittleEndian.PutUint16(buf[62:64], 3) // e_shstrndx

	copy(buf[dynstrOff:], dynstr.Bytes())
	copy(buf[verneedOff:], verneed[:])
	copy(buf[shstrOff:], shstr)

	writeShdr := func(idx int, nameOff uint32, typ elf.SectionType, off, size uint64) {
		p := buf[shdrOff+idx*shdrSize:]
		binary.LittleEndian.PutUint32(p[0:4], nameOff)
		binary.LittleEndian.PutUint32(p[4:8], uint32(typ))
		binary.LittleEndian.PutUint64(p[24:32], off)
		binary.LittleEndian.PutUint64(p[32:40], size)
	}
	writeShdr(1, uint32(strings.Index(shstr, ".dynstr")), elf.SHT_STRTAB, uint64(dynstrOff), uint64(dynstr.Len()))
	writeShdr(2, uint32(strings.Index(shstr, ".gnu.version_r")), elf.SHT_GNU_VERNEED, uint64(verneedOff), uint64(len(verneed)))
	writeShdr(3, uint32(strings.Index(shstr, ".shstrtab")), elf.SHT_STRTAB, uint64(shstrOff), uint64(len(shstr)))

	return buf
}

func TestDetectFileKindAndArchitecture(t *testing.T) {
	tmp := t.TempDir()

	// Valid Type 2 AppImage.
	validPath := filepath.Join(tmp, "demo.AppImage")
	validBytes := buildMinimalType2AppImage(t, []sqfsEntrySpec{
		{Path: "AppRun", Mode: 0o755, Data: []byte("#!/bin/sh\necho ok\n")},
	})
	if err := os.WriteFile(validPath, validBytes, 0o755); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	isApp, err := DetectFileKind(validPath)
	if err != nil || !isApp {
		t.Fatalf("DetectFileKind(valid) = (%v, %v), want (true, nil)", isApp, err)
	}

	// Valid .deb header should return (false, nil).
	debPath := filepath.Join(tmp, "demo.deb")
	_ = os.WriteFile(debPath, []byte("!<arch>\ndebian-binary   "), 0o644)
	isApp, err = DetectFileKind(debPath)
	if err != nil || isApp {
		t.Fatalf("DetectFileKind(.deb) = (%v, %v), want (false, nil)", isApp, err)
	}

	// Type 1 AppImage must return clear error.
	type1Path := filepath.Join(tmp, "legacy.AppImage")
	type1Stub := buildTestELF64Stub(elf.EM_X86_64, false)
	copy(type1Stub[8:11], appImageType1Header)
	_ = os.WriteFile(type1Path, type1Stub, 0o755)
	if _, err := DetectFileKind(type1Path); err == nil || !strings.Contains(err.Error(), "Type 1") {
		t.Fatalf("expected Type 1 rejection error, got %v", err)
	}

	// Non-x86_64 AppImage must fail architecture check.
	armPath := filepath.Join(tmp, "arm.AppImage")
	armStub := buildTestELF64Stub(elf.EM_AARCH64, true)
	sqfs := buildMinimalSquashFS(t, []sqfsEntrySpec{
		{Path: "AppRun", Mode: 0o755, Data: []byte("#!/bin/sh\n")},
	})
	_ = os.WriteFile(armPath, append(armStub, sqfs...), 0o755)
	if _, err := ExtractToStaging(armPath, filepath.Join(tmp, "stage"), ""); err == nil || !strings.Contains(err.Error(), "amd64") {
		t.Fatalf("expected arch mismatch error, got %v", err)
	}
}

func TestExtractToStagingDesktopIconsAndGlibc(t *testing.T) {
	tmp := t.TempDir()
	imgPath := filepath.Join(tmp, "MyBrowser-159.0.8154.58-1-x86_64.AppImage")

	desktopContent := `[Desktop Entry]
Name=My Browser
Comment=Fast browser
Exec=my-browser --ozone-platform-hint=auto %U
Icon=my-browser
TryExec=my-browser
DBusActivatable=true
Type=Application
X-AppImage-Version=159.0.8154.58-1

[Desktop Action new-window]
Name=New Window
Exec=env GDK_BACKEND=x11 my-browser --new-window
`
	svgIcon := []byte(`<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16"></svg>`)
	elfBin := makeTestELFWithGlibc(t, "GLIBC_2.38")

	entries := []sqfsEntrySpec{
		{Path: "AppRun", Mode: 0o555, Data: []byte("#!/bin/sh\nexec \"$HERE/usr/bin/browser\" \"$@\"\n")},
		{Path: "my-browser.desktop", Mode: 0o444, Data: []byte(desktopContent)},
		{Path: "my-browser.svg", Mode: 0o444, Data: svgIcon},
		{Path: "usr/bin", Mode: fs.ModeDir | 0o555},
		{Path: "usr/bin/browser", Mode: 0o555, Data: elfBin},
		{Path: "usr/share/icons/hicolor/scalable/apps/my-browser.svg", Mode: 0o444, Data: svgIcon},
		{Path: "locales/empty.pak.info", Mode: 0o444, Data: []byte{}},
	}
	if runtime.GOOS != "windows" {
		entries = append(entries, sqfsEntrySpec{Path: ".DirIcon", Mode: 0o777, Symlink: "my-browser.svg"})
	} else {
		entries = append(entries, sqfsEntrySpec{Path: ".DirIcon", Mode: 0o444, Data: svgIcon})
	}
	raw := buildMinimalType2AppImage(t, entries)
	if err := os.WriteFile(imgPath, raw, 0o755); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	staged, err := ExtractToStaging(imgPath, filepath.Join(tmp, "staging"), "")
	if err != nil {
		t.Fatalf("ExtractToStaging: %v", err)
	}
	defer os.RemoveAll(staged.StageDir)

	if staged.PackageName != "my-browser" {
		t.Fatalf("PackageName = %q, want my-browser", staged.PackageName)
	}
	if staged.Version != "159.0.8154.58-1" {
		t.Fatalf("Version = %q, want 159.0.8154.58-1", staged.Version)
	}
	if staged.MaxGlibc != "GLIBC_2.38" {
		t.Fatalf("MaxGlibc = %q, want GLIBC_2.38", staged.MaxGlibc)
	}
	if !staged.HasDesktop {
		t.Fatalf("expected HasDesktop=true")
	}

	// Verify symlinks and writable permissions on extracted files/dirs.
	if runtime.GOOS != "windows" {
		if target, err := os.Readlink(filepath.Join(staged.StageDir, ".DirIcon")); err != nil || target != "my-browser.svg" {
			t.Fatalf(".DirIcon symlink = (%q, %v), want my-browser.svg", target, err)
		}
		if fi, err := os.Stat(filepath.Join(staged.StageDir, "usr", "bin")); err != nil || fi.Mode().Perm()&0o700 != 0o700 {
			t.Fatalf("expected extracted dir writable (0700), got %v (%v)", fi.Mode(), err)
		}
	}

	// Install desktop & icons into a fake rootfs.
	rootfs := filepath.Join(tmp, "rootfs")
	appDirHost := filepath.Join(rootfs, "opt", "apt-local-appimages", staged.PackageName)
	if err := os.MkdirAll(filepath.Dir(appDirHost), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.Rename(staged.StageDir, appDirHost); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	staged.StageDir = appDirHost

	extraPaths, err := InstallDesktopAndIcons(rootfs, appDirHost, staged.PackageName, staged.CommandName, staged.DesktopMeta)
	if err != nil {
		t.Fatalf("InstallDesktopAndIcons: %v", err)
	}

	normBytes, err := os.ReadFile(filepath.Join(rootfs, "usr", "share", "applications", "my-browser.desktop"))
	if err != nil {
		t.Fatalf("read normalized desktop: %v", err)
	}
	norm := string(normBytes)
	if strings.Contains(norm, "TryExec=") || strings.Contains(norm, "DBusActivatable=") {
		t.Fatalf("expected TryExec/DBusActivatable stripped:\n%s", norm)
	}
	if !strings.Contains(norm, "Exec=/usr/bin/my-browser --ozone-platform-hint=auto %U") {
		t.Fatalf("unexpected main Exec=:\n%s", norm)
	}
	if !strings.Contains(norm, "Exec=env GDK_BACKEND=x11 /usr/bin/my-browser --new-window") {
		t.Fatalf("unexpected action Exec=:\n%s", norm)
	}
	if !strings.Contains(norm, "Icon=my-browser") {
		t.Fatalf("expected theme icon kept when present in usr/share/icons:\n%s", norm)
	}

	tracked, err := CollectTrackedPaths(rootfs, "/opt/apt-local-appimages/my-browser", extraPaths)
	if err != nil {
		t.Fatalf("CollectTrackedPaths: %v", err)
	}
	joined := strings.Join(tracked, "\n")
	for _, want := range []string{
		"/opt/apt-local-appimages/my-browser/AppRun",
		"/opt/apt-local-appimages/my-browser/usr/bin/browser",
		"/usr/share/applications/my-browser.desktop",
		"/usr/share/icons/hicolor/scalable/apps/my-browser.svg",
		"/usr/share/pixmaps/my-browser.svg",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("tracked paths missing %q", want)
		}
	}
}

func TestMetadataInferenceAndMissingAppRun(t *testing.T) {
	tmp := t.TempDir()

	// Missing AppRun must fail cleanly and clean up staging dir.
	badPath := filepath.Join(tmp, "no-apprun.AppImage")
	badRaw := buildMinimalType2AppImage(t, []sqfsEntrySpec{
		{Path: "README.txt", Mode: 0o644, Data: []byte("hello")},
	})
	_ = os.WriteFile(badPath, badRaw, 0o755)
	stagingParent := filepath.Join(tmp, "staging")
	if _, err := ExtractToStaging(badPath, stagingParent, ""); err == nil || !strings.Contains(err.Error(), "AppRun") {
		t.Fatalf("expected missing AppRun error, got %v", err)
	}
	if entries, err := os.ReadDir(stagingParent); err == nil && len(entries) != 0 {
		t.Fatalf("expected staging dir cleaned up on error, found %d entries", len(entries))
	}

	// Filename parsing for ungoogled-chromium-159.0.8154.58-1-x86_64.AppImage.
	stem, ver := parseAppImageFilename("ungoogled-chromium-159.0.8154.58-1-x86_64.AppImage")
	if stem != "ungoogled-chromium" || ver != "159.0.8154.58-1" {
		t.Fatalf("parseAppImageFilename = (%q, %q), want (ungoogled-chromium, 159.0.8154.58-1)", stem, ver)
	}

	// Reverse-DNS desktop filename inference.
	if got := desktopStemCandidate("md.obsidian.Obsidian.desktop"); got != "obsidian" {
		t.Fatalf("desktopStemCandidate(reverse-DNS) = %q, want obsidian", got)
	}

	// Invalid --name must be rejected.
	goodPath := filepath.Join(tmp, "good.AppImage")
	goodRaw := buildMinimalType2AppImage(t, []sqfsEntrySpec{
		{Path: "AppRun", Mode: 0o755, Data: []byte("#!/bin/sh\n")},
	})
	_ = os.WriteFile(goodPath, goodRaw, 0o755)
	if _, err := ExtractToStaging(goodPath, stagingParent, "Bad_Name!"); err == nil {
		t.Fatalf("expected invalid --name error")
	}
}
