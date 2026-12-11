package main

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/apt-local/apt-local/internal/config"
)

type testSqfsSpec struct {
	Path string
	Mode fs.FileMode
	Data []byte
}

func makeTestType2AppImage(t *testing.T, specs []testSqfsSpec) []byte {
	t.Helper()
	// 64-byte ELF64 header + 1 section header (64 bytes) so SquashFS begins at offset 128.
	elfStub := make([]byte, 128)
	copy(elfStub[0:4], "\x7fELF")
	elfStub[4] = byte(elf.ELFCLASS64)
	elfStub[5] = byte(elf.ELFDATA2LSB)
	elfStub[6] = byte(elf.EV_CURRENT)
	copy(elfStub[8:11], "AI\x02")
	binary.LittleEndian.PutUint16(elfStub[16:18], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint16(elfStub[18:20], uint16(elf.EM_X86_64))
	binary.LittleEndian.PutUint32(elfStub[20:24], 1)
	binary.LittleEndian.PutUint64(elfStub[40:48], 64)
	binary.LittleEndian.PutUint16(elfStub[52:54], 64)
	binary.LittleEndian.PutUint16(elfStub[58:60], 64)
	binary.LittleEndian.PutUint16(elfStub[60:62], 1)

	sqfs := makeTestSquashFS(t, specs)
	return append(elfStub, sqfs...)
}

func makeTestSquashFS(t *testing.T, specs []testSqfsSpec) []byte {
	t.Helper()
	const (
		sqSuperSize    = 96
		blockSize      = uint32(131072)
		blockLog       = uint16(17)
		uncompDataFlag = uint32(1 << 24)
		noFrag         = uint32(0xFFFFFFFF)
	)
	type node struct {
		name     string
		isDir    bool
		mode     uint16
		data     []byte
		children map[string]*node
		inodeNum uint32
		inodeOff uint16
		dirOff   uint16
		dirSize  uint16
		dataPos  uint64
		dataBlk  uint32
	}
	root := &node{isDir: true, mode: 0o755, children: make(map[string]*node)}
	ensureDir := func(parts []string) *node {
		cur := root
		for _, p := range parts {
			if p == "" || p == "." {
				continue
			}
			ch, ok := cur.children[p]
			if !ok {
				ch = &node{name: p, isDir: true, mode: 0o755, children: make(map[string]*node)}
				cur.children[p] = ch
			}
			cur = ch
		}
		return cur
	}
	for _, sp := range specs {
		clean := strings.TrimPrefix(filepath.ToSlash(sp.Path), "/")
		if clean == "" || clean == "." {
			continue
		}
		parts := strings.Split(clean, "/")
		if sp.Mode&fs.ModeDir != 0 {
			ch := ensureDir(parts)
			if sp.Mode.Perm() != 0 {
				ch.mode = uint16(sp.Mode.Perm())
			}
			continue
		}
		parent := ensureDir(parts[:len(parts)-1])
		mode := uint16(sp.Mode.Perm())
		if mode == 0 {
			mode = 0o644
		}
		parent.children[parts[len(parts)-1]] = &node{
			name: parts[len(parts)-1],
			mode: mode,
			data: sp.Data,
		}
	}

	var all []*node
	var collect func(n *node)
	collect = func(n *node) {
		if n.isDir {
			names := make([]string, 0, len(n.children))
			for k := range n.children {
				names = append(names, k)
			}
			sort.Strings(names)
			for _, k := range names {
				collect(n.children[k])
			}
		}
		all = append(all, n)
	}
	collect(root)
	for i, n := range all {
		n.inodeNum = uint32(i + 1)
	}

	var img bytes.Buffer
	img.Write(make([]byte, sqSuperSize))
	for _, n := range all {
		if !n.isDir && len(n.data) > 0 {
			n.dataPos = uint64(img.Len())
			n.dataBlk = uint32(len(n.data)) | uncompDataFlag
			img.Write(n.data)
		}
	}

	var dirMetaRaw bytes.Buffer
	for _, n := range all {
		if !n.isDir {
			continue
		}
		n.dirOff = uint16(dirMetaRaw.Len())
		if len(n.children) == 0 {
			n.dirSize = 3
			continue
		}
		names := make([]string, 0, len(n.children))
		for k := range n.children {
			names = append(names, k)
		}
		sort.Strings(names)
		var dh [12]byte
		binary.LittleEndian.PutUint32(dh[0:4], uint32(len(names)-1))
		binary.LittleEndian.PutUint32(dh[4:8], 0)
		binary.LittleEndian.PutUint32(dh[8:12], all[0].inodeNum)
		dirMetaRaw.Write(dh[:])
		for _, k := range names {
			ch := n.children[k]
			var typ uint16 = 2
			if ch.isDir {
				typ = 1
			}
			var de [8]byte
			binary.LittleEndian.PutUint16(de[2:4], uint16(int16(int32(ch.inodeNum)-int32(all[0].inodeNum))))
			binary.LittleEndian.PutUint16(de[4:6], typ)
			binary.LittleEndian.PutUint16(de[6:8], uint16(len(k)-1))
			dirMetaRaw.Write(de[:])
			dirMetaRaw.WriteString(k)
		}
		n.dirSize = uint16(dirMetaRaw.Len()) - n.dirOff + 3
	}

	var inodeMetaRaw bytes.Buffer
	for _, n := range all {
		n.inodeOff = uint16(inodeMetaRaw.Len())
		var hdr [16]byte
		var typ uint16 = 2
		if n.isDir {
			typ = 1
		}
		binary.LittleEndian.PutUint16(hdr[0:2], typ)
		binary.LittleEndian.PutUint16(hdr[2:4], n.mode)
		binary.LittleEndian.PutUint32(hdr[12:16], n.inodeNum)
		inodeMetaRaw.Write(hdr[:])
		if n.isDir {
			var d [16]byte
			binary.LittleEndian.PutUint32(d[4:8], uint32(len(n.children)+2))
			binary.LittleEndian.PutUint16(d[8:10], n.dirSize)
			binary.LittleEndian.PutUint16(d[10:12], n.dirOff)
			binary.LittleEndian.PutUint32(d[12:16], root.inodeNum)
			inodeMetaRaw.Write(d[:])
		} else {
			var f [16]byte
			binary.LittleEndian.PutUint32(f[0:4], uint32(n.dataPos))
			binary.LittleEndian.PutUint32(f[4:8], noFrag)
			binary.LittleEndian.PutUint32(f[12:16], uint32(len(n.data)))
			inodeMetaRaw.Write(f[:])
			if len(n.data) > 0 {
				var blk [4]byte
				binary.LittleEndian.PutUint32(blk[:], n.dataBlk)
				inodeMetaRaw.Write(blk[:])
			}
		}
	}

	dirBytes := dirMetaRaw.Bytes()
	for _, n := range all {
		if !n.isDir || len(n.children) == 0 {
			continue
		}
		names := make([]string, 0, len(n.children))
		for k := range n.children {
			names = append(names, k)
		}
		sort.Strings(names)
		pos := int(n.dirOff) + 12
		for _, k := range names {
			binary.LittleEndian.PutUint16(dirBytes[pos:pos+2], n.children[k].inodeOff)
			pos += 8 + len(k)
		}
	}

	writeMeta := func(raw []byte) uint64 {
		start := uint64(img.Len())
		var hdr [2]byte
		binary.LittleEndian.PutUint16(hdr[:], uint16(len(raw))|0x8000)
		img.Write(hdr[:])
		img.Write(raw)
		return start
	}
	inodeStart := writeMeta(inodeMetaRaw.Bytes())
	dirStart := writeMeta(dirBytes)
	var idRaw [4]byte
	idBlock := writeMeta(idRaw[:])
	idStart := uint64(img.Len())
	var idPtr [8]byte
	binary.LittleEndian.PutUint64(idPtr[:], idBlock)
	img.Write(idPtr[:])

	total := uint64(img.Len())
	out := img.Bytes()
	binary.LittleEndian.PutUint32(out[0:4], 0x73717368)
	binary.LittleEndian.PutUint32(out[4:8], uint32(len(all)))
	binary.LittleEndian.PutUint32(out[12:16], blockSize)
	binary.LittleEndian.PutUint16(out[20:22], 6)
	binary.LittleEndian.PutUint16(out[22:24], blockLog)
	binary.LittleEndian.PutUint16(out[24:26], 0x021b)
	binary.LittleEndian.PutUint16(out[26:28], 1)
	binary.LittleEndian.PutUint16(out[28:30], 4)
	binary.LittleEndian.PutUint16(out[30:32], 0)
	binary.LittleEndian.PutUint64(out[32:40], uint64(root.inodeOff))
	binary.LittleEndian.PutUint64(out[40:48], total)
	binary.LittleEndian.PutUint64(out[48:56], idStart)
	binary.LittleEndian.PutUint64(out[56:64], 0xFFFFFFFFFFFFFFFF)
	binary.LittleEndian.PutUint64(out[64:72], inodeStart)
	binary.LittleEndian.PutUint64(out[72:80], dirStart)
	binary.LittleEndian.PutUint64(out[80:88], 0xFFFFFFFFFFFFFFFF)
	binary.LittleEndian.PutUint64(out[88:96], 0xFFFFFFFFFFFFFFFF)
	return out
}

func TestCLIAppImageLifecycle(t *testing.T) {
	base := t.TempDir()
	t.Setenv("APT_LOCAL_CONFIG_DIR", filepath.Join(base, "cfg"))
	t.Setenv("APT_LOCAL_CACHE_DIR", filepath.Join(base, "cache"))
	t.Setenv("APT_LOCAL_DATA_DIR", filepath.Join(base, "data"))
	t.Setenv("APT_LOCAL_STATE_DIR", filepath.Join(base, "state"))
	t.Setenv("APT_LOCAL_HOST_XDG_DATA_HOME", filepath.Join(base, "host-xdg-data"))
	t.Setenv("APT_LOCAL_HOST_XDG_CONFIG_HOME", filepath.Join(base, "host-xdg-config"))

	origInspect := inspectHostGlibc
	inspectHostGlibc = func() (string, string, error) {
		return "/lib/x86_64-linux-gnu/libc.so.6", "GLIBC_2.39", nil
	}
	t.Cleanup(func() { inspectHostGlibc = origInspect })

	runCLI := func(args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := buildRootCmd()
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(args)
		err := cmd.Execute()
		return out.String(), err
	}

	makeNotesImg := func(ver string) string {
		p := filepath.Join(base, "NotesApp-"+ver+"-x86_64.AppImage")
		raw := makeTestType2AppImage(t, []testSqfsSpec{
			{Path: "AppRun", Mode: 0o755, Data: []byte("#!/bin/sh\necho notes " + ver + "\n")},
			{Path: "notes-app.desktop", Mode: 0o644, Data: []byte("[Desktop Entry]\nName=Notes App\nComment=Take notes\nExec=notes-app %U\nIcon=notes-app\nType=Application\n")},
			{Path: "notes-app.png", Mode: 0o644, Data: []byte("PNGDATA")},
		})
		if err := os.WriteFile(p, raw, 0o755); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		return p
	}

	v1Path := makeNotesImg("1.0.0")
	out, err := runCLI("install", v1Path)
	if err != nil {
		t.Fatalf("install AppImage v1 failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "Installing AppImage notes-app (1.0.0)") ||
		!strings.Contains(out, "Exposed shims") ||
		!strings.Contains(out, "Exported desktop entries") {
		t.Fatalf("unexpected install output:\n%s", out)
	}

	listOut, err := runCLI("list")
	if err != nil || !strings.Contains(listOut, "notes-app") || !strings.Contains(listOut, "appimage") {
		t.Fatalf("list output = (%q, %v)", listOut, err)
	}

	infoOut, err := runCLI("info", "notes-app")
	if err != nil || !strings.Contains(infoOut, "Format       : appimage") || !strings.Contains(infoOut, "/opt/apt-local-appimages/notes-app") {
		t.Fatalf("info output = (%q, %v)", infoOut, err)
	}

	filesOut, err := runCLI("files", "notes-app")
	if err != nil || !strings.Contains(filesOut, "/usr/bin/notes-app") || !strings.Contains(filesOut, "/opt/apt-local-appimages/notes-app/AppRun") {
		t.Fatalf("files output = (%q, %v)", filesOut, err)
	}

	deskOut, err := runCLI("desktop", "list")
	if err != nil || !strings.Contains(deskOut, "apt-local-default-notes-app.desktop") {
		t.Fatalf("desktop list = (%q, %v)", deskOut, err)
	}

	if enOut, err := runCLI("autostart", "enable", "notes-app"); err != nil || !strings.Contains(enOut, "Enabled autostart") {
		t.Fatalf("autostart enable = (%q, %v)", enOut, err)
	}
	autostartFile := filepath.Join(base, "host-xdg-config", "autostart", "apt-local-default-notes-app.desktop")
	if _, err := os.Stat(autostartFile); err != nil {
		t.Fatalf("expected autostart file %s: %v", autostartFile, err)
	}

	// Upgrade to v2.
	v2Path := makeNotesImg("2.0.0")
	upOut, err := runCLI("install", v2Path)
	if err != nil || !strings.Contains(upOut, "Upgrading AppImage notes-app (1.0.0 -> 2.0.0)") {
		t.Fatalf("upgrade output = (%q, %v)", upOut, err)
	}

	// Simulate runtime-created file/dir inside AppDir (e.g. Chromium creating extensions/ in isolated runtime).
	appDirHost := filepath.Join(base, "data", "envs", "default", "rootfs", "opt", "apt-local-appimages", "notes-app")
	if err := os.MkdirAll(filepath.Join(appDirHost, "runtime-created"), 0o755); err != nil {
		t.Fatalf("mkdir runtime-created: %v", err)
	}

	// Remove cleans AppDir (including runtime-created subdirs), wrapper, shim, desktop export, autostart, and status.
	rmOut, err := runCLI("remove", "notes-app")
	if err != nil {
		t.Fatalf("remove notes-app failed: %v\n%s", err, rmOut)
	}
	if _, err := os.Stat(appDirHost); !os.IsNotExist(err) {
		t.Fatalf("expected AppDir removed, err=%v", err)
	}
	if _, err := os.Stat(autostartFile); !os.IsNotExist(err) {
		t.Fatalf("expected autostart removed, err=%v", err)
	}
	if _, err := os.Lstat(filepath.Join(base, "data", "bin", "notes-app")); !os.IsNotExist(err) {
		t.Fatalf("expected shim removed, err=%v", err)
	}
	if deskAfter, _ := runCLI("desktop", "list"); strings.TrimSpace(deskAfter) != "" {
		t.Fatalf("expected desktop exports cleaned, got:\n%s", deskAfter)
	}
}

func TestCLIAppImageAutoRouteRuntimeAndConflicts(t *testing.T) {
	base := t.TempDir()
	t.Setenv("APT_LOCAL_CONFIG_DIR", filepath.Join(base, "cfg"))
	t.Setenv("APT_LOCAL_CACHE_DIR", filepath.Join(base, "cache"))
	t.Setenv("APT_LOCAL_DATA_DIR", filepath.Join(base, "data"))
	t.Setenv("APT_LOCAL_STATE_DIR", filepath.Join(base, "state"))
	t.Setenv("APT_LOCAL_HOST_XDG_DATA_HOME", filepath.Join(base, "host-xdg-data"))

	origInspect := inspectHostGlibc
	inspectHostGlibc = func() (string, string, error) {
		return "/lib/x86_64-linux-gnu/libc.so.6", "GLIBC_2.31", nil
	}
	t.Cleanup(func() { inspectHostGlibc = origInspect })

	mgr, err := newEnvManager()
	if err != nil {
		t.Fatalf("newEnvManager: %v", err)
	}
	rtLayout, err := mgr.EnsureRuntime("noble", config.BackendAuto)
	if err != nil {
		t.Fatalf("EnsureRuntime: %v", err)
	}
	rtLayout.Config.ProvidedGlibc = "GLIBC_2.39"
	if err := mgr.UpdateConfig(rtLayout.Config); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}

	runCLI := func(args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := buildRootCmd()
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(args)
		err := cmd.Execute()
		return out.String(), err
	}

	// AppImage needing GLIBC_2.38 must auto-route to shared runtime on GLIBC_2.31 host.
	elfNeed238 := makeSyntheticELFWithGlibc(t, "", "GLIBC_2.38")
	hiImg := filepath.Join(base, "modern-tool-1.2.3-x86_64.AppImage")
	if err := os.WriteFile(hiImg, makeTestType2AppImage(t, []testSqfsSpec{
		{Path: "AppRun", Mode: 0o755, Data: elfNeed238},
	}), 0o755); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	out, err := runCLI("install", hiImg)
	if err != nil {
		t.Fatalf("install auto-routed AppImage failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "routing AppImage install to shared runtime") || !strings.Contains(out, "into runtime") {
		t.Fatalf("expected auto-routing notice, got:\n%s", out)
	}

	// Removing without -r should point user to shared runtime.
	if _, err := runCLI("remove", "modern-tool"); err == nil || !strings.Contains(err.Error(), "-r/--runtime") {
		t.Fatalf("expected runtime hint on remove without -r, got: %v", err)
	}
	if _, err := runCLI("purge", "-r", "modern-tool"); err != nil {
		t.Fatalf("purge -r failed: %v", err)
	}

	// Conflict protection: existing .deb named clash-app cannot be overwritten by AppImage.
	clashDeb := makeTestDeb(t, "clash-app", "1.0-1", "", map[string]string{
		"./usr/bin/clash-app": "#!/bin/sh\necho deb\n",
	})
	clashImg := filepath.Join(base, "clash-app-2.0.0-x86_64.AppImage")
	_ = os.WriteFile(clashImg, makeTestType2AppImage(t, []testSqfsSpec{
		{Path: "AppRun", Mode: 0o755, Data: []byte("#!/bin/sh\necho appimage\n")},
	}), 0o755)
	if out, err := runCLI("install", clashDeb); err != nil {
		t.Fatalf("install clashDeb: %v\n%s", err, out)
	}
	if _, err := runCLI("install", clashImg); err == nil || !strings.Contains(err.Error(), "already installed as a .deb") {
		t.Fatalf("expected .deb conflict error, got: %v", err)
	}

	// Overriding --name resolves conflict; mixed .deb + AppImage install also succeeds.
	extraDeb := makeTestDeb(t, "extra-deb", "1.0-1", "", map[string]string{
		"./usr/bin/extra-deb": "#!/bin/sh\necho extra\n",
	})
	mixOut, err := runCLI("install", "--name", "clash-appimage", extraDeb, clashImg)
	if err != nil {
		t.Fatalf("mixed install failed: %v\n%s", err, mixOut)
	}
	listOut, err := runCLI("list")
	if err != nil || !strings.Contains(listOut, "extra-deb") || !strings.Contains(listOut, "clash-appimage") {
		t.Fatalf("expected both mixed packages in list, got (%q, %v)", listOut, err)
	}
}
