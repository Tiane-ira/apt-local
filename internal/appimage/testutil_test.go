package appimage

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"io/fs"
	"path"
	"sort"
	"strings"
	"testing"
)

type sqfsEntrySpec struct {
	Path    string
	Mode    fs.FileMode
	Data    []byte
	Symlink string
}

// buildMinimalType2AppImage constructs a valid x86_64 Type 2 AppImage binary
// containing an ELF64 header with "AI\x02" e_ident magic followed by a SquashFS v4 image.
func buildMinimalType2AppImage(t *testing.T, specs []sqfsEntrySpec) []byte {
	t.Helper()
	elfStub := buildTestELF64Stub(elf.EM_X86_64, true)
	sqfs := buildMinimalSquashFS(t, specs)
	out := make([]byte, 0, len(elfStub)+len(sqfs))
	out = append(out, elfStub...)
	out = append(out, sqfs...)
	return out
}

func buildTestELF64Stub(machine elf.Machine, type2 bool) []byte {
	// 64-byte ELF64 header + 1 section header (64 bytes) so e_shoff + e_shnum*e_shentsize = 128.
	buf := make([]byte, 128)
	copy(buf[0:4], elfMagic)
	buf[4] = byte(elf.ELFCLASS64)
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = byte(elf.EV_CURRENT)
	if type2 {
		copy(buf[8:11], appImageType2Header)
	}
	binary.LittleEndian.PutUint16(buf[16:18], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint16(buf[18:20], uint16(machine))
	binary.LittleEndian.PutUint32(buf[20:24], 1)
	binary.LittleEndian.PutUint64(buf[40:48], 64) // e_shoff
	binary.LittleEndian.PutUint16(buf[52:54], 64) // e_ehsize
	binary.LittleEndian.PutUint16(buf[58:60], 64) // e_shentsize
	binary.LittleEndian.PutUint16(buf[60:62], 1)  // e_shnum
	return buf
}

// buildMinimalSquashFS builds a valid SquashFS v4.0 image with uncompressed metadata and data blocks.
func buildMinimalSquashFS(t *testing.T, specs []sqfsEntrySpec) []byte {
	t.Helper()

	const (
		blockSize      = uint32(131072)
		blockLog       = uint16(17)
		uncompDataFlag = uint32(1 << 24)
		noFrag         = uint32(0xFFFFFFFF)
	)

	type node struct {
		name     string
		isDir    bool
		isSym    bool
		mode     uint16
		data     []byte
		symlink  string
		children map[string]*node
		inodeNum uint32
		inodeOff uint16
		dirOff   uint16
		dirSize  uint16
		dataPos  uint64
		dataBlk  uint32
	}

	root := &node{
		isDir:    true,
		mode:     0o755,
		children: make(map[string]*node),
	}

	ensureDir := func(parts []string) *node {
		cur := root
		for _, p := range parts {
			if p == "" || p == "." {
				continue
			}
			ch, ok := cur.children[p]
			if !ok {
				ch = &node{
					name:     p,
					isDir:    true,
					mode:     0o755,
					children: make(map[string]*node),
				}
				cur.children[p] = ch
			}
			cur = ch
		}
		return cur
	}

	for _, sp := range specs {
		clean := strings.TrimPrefix(path.Clean("/"+sp.Path), "/")
		if clean == "" || clean == "." {
			continue
		}
		dirPart := path.Dir(clean)
		base := path.Base(clean)
		parent := ensureDir(strings.Split(dirPart, "/"))
		mode := uint16(sp.Mode.Perm())
		if sp.Mode&fs.ModeDir != 0 {
			if mode == 0 {
				mode = 0o755
			}
			ch := ensureDir(strings.Split(clean, "/"))
			ch.mode = mode
			continue
		}
		if sp.Symlink != "" || sp.Mode&fs.ModeSymlink != 0 {
			if mode == 0 {
				mode = 0o777
			}
			parent.children[base] = &node{
				name:    base,
				isSym:   true,
				mode:    mode,
				symlink: sp.Symlink,
			}
			continue
		}
		if mode == 0 {
			mode = 0o644
		}
		parent.children[base] = &node{
			name: base,
			mode: mode,
			data: sp.Data,
		}
	}

	// Flatten nodes post-order so child inodes/dirs exist before parents.
	var allNodes []*node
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
		allNodes = append(allNodes, n)
	}
	collect(root)

	for i, n := range allNodes {
		n.inodeNum = uint32(i + 1)
	}

	// Reserve 96-byte superblock at start, followed by raw file data blocks.
	var img bytes.Buffer
	img.Write(make([]byte, squashFSSuperSize))

	for _, n := range allNodes {
		if !n.isDir && !n.isSym && len(n.data) > 0 {
			n.dataPos = uint64(img.Len())
			n.dataBlk = uint32(len(n.data)) | uncompDataFlag
			img.Write(n.data)
		}
	}

	// Build raw directory table first (all metadata kept in a single uncompressed block < 8192 bytes).
	// Each directory writes its children sorted by name, and records dirOff/dirSize on the dir node.
	var dirMetaRaw bytes.Buffer
	for _, n := range allNodes {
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

		// Single directory header: count-1, start_block=0, parent/base inode_num.
		var dh [12]byte
		binary.LittleEndian.PutUint32(dh[0:4], uint32(len(names)-1))
		binary.LittleEndian.PutUint32(dh[4:8], 0)
		binary.LittleEndian.PutUint32(dh[8:12], allNodes[0].inodeNum)
		dirMetaRaw.Write(dh[:])

		for _, k := range names {
			ch := n.children[k]
			var inoType uint16 = 2 // Fil
			if ch.isDir {
				inoType = 1 // Dir
			} else if ch.isSym {
				inoType = 3 // Sym
			}
			var de [8]byte
			// Offset will be patched after inode table offsets are assigned? We haven't written inodes yet!
			// Actually we CAN write inodes first? No, dir inode needs dirOff/dirSize, and dir entry needs inodeOff.
			// Break the cycle easily: compute dirOff/dirSize now (fixed size!), write inodes, then patch de.Offset!
			binary.LittleEndian.PutUint16(de[0:2], 0) // placeholder
			binary.LittleEndian.PutUint16(de[2:4], uint16(int16(int32(ch.inodeNum)-int32(allNodes[0].inodeNum))))
			binary.LittleEndian.PutUint16(de[4:6], inoType)
			binary.LittleEndian.PutUint16(de[6:8], uint16(len(k)-1))
			dirMetaRaw.Write(de[:])
			dirMetaRaw.WriteString(k)
		}
		n.dirSize = uint16(dirMetaRaw.Len()) - n.dirOff + 3
	}

	// Write inode table (single uncompressed metadata block).
	var inodeMetaRaw bytes.Buffer
	for _, n := range allNodes {
		n.inodeOff = uint16(inodeMetaRaw.Len())
		var hdr [16]byte
		var typ uint16 = 2
		if n.isDir {
			typ = 1
		} else if n.isSym {
			typ = 3
		}
		binary.LittleEndian.PutUint16(hdr[0:2], typ)
		binary.LittleEndian.PutUint16(hdr[2:4], n.mode)
		binary.LittleEndian.PutUint32(hdr[12:16], n.inodeNum)
		inodeMetaRaw.Write(hdr[:])

		switch typ {
		case 1: // Dir
			var d [16]byte
			binary.LittleEndian.PutUint32(d[0:4], 0)
			binary.LittleEndian.PutUint32(d[4:8], uint32(len(n.children)+2))
			binary.LittleEndian.PutUint16(d[8:10], n.dirSize)
			binary.LittleEndian.PutUint16(d[10:12], n.dirOff)
			binary.LittleEndian.PutUint32(d[12:16], root.inodeNum)
			inodeMetaRaw.Write(d[:])
		case 2: // Fil
			var f [16]byte
			binary.LittleEndian.PutUint32(f[0:4], uint32(n.dataPos))
			binary.LittleEndian.PutUint32(f[4:8], noFrag)
			binary.LittleEndian.PutUint32(f[8:12], 0)
			binary.LittleEndian.PutUint32(f[12:16], uint32(len(n.data)))
			inodeMetaRaw.Write(f[:])
			if len(n.data) > 0 {
				var blk [4]byte
				binary.LittleEndian.PutUint32(blk[:], n.dataBlk)
				inodeMetaRaw.Write(blk[:])
			}
		case 3: // Sym
			var s [8]byte
			binary.LittleEndian.PutUint32(s[0:4], 1)
			binary.LittleEndian.PutUint32(s[4:8], uint32(len(n.symlink)))
			inodeMetaRaw.Write(s[:])
			inodeMetaRaw.WriteString(n.symlink)
		}
	}

	// Patch directory entry inode offsets in dirMetaRaw.
	dirBytes := dirMetaRaw.Bytes()
	for _, n := range allNodes {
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
			ch := n.children[k]
			binary.LittleEndian.PutUint16(dirBytes[pos:pos+2], ch.inodeOff)
			pos += 8 + len(k)
		}
	}

	if inodeMetaRaw.Len() >= 8192 || dirMetaRaw.Len() >= 8192 {
		t.Fatalf("synthetic squashfs metadata exceeded single block: inodes=%d dirs=%d", inodeMetaRaw.Len(), dirMetaRaw.Len())
	}

	writeMetaBlock := func(raw []byte) uint64 {
		start := uint64(img.Len())
		var hdr [2]byte
		binary.LittleEndian.PutUint16(hdr[:], uint16(len(raw))|0x8000)
		img.Write(hdr[:])
		img.Write(raw)
		return start
	}

	inodeTableStart := writeMetaBlock(inodeMetaRaw.Bytes())
	dirTableStart := writeMetaBlock(dirBytes)

	// ID table: one metadata block with uint32(0) + pointer table.
	var idRaw [4]byte
	idBlockPos := writeMetaBlock(idRaw[:])
	idTableStart := uint64(img.Len())
	var idPtr [8]byte
	binary.LittleEndian.PutUint64(idPtr[:], idBlockPos)
	img.Write(idPtr[:])

	totalSize := uint64(img.Len())
	out := img.Bytes()

	// Write 96-byte SquashFS v4 superblock.
	binary.LittleEndian.PutUint32(out[0:4], 0x73717368) // hsqs
	binary.LittleEndian.PutUint32(out[4:8], uint32(len(allNodes)))
	binary.LittleEndian.PutUint32(out[8:12], 1700000000)
	binary.LittleEndian.PutUint32(out[12:16], blockSize)
	binary.LittleEndian.PutUint32(out[16:20], 0)          // frag_count
	binary.LittleEndian.PutUint16(out[20:22], 6)          // comp_type: zstd
	binary.LittleEndian.PutUint16(out[22:24], blockLog)   // block_log
	binary.LittleEndian.PutUint16(out[24:26], 0x021b)     // flags: uncompressed inodes/data/frags + no_fragments + no_xattrs
	binary.LittleEndian.PutUint16(out[26:28], 1)          // id_count
	binary.LittleEndian.PutUint16(out[28:30], 4)          // s_major
	binary.LittleEndian.PutUint16(out[30:32], 0)          // s_minor
	binary.LittleEndian.PutUint64(out[32:40], uint64(root.inodeOff))
	binary.LittleEndian.PutUint64(out[40:48], totalSize)
	binary.LittleEndian.PutUint64(out[48:56], idTableStart)
	binary.LittleEndian.PutUint64(out[56:64], 0xFFFFFFFFFFFFFFFF) // xattr_table_start
	binary.LittleEndian.PutUint64(out[64:72], inodeTableStart)
	binary.LittleEndian.PutUint64(out[72:80], dirTableStart)
	binary.LittleEndian.PutUint64(out[80:88], 0xFFFFFFFFFFFFFFFF) // frag_table_start
	binary.LittleEndian.PutUint64(out[88:96], 0xFFFFFFFFFFFFFFFF) // export_table_start

	return out
}
