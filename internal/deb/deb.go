package deb

import (
	"archive/tar"
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// ControlArchive holds all metadata parsed from a .deb's control.tar.* member.
type ControlArchive struct {
	Meta      PackageMeta
	Conffiles []string
	Scripts   map[string][]byte // preinst, postinst, prerm, postrm, triggers, shlibs, symbols
}

// PackageFile represents an inspected .deb package on disk.
type PackageFile struct {
	Path          string
	FormatVersion string
	Control       ControlArchive
	MaxGlibc      string
	ProvidedGlibc string
}

// InspectFile parses a .deb file's metadata and checks ELF GLIBC requirements in data.tar.*.
func InspectFile(debPath string) (PackageFile, error) {
	return inspectFile(debPath, true)
}

// InspectControlFile parses only control.tar.* metadata from a .deb file without scanning data.tar.*.
func InspectControlFile(debPath string) (PackageFile, error) {
	return inspectFile(debPath, false)
}

// InspectControlReader parses only control.tar.* metadata from a .deb stream without scanning data.tar.*.
func InspectControlReader(r io.Reader) (PackageFile, error) {
	return inspectReader(r, "<stream>", false)
}

func inspectFile(debPath string, scanData bool) (PackageFile, error) {
	f, err := os.Open(debPath)
	if err != nil {
		return PackageFile{}, fmt.Errorf("open deb %s: %w", debPath, err)
	}
	defer f.Close()
	return inspectReader(f, debPath, scanData)
}

func inspectReader(r io.Reader, label string, scanData bool) (PackageFile, error) {
	ar, err := NewArReader(bufio.NewReaderSize(r, 256*1024))
	if err != nil {
		return PackageFile{}, fmt.Errorf("read ar %s: %w", label, err)
	}

	pkg := PackageFile{Path: label}
	var gotControl bool

	for {
		hdr, err := ar.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return PackageFile{}, fmt.Errorf("iterate ar %s: %w", label, err)
		}

		switch {
		case hdr.Name == "debian-binary":
			raw, err := io.ReadAll(ar)
			if err != nil {
				return PackageFile{}, fmt.Errorf("read debian-binary: %w", err)
			}
			pkg.FormatVersion = strings.TrimSpace(string(raw))
		case strings.HasPrefix(hdr.Name, "control.tar"):
			ctrl, err := parseControlTar(hdr.Name, ar)
			if err != nil {
				return PackageFile{}, fmt.Errorf("parse %s in %s: %w", hdr.Name, label, err)
			}
			pkg.Control = ctrl
			gotControl = true
			if !scanData {
				return pkg, nil
			}
		case strings.HasPrefix(hdr.Name, "data.tar") && scanData:
			maxGlibc, providedGlibc, err := scanDataTarGlibc(hdr.Name, ar)
			if err != nil {
				return PackageFile{}, fmt.Errorf("scan %s in %s: %w", hdr.Name, label, err)
			}
			pkg.MaxGlibc = maxGlibc
			pkg.ProvidedGlibc = providedGlibc
		}
	}

	if !gotControl {
		return PackageFile{}, fmt.Errorf("%s is missing control.tar.* member", label)
	}
	return pkg, nil
}

// ExtractResult summarizes what was extracted from a .deb into a rootfs.
type ExtractResult struct {
	Files    []string
	MaxGlibc string
}

// ExtractData extracts a .deb file's data.tar.* payload into rootfsDir safely.
func ExtractData(debPath, rootfsDir string) (ExtractResult, error) {
	f, err := os.Open(debPath)
	if err != nil {
		return ExtractResult{}, fmt.Errorf("open deb %s: %w", debPath, err)
	}
	defer f.Close()

	ar, err := NewArReader(bufio.NewReaderSize(f, 256*1024))
	if err != nil {
		return ExtractResult{}, fmt.Errorf("read ar %s: %w", debPath, err)
	}

	for {
		hdr, err := ar.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return ExtractResult{}, fmt.Errorf("iterate ar %s: %w", debPath, err)
		}
		if strings.HasPrefix(hdr.Name, "data.tar") {
			return extractDataTar(hdr.Name, ar, rootfsDir)
		}
	}
	return ExtractResult{}, fmt.Errorf("%s is missing data.tar.* member", debPath)
}

func parseControlTar(memberName string, r io.Reader) (ControlArchive, error) {
	stream, err := OpenTarStream(memberName, r)
	if err != nil {
		return ControlArchive{}, err
	}
	defer stream.Close()

	tr := tar.NewReader(stream)
	out := ControlArchive{
		Scripts: make(map[string][]byte),
	}
	var gotControl bool

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return ControlArchive{}, fmt.Errorf("read control tar: %w", err)
		}
		if hdr.Typeflag == tar.TypeDir {
			continue
		}

		name := strings.TrimPrefix(path.Clean(hdr.Name), "./")
		data, err := io.ReadAll(tr)
		if err != nil {
			return ControlArchive{}, fmt.Errorf("read control entry %s: %w", name, err)
		}

		switch name {
		case "control":
			stanzas, err := ParseStanzas(bytes.NewReader(data))
			if err != nil {
				return ControlArchive{}, fmt.Errorf("parse control file: %w", err)
			}
			if len(stanzas) == 0 {
				return ControlArchive{}, fmt.Errorf("empty control file")
			}
			meta, err := MetaFromStanza(stanzas[0])
			if err != nil {
				return ControlArchive{}, err
			}
			out.Meta = meta
			gotControl = true
		case "conffiles":
			for _, line := range strings.Split(string(data), "\n") {
				line = strings.TrimSpace(line)
				if line != "" {
					out.Conffiles = append(out.Conffiles, line)
				}
			}
		default:
			out.Scripts[name] = data
		}
	}

	if !gotControl {
		return ControlArchive{}, fmt.Errorf("control file not found inside %s", memberName)
	}
	return out, nil
}

func scanDataTarGlibc(memberName string, r io.Reader) (string, string, error) {
	stream, err := OpenTarStream(memberName, r)
	if err != nil {
		return "", "", err
	}
	defer stream.Close()

	tr := tar.NewReader(stream)
	var maxGlibc string
	var providedGlibc string
	var hdrBuf [4]byte

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", "", fmt.Errorf("read data tar: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg || hdr.Size < 64 {
			continue
		}

		if _, err := io.ReadFull(tr, hdrBuf[:]); err != nil {
			continue
		}
		if string(hdrBuf[:]) != "\x7fELF" {
			continue
		}

		rest, err := io.ReadAll(tr)
		if err != nil {
			return "", "", fmt.Errorf("read elf entry %s: %w", hdr.Name, err)
		}
		full := make([]byte, 4+len(rest))
		copy(full[:4], hdrBuf[:])
		copy(full[4:], rest)

		var info ELFInfo
		var isELF bool
		if path.Base(path.Clean(hdr.Name)) == "libc.so.6" {
			info, isELF, err = InspectLibcELF(bytes.NewReader(full))
		} else {
			info, isELF, err = InspectELF(bytes.NewReader(full))
		}
		if err == nil && isELF {
			if info.RequiredGLIBC != "" && CompareGlibcTags(info.RequiredGLIBC, maxGlibc) > 0 {
				maxGlibc = info.RequiredGLIBC
			}
			if info.ProvidedGLIBC != "" && CompareGlibcTags(info.ProvidedGLIBC, providedGlibc) > 0 {
				providedGlibc = info.ProvidedGLIBC
			}
		}
	}
	return maxGlibc, providedGlibc, nil
}

func extractDataTar(memberName string, r io.Reader, rootfsDir string) (ExtractResult, error) {
	stream, err := OpenTarStream(memberName, r)
	if err != nil {
		return ExtractResult{}, err
	}
	defer stream.Close()

	absRoot, err := filepath.Abs(rootfsDir)
	if err != nil {
		return ExtractResult{}, fmt.Errorf("resolve rootfs path: %w", err)
	}
	if err := os.MkdirAll(absRoot, 0o755); err != nil {
		return ExtractResult{}, fmt.Errorf("create rootfs dir: %w", err)
	}

	tr := tar.NewReader(stream)
	var res ExtractResult

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return ExtractResult{}, fmt.Errorf("read data tar: %w", err)
		}

		rel, err := sanitizeTarPath(hdr.Name)
		if err != nil {
			return ExtractResult{}, err
		}
		if rel == "" || rel == "." {
			continue
		}

		dest, err := resolveInRootFS(absRoot, rel, hdr.Typeflag == tar.TypeDir)
		if err != nil {
			return ExtractResult{}, fmt.Errorf("resolve path %q: %w", hdr.Name, err)
		}
		if !isWithinRoot(absRoot, dest) {
			return ExtractResult{}, fmt.Errorf("unsafe tar path escapes rootfs: %q", hdr.Name)
		}

		dpkgPath := "/" + rel
		res.Files = append(res.Files, dpkgPath)

		switch hdr.Typeflag {
		case tar.TypeDir:
			mode := os.FileMode(hdr.Mode) & os.ModePerm
			if mode == 0 {
				mode = 0o755
			}
			// Ensure user-writable directories in rootless mode.
			if err := os.MkdirAll(dest, mode|0o700); err != nil {
				return ExtractResult{}, fmt.Errorf("mkdir %s: %w", dest, err)
			}

		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
				return ExtractResult{}, fmt.Errorf("mkdir parent for %s: %w", dest, err)
			}
			// Remove existing file/symlink before replacing.
			_ = os.RemoveAll(dest)

			mode := os.FileMode(hdr.Mode) & os.ModePerm
			if mode == 0 {
				mode = 0o644
			}
			out, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode|0o200)
			if err != nil {
				return ExtractResult{}, fmt.Errorf("create %s: %w", dest, err)
			}
			if _, err := io.Copy(out, tr); err != nil {
				_ = out.Close()
				return ExtractResult{}, fmt.Errorf("write %s: %w", dest, err)
			}
			if err := out.Close(); err != nil {
				return ExtractResult{}, fmt.Errorf("close %s: %w", dest, err)
			}

		case tar.TypeSymlink:
			if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
				return ExtractResult{}, fmt.Errorf("mkdir parent for symlink %s: %w", dest, err)
			}
			if info, err := os.Lstat(dest); err == nil && info.IsDir() {
				// Preserve files already extracted into a pre-usrmerge directory (e.g. /lib -> usr/lib).
				targetHost, rErr := resolveSymlinkTargetInRootFS(absRoot, filepath.Dir(dest), hdr.Linkname)
				if rErr == nil && targetHost != dest {
					if mErr := mergeDirInto(dest, targetHost); mErr != nil {
						return ExtractResult{}, fmt.Errorf("merge %s into %s: %w", dest, targetHost, mErr)
					}
				}
			}
			_ = os.RemoveAll(dest)
			if err := os.Symlink(hdr.Linkname, dest); err != nil {
				return ExtractResult{}, fmt.Errorf("symlink %s -> %s: %w", dest, hdr.Linkname, err)
			}

		case tar.TypeLink:
			linkRel, err := sanitizeTarPath(hdr.Linkname)
			if err != nil {
				return ExtractResult{}, err
			}
			target, err := resolveInRootFS(absRoot, linkRel, false)
			if err != nil {
				return ExtractResult{}, fmt.Errorf("resolve hardlink target %q: %w", hdr.Linkname, err)
			}
			if !isWithinRoot(absRoot, target) {
				return ExtractResult{}, fmt.Errorf("unsafe hardlink target %q", hdr.Linkname)
			}
			if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
				return ExtractResult{}, fmt.Errorf("mkdir parent for hardlink %s: %w", dest, err)
			}
			_ = os.RemoveAll(dest)
			if err := os.Link(target, dest); err != nil {
				return ExtractResult{}, fmt.Errorf("hardlink %s -> %s: %w", dest, target, err)
			}

		default:
			// FIFO, char/block devices cannot be created without root; skip safely.
		}
	}

	return res, nil
}

func sanitizeTarPath(raw string) (string, error) {
	cleaned := path.Clean("/" + strings.TrimPrefix(raw, "./"))
	cleaned = strings.TrimPrefix(cleaned, "/")
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("tar path traversal detected: %q", raw)
	}
	return cleaned, nil
}

func isWithinRoot(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// resolveInRootFS resolves a slash-separated path relative to absRoot while expanding
// symlinks strictly within absRoot so absolute symlinks (e.g. /lib -> /usr/lib) never escape to the host.
func resolveInRootFS(absRoot, rel string, followLeaf bool) (string, error) {
	var queue []string
	for _, p := range strings.Split(rel, "/") {
		if p != "" && p != "." {
			queue = append(queue, p)
		}
	}
	var cur []string
	linksRemaining := 40

	for len(queue) > 0 {
		part := queue[0]
		queue = queue[1:]

		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			if len(cur) > 0 {
				cur = cur[:len(cur)-1]
			}
			continue
		}

		isLeaf := len(queue) == 0
		candidate := filepath.Join(append([]string{absRoot}, append(cur, part)...)...)
		if !isLeaf || followLeaf {
			if info, err := os.Lstat(candidate); err == nil && info.Mode()&os.ModeSymlink != 0 {
				target, rErr := os.Readlink(candidate)
				if rErr == nil {
					linksRemaining--
					if linksRemaining < 0 {
						return "", fmt.Errorf("too many symlinks resolving %q", rel)
					}
					var expanded []string
					if strings.HasPrefix(target, "/") {
						cur = nil
						target = strings.TrimPrefix(target, "/")
					}
					for _, tp := range strings.Split(filepath.ToSlash(target), "/") {
						if tp != "" && tp != "." {
							expanded = append(expanded, tp)
						}
					}
					queue = append(expanded, queue...)
					continue
				}
			}
		}
		cur = append(cur, part)
	}

	if len(cur) == 0 {
		return absRoot, nil
	}
	return filepath.Join(append([]string{absRoot}, cur...)...), nil
}

func resolveSymlinkTargetInRootFS(absRoot, parentHostDir, linkTarget string) (string, error) {
	if strings.HasPrefix(linkTarget, "/") {
		return resolveInRootFS(absRoot, strings.TrimPrefix(linkTarget, "/"), true)
	}
	relParent, err := filepath.Rel(absRoot, parentHostDir)
	if err != nil {
		return "", err
	}
	joined := path.Join(filepath.ToSlash(relParent), filepath.ToSlash(linkTarget))
	return resolveInRootFS(absRoot, strings.TrimPrefix(joined, "./"), true)
}

func mergeDirInto(srcDir, dstDir string) error {
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return err
	}
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		srcPath := filepath.Join(srcDir, entry.Name())
		dstPath := filepath.Join(dstDir, entry.Name())
		info, lErr := os.Lstat(dstPath)
		if entry.IsDir() && lErr == nil && info.IsDir() {
			if err := mergeDirInto(srcPath, dstPath); err != nil {
				return err
			}
			continue
		}
		if lErr == nil {
			_ = os.RemoveAll(dstPath)
		}
		if err := os.Rename(srcPath, dstPath); err != nil {
			return err
		}
	}
	return os.Remove(srcDir)
}
