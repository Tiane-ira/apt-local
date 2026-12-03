package deb

import (
	"archive/tar"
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
}

// InspectFile parses a .deb file's metadata and optionally checks ELF GLIBC requirements.
func InspectFile(debPath string) (PackageFile, error) {
	f, err := os.Open(debPath)
	if err != nil {
		return PackageFile{}, fmt.Errorf("open deb %s: %w", debPath, err)
	}
	defer f.Close()

	ar, err := NewArReader(f)
	if err != nil {
		return PackageFile{}, fmt.Errorf("read ar %s: %w", debPath, err)
	}

	pkg := PackageFile{Path: debPath}
	var gotControl bool

	for {
		hdr, err := ar.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return PackageFile{}, fmt.Errorf("iterate ar %s: %w", debPath, err)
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
				return PackageFile{}, fmt.Errorf("parse %s in %s: %w", hdr.Name, debPath, err)
			}
			pkg.Control = ctrl
			gotControl = true
		case strings.HasPrefix(hdr.Name, "data.tar"):
			maxGlibc, err := scanDataTarGlibc(hdr.Name, ar)
			if err != nil {
				return PackageFile{}, fmt.Errorf("scan %s in %s: %w", hdr.Name, debPath, err)
			}
			pkg.MaxGlibc = maxGlibc
		}
	}

	if !gotControl {
		return PackageFile{}, fmt.Errorf("%s is missing control.tar.* member", debPath)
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

	ar, err := NewArReader(f)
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

func scanDataTarGlibc(memberName string, r io.Reader) (string, error) {
	stream, err := OpenTarStream(memberName, r)
	if err != nil {
		return "", err
	}
	defer stream.Close()

	tr := tar.NewReader(stream)
	var maxGlibc string
	var hdrBuf [4]byte

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", fmt.Errorf("read data tar: %w", err)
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
			return "", fmt.Errorf("read elf entry %s: %w", hdr.Name, err)
		}
		full := make([]byte, 4+len(rest))
		copy(full[:4], hdrBuf[:])
		copy(full[4:], rest)

		info, isELF, err := InspectELF(bytes.NewReader(full))
		if err == nil && isELF && info.RequiredGLIBC != "" {
			if CompareGlibcTags(info.RequiredGLIBC, maxGlibc) > 0 {
				maxGlibc = info.RequiredGLIBC
			}
		}
	}
	return maxGlibc, nil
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

		dest := filepath.Join(absRoot, filepath.FromSlash(rel))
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

			if f, err := os.Open(dest); err == nil {
				info, isELF, err := InspectELF(f)
				_ = f.Close()
				if err == nil && isELF && info.RequiredGLIBC != "" {
					if CompareGlibcTags(info.RequiredGLIBC, res.MaxGlibc) > 0 {
						res.MaxGlibc = info.RequiredGLIBC
					}
				}
			}

		case tar.TypeSymlink:
			if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
				return ExtractResult{}, fmt.Errorf("mkdir parent for symlink %s: %w", dest, err)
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
			target := filepath.Join(absRoot, filepath.FromSlash(linkRel))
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
