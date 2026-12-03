package repo

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"

	"github.com/apt-local/apt-local/internal/deb"
)

// Source represents one APT repository entry (e.g., "deb http://deb.debian.org/debian bookworm main").
type Source struct {
	URI        string
	Suite      string
	Components []string
	Arch       string
	Trusted    bool
}

// IndexEntry represents one package record parsed from a Debian Packages index.
type IndexEntry struct {
	Meta      deb.PackageMeta
	BaseURI   string
	Filename  string
	Size      int64
	SHA256    string
	RawStanza string
}

// ClientOptions configures repository fetching and signature verification.
type ClientOptions struct {
	HTTPClient    *http.Client
	KeyringPaths  []string
	AllowUnsigned bool
	InsecureTLS   bool
}

// PresetSources returns standard Debian/Ubuntu amd64 repository sources for a given codename.
func PresetSources(distro string) ([]Source, error) {
	switch strings.ToLower(strings.TrimSpace(distro)) {
	case "bookworm":
		return []Source{
			{URI: "http://deb.debian.org/debian", Suite: "bookworm", Components: []string{"main", "contrib", "non-free-firmware"}, Arch: "amd64"},
			{URI: "http://deb.debian.org/debian", Suite: "bookworm-updates", Components: []string{"main", "contrib", "non-free-firmware"}, Arch: "amd64"},
			{URI: "http://security.debian.org/debian-security", Suite: "bookworm-security", Components: []string{"main", "contrib", "non-free-firmware"}, Arch: "amd64"},
		}, nil
	case "bullseye":
		return []Source{
			{URI: "http://deb.debian.org/debian", Suite: "bullseye", Components: []string{"main", "contrib"}, Arch: "amd64"},
			{URI: "http://security.debian.org/debian-security", Suite: "bullseye-security", Components: []string{"main", "contrib"}, Arch: "amd64"},
		}, nil
	case "trixie":
		return []Source{
			{URI: "http://deb.debian.org/debian", Suite: "trixie", Components: []string{"main", "contrib", "non-free-firmware"}, Arch: "amd64"},
		}, nil
	case "jammy":
		return []Source{
			{URI: "http://archive.ubuntu.com/ubuntu", Suite: "jammy", Components: []string{"main", "universe", "restricted", "multiverse"}, Arch: "amd64"},
			{URI: "http://archive.ubuntu.com/ubuntu", Suite: "jammy-updates", Components: []string{"main", "universe", "restricted", "multiverse"}, Arch: "amd64"},
			{URI: "http://security.ubuntu.com/ubuntu", Suite: "jammy-security", Components: []string{"main", "universe", "restricted", "multiverse"}, Arch: "amd64"},
		}, nil
	case "noble":
		return []Source{
			{URI: "http://archive.ubuntu.com/ubuntu", Suite: "noble", Components: []string{"main", "universe", "restricted", "multiverse"}, Arch: "amd64"},
			{URI: "http://archive.ubuntu.com/ubuntu", Suite: "noble-updates", Components: []string{"main", "universe", "restricted", "multiverse"}, Arch: "amd64"},
			{URI: "http://security.ubuntu.com/ubuntu", Suite: "noble-security", Components: []string{"main", "universe", "restricted", "multiverse"}, Arch: "amd64"},
		}, nil
	case "focal":
		return []Source{
			{URI: "http://archive.ubuntu.com/ubuntu", Suite: "focal", Components: []string{"main", "universe"}, Arch: "amd64"},
			{URI: "http://security.ubuntu.com/ubuntu", Suite: "focal-security", Components: []string{"main", "universe"}, Arch: "amd64"},
		}, nil
	default:
		return nil, fmt.Errorf("unknown distro preset %q (supported: bookworm, bullseye, trixie, focal, jammy, noble)", distro)
	}
}

// ParseSourceLine parses a single-line APT sources.list entry ("deb [trusted=yes] http://... suite comp1 comp2").
func ParseSourceLine(line string) (Source, error) {
	if idx := strings.IndexByte(line, '#'); idx >= 0 {
		line = line[:idx]
	}
	fields := strings.Fields(line)
	if len(fields) < 4 || fields[0] != "deb" {
		return Source{}, fmt.Errorf("expected 'deb <uri> <suite> <components...>', got %q", line)
	}

	var src Source
	src.Arch = "amd64"
	i := 1
	if strings.HasPrefix(fields[i], "[") {
		var optBuf []string
		for i < len(fields) {
			optBuf = append(optBuf, fields[i])
			if strings.HasSuffix(fields[i], "]") {
				i++
				break
			}
			i++
		}
		optStr := strings.TrimSuffix(strings.TrimPrefix(strings.Join(optBuf, " "), "["), "]")
		for _, kv := range strings.Fields(optStr) {
			if strings.EqualFold(kv, "trusted=yes") {
				src.Trusted = true
			} else if strings.HasPrefix(kv, "arch=") {
				src.Arch = strings.TrimPrefix(kv, "arch=")
			}
		}
	}
	if len(fields)-i < 3 {
		return Source{}, fmt.Errorf("incomplete source line %q", line)
	}
	src.URI = strings.TrimRight(fields[i], "/")
	src.Suite = fields[i+1]
	src.Components = fields[i+2:]
	return src, nil
}

// Client fetches APT indexes and packages over HTTP/HTTPS or file://.
type Client struct {
	httpClient    *http.Client
	keyring       openpgp.EntityList
	allowUnsigned bool
}

func NewClient(opts ClientOptions) (*Client, error) {
	hc := opts.HTTPClient
	if hc == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		if opts.InsecureTLS {
			tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec
		}
		hc = &http.Client{
			Timeout:   60 * time.Second,
			Transport: tr,
		}
	}

	var keyring openpgp.EntityList
	for _, p := range opts.KeyringPaths {
		entities, err := loadKeyring(p)
		if err == nil {
			keyring = append(keyring, entities...)
		}
	}

	return &Client{
		httpClient:    hc,
		keyring:       keyring,
		allowUnsigned: opts.AllowUnsigned,
	}, nil
}

func loadKeyring(path string) (openpgp.EntityList, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if el, err := openpgp.ReadKeyRing(f); err == nil {
		return el, nil
	}
	_, _ = f.Seek(0, io.SeekStart)
	return openpgp.ReadArmoredKeyRing(f)
}

// FetchSourceIndexes fetches Release/InRelease and binary-amd64 + binary-all Packages for a Source.
func (c *Client) FetchSourceIndexes(ctx context.Context, src Source) ([]IndexEntry, error) {
	arch := src.Arch
	if arch == "" {
		arch = "amd64"
	}
	distBase := fmt.Sprintf("%s/dists/%s", strings.TrimRight(src.URI, "/"), src.Suite)

	releaseBytes, err := c.fetchVerifiedRelease(ctx, distBase, src.Trusted)
	if err != nil {
		return nil, fmt.Errorf("fetch release for %s %s: %w", src.URI, src.Suite, err)
	}

	checksums := parseReleaseSHA256(releaseBytes)
	var all []IndexEntry

	for _, comp := range src.Components {
		for _, binArch := range []string{arch, "all"} {
			relPrefix := fmt.Sprintf("%s/binary-%s/Packages", comp, binArch)
			rawPkg, err := c.fetchPackagesFile(ctx, distBase, relPrefix, checksums)
			if err != nil {
				// binary-all is optional on many mirrors.
				if binArch == "all" && errors.Is(err, errNotFound) {
					continue
				}
				return nil, fmt.Errorf("fetch %s: %w", relPrefix, err)
			}
			entries, err := ParsePackagesIndex(bytes.NewReader(rawPkg), src.URI)
			if err != nil {
				return nil, fmt.Errorf("parse %s: %w", relPrefix, err)
			}
			all = append(all, entries...)
		}
	}
	return all, nil
}

var errNotFound = errors.New("not found")

func (c *Client) fetchVerifiedRelease(ctx context.Context, distBase string, trusted bool) ([]byte, error) {
	if inRel, err := c.fetchBytes(ctx, distBase+"/InRelease"); err == nil {
		block, _ := clearsign.Decode(inRel)
		if block != nil {
			if !trusted && !c.allowUnsigned && len(c.keyring) > 0 {
				if _, err := openpgp.CheckDetachedSignature(c.keyring, bytes.NewReader(block.Bytes), block.ArmoredSignature.Body, nil); err != nil {
					return nil, fmt.Errorf("InRelease signature verification failed: %w", err)
				}
			}
			return block.Plaintext, nil
		}
		if trusted || c.allowUnsigned {
			return inRel, nil
		}
		return nil, fmt.Errorf("InRelease is not clearsigned")
	}

	rel, err := c.fetchBytes(ctx, distBase+"/Release")
	if err != nil {
		return nil, err
	}
	if !trusted && !c.allowUnsigned && len(c.keyring) > 0 {
		sig, err := c.fetchBytes(ctx, distBase+"/Release.gpg")
		if err != nil {
			return nil, fmt.Errorf("fetch Release.gpg: %w", err)
		}
		if _, err := openpgp.CheckDetachedSignature(c.keyring, bytes.NewReader(rel), bytes.NewReader(sig), nil); err != nil {
			if _, aErr := openpgp.CheckArmoredDetachedSignature(c.keyring, bytes.NewReader(rel), bytes.NewReader(sig), nil); aErr != nil {
				return nil, fmt.Errorf("Release.gpg signature verification failed: %w", err)
			}
		}
	}
	return rel, nil
}

func (c *Client) fetchPackagesFile(ctx context.Context, distBase, relPrefix string, checksums map[string]string) ([]byte, error) {
	exts := []string{".xz", ".gz", ".zst", ""}
	for _, ext := range exts {
		relPath := relPrefix + ext
		expectedSum, listed := checksums[relPath]
		if len(checksums) > 0 && !listed {
			continue
		}
		data, err := c.fetchBytes(ctx, distBase+"/"+relPath)
		if err != nil {
			if errors.Is(err, errNotFound) {
				continue
			}
			return nil, err
		}
		if expectedSum != "" {
			got := sha256Hex(data)
			if got != expectedSum {
				return nil, fmt.Errorf("checksum mismatch for %s: got %s, want %s", relPath, got, expectedSum)
			}
		}
		return decompressPackages(ext, data)
	}
	return nil, errNotFound
}

func decompressPackages(ext string, data []byte) ([]byte, error) {
	switch ext {
	case "":
		return data, nil
	case ".gz":
		gr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		defer gr.Close()
		return io.ReadAll(gr)
	case ".xz":
		xr, err := xz.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		return io.ReadAll(xr)
	case ".zst":
		zr, err := zstd.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		defer zr.Close()
		return io.ReadAll(zr)
	default:
		return nil, fmt.Errorf("unsupported index compression %q", ext)
	}
}

func parseReleaseSHA256(releaseBytes []byte) map[string]string {
	out := make(map[string]string)
	scanner := bufio.NewScanner(bytes.NewReader(releaseBytes))
	inSHA256 := false
	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if strings.HasPrefix(line, "SHA256:") {
			inSHA256 = true
			continue
		}
		if inSHA256 {
			if line == "" || (line[0] != ' ' && line[0] != '\t') {
				inSHA256 = false
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 3 {
				out[fields[2]] = fields[0]
			}
		}
	}
	return out
}

// ParsePackagesIndex parses a Debian Packages stream into IndexEntry slices.
func ParsePackagesIndex(r io.Reader, baseURI string) ([]IndexEntry, error) {
	stanzas, err := deb.ParseStanzas(r)
	if err != nil {
		return nil, err
	}
	entries := make([]IndexEntry, 0, len(stanzas))
	for _, st := range stanzas {
		meta, err := deb.MetaFromStanza(st)
		if err != nil {
			return nil, err
		}
		if meta.Package == "" {
			continue
		}
		var size int64
		if s := st.Get("Size"); s != "" {
			_, _ = fmt.Sscanf(s, "%d", &size)
		}
		entries = append(entries, IndexEntry{
			Meta:     meta,
			BaseURI:  strings.TrimRight(baseURI, "/"),
			Filename: st.Get("Filename"),
			Size:     size,
			SHA256:   st.Get("SHA256"),
		})
	}
	return entries, nil
}

// DownloadEntries concurrently fetches .deb files into cacheDir with SHA256 verification.
// Returns a map from "pkg=version" -> local .deb path.
func (c *Client) DownloadEntries(ctx context.Context, entries []IndexEntry, cacheDir string, workers int) (map[string]string, error) {
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return nil, fmt.Errorf("create archives cache dir: %w", err)
	}
	if workers <= 0 {
		workers = 4
	}

	results := make(map[string]string, len(entries))
	var mu sync.Mutex
	var firstErr error
	var errOnce sync.Once

	jobs := make(chan IndexEntry, len(entries))
	for _, e := range entries {
		jobs <- e
	}
	close(jobs)

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for e := range jobs {
				if ctx.Err() != nil {
					return
				}
				destName := filepath.Base(e.Filename)
				if destName == "" || destName == "." {
					destName = fmt.Sprintf("%s_%s_%s.deb", e.Meta.Package, e.Meta.Version, e.Meta.Architecture)
				}
				destPath := filepath.Join(cacheDir, destName)
				if e.SHA256 != "" && fileSHA256Matches(destPath, e.SHA256) {
					mu.Lock()
					results[e.Meta.Package+"="+e.Meta.Version] = destPath
					mu.Unlock()
					continue
				}

				debURL := e.BaseURI + "/" + strings.TrimLeft(e.Filename, "/")
				if err := c.downloadVerifiedFile(ctx, debURL, destPath, e.SHA256); err != nil {
					errOnce.Do(func() { firstErr = err })
					return
				}
				mu.Lock()
				results[e.Meta.Package+"="+e.Meta.Version] = destPath
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	return results, nil
}

func (c *Client) downloadVerifiedFile(ctx context.Context, rawURL, destPath, expectedSHA256 string) error {
	data, err := c.fetchBytes(ctx, rawURL)
	if err != nil {
		return fmt.Errorf("download %s: %w", rawURL, err)
	}
	if expectedSHA256 != "" {
		got := sha256Hex(data)
		if got != expectedSHA256 {
			return fmt.Errorf("SHA256 mismatch for %s: got %s, want %s", rawURL, got, expectedSHA256)
		}
	}
	tmp := destPath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	return os.Rename(tmp, destPath)
}

func (c *Client) fetchBytes(ctx context.Context, rawURL string) ([]byte, error) {
	u, err := url.Parse(rawURL)
	if err == nil && u.Scheme == "file" {
		localPath := filepath.FromSlash(u.Path)
		data, rErr := os.ReadFile(localPath)
		if rErr != nil {
			if errors.Is(rErr, os.ErrNotExist) {
				return nil, errNotFound
			}
			return nil, rErr
		}
		return data, nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, errNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d for %s", resp.StatusCode, rawURL)
	}
	return io.ReadAll(resp.Body)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func fileSHA256Matches(path, expected string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false
	}
	return hex.EncodeToString(h.Sum(nil)) == expected
}
