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
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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
	ListsCacheDir string
	Logf          func(format string, args ...any)
}

// PresetSources returns standard Debian/Ubuntu amd64 repository sources for a given codename.
func PresetSources(distro string) ([]Source, error) {
	return PresetSourcesWithOptions(distro, "", false)
}

// PresetSourcesWithOptions returns standard Debian/Ubuntu amd64 sources.
// By default (mirror == "" or "tuna") it prioritizes the Tsinghua TUNA mirror for fast downloads;
// pass mirror="official" for upstream Debian/Ubuntu origins or a custom base URL.
func PresetSourcesWithOptions(distro, mirror string, mainOnly bool) ([]Source, error) {
	d := strings.ToLower(strings.TrimSpace(distro))
	m := strings.TrimRight(strings.TrimSpace(mirror), "/")

	debianURI := "https://mirrors.tuna.tsinghua.edu.cn/debian"
	debianSecURI := "https://mirrors.tuna.tsinghua.edu.cn/debian-security"
	ubuntuURI := "https://mirrors.tuna.tsinghua.edu.cn/ubuntu"
	ubuntuSecURI := "https://mirrors.tuna.tsinghua.edu.cn/ubuntu"

	switch strings.ToLower(m) {
	case "", "tuna":
		// Default Tsinghua TUNA mirror.
	case "official", "upstream":
		debianURI = "http://deb.debian.org/debian"
		debianSecURI = "http://security.debian.org/debian-security"
		ubuntuURI = "http://archive.ubuntu.com/ubuntu"
		ubuntuSecURI = "http://security.ubuntu.com/ubuntu"
	default:
		debianURI = m
		debianSecURI = m
		ubuntuURI = m
		ubuntuSecURI = m
	}

	switch d {
	case "bookworm":
		comps := []string{"main", "contrib", "non-free-firmware"}
		if mainOnly {
			comps = []string{"main"}
		}
		return []Source{
			{URI: debianURI, Suite: "bookworm", Components: comps, Arch: "amd64"},
			{URI: debianURI, Suite: "bookworm-updates", Components: comps, Arch: "amd64"},
			{URI: debianSecURI, Suite: "bookworm-security", Components: comps, Arch: "amd64"},
		}, nil
	case "bullseye":
		comps := []string{"main", "contrib"}
		if mainOnly {
			comps = []string{"main"}
		}
		return []Source{
			{URI: debianURI, Suite: "bullseye", Components: comps, Arch: "amd64"},
			{URI: debianSecURI, Suite: "bullseye-security", Components: comps, Arch: "amd64"},
		}, nil
	case "trixie":
		comps := []string{"main", "contrib", "non-free-firmware"}
		if mainOnly {
			comps = []string{"main"}
		}
		return []Source{
			{URI: debianURI, Suite: "trixie", Components: comps, Arch: "amd64"},
		}, nil
	case "jammy":
		comps := []string{"main", "universe", "restricted", "multiverse"}
		if mainOnly {
			comps = []string{"main"}
		}
		return []Source{
			{URI: ubuntuURI, Suite: "jammy", Components: comps, Arch: "amd64"},
			{URI: ubuntuURI, Suite: "jammy-updates", Components: comps, Arch: "amd64"},
			{URI: ubuntuSecURI, Suite: "jammy-security", Components: comps, Arch: "amd64"},
		}, nil
	case "noble":
		comps := []string{"main", "universe", "restricted", "multiverse"}
		if mainOnly {
			comps = []string{"main"}
		}
		return []Source{
			{URI: ubuntuURI, Suite: "noble", Components: comps, Arch: "amd64"},
			{URI: ubuntuURI, Suite: "noble-updates", Components: comps, Arch: "amd64"},
			{URI: ubuntuSecURI, Suite: "noble-security", Components: comps, Arch: "amd64"},
		}, nil
	case "focal":
		comps := []string{"main", "universe"}
		if mainOnly {
			comps = []string{"main"}
		}
		return []Source{
			{URI: ubuntuURI, Suite: "focal", Components: comps, Arch: "amd64"},
			{URI: ubuntuSecURI, Suite: "focal-security", Components: comps, Arch: "amd64"},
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
	listsCacheDir string
	logf          func(format string, args ...any)
}

func NewClient(opts ClientOptions) (*Client, error) {
	hc := opts.HTTPClient
	if hc == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.DialContext = (&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext
		tr.TLSHandshakeTimeout = 30 * time.Second
		tr.ResponseHeaderTimeout = 60 * time.Second
		tr.IdleConnTimeout = 90 * time.Second
		if opts.InsecureTLS {
			tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec
		}
		hc = &http.Client{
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
		listsCacheDir: opts.ListsCacheDir,
		logf:          opts.Logf,
	}, nil
}

func (c *Client) log(format string, args ...any) {
	if c.logf != nil {
		c.logf(format, args...)
	}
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
	c.log("[repo] fetching Release: %s (%s)", distBase, strings.Join(src.Components, ","))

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
			c.log("[repo] loaded %s %s (%d packages)", src.Suite, relPrefix, len(entries))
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

		if c.listsCacheDir != "" && expectedSum != "" {
			cachePath := filepath.Join(c.listsCacheDir, expectedSum+ext)
			if cached, err := os.ReadFile(cachePath); err == nil && sha256Hex(cached) == expectedSum {
				c.log("[repo] cached %s (%.1f KB)", relPath, float64(len(cached))/1024)
				return decompressPackages(ext, cached)
			}
		}

		c.log("[repo] downloading %s/%s...", distBase, relPath)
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
			if c.listsCacheDir != "" {
				if mkErr := os.MkdirAll(c.listsCacheDir, 0o755); mkErr == nil {
					cachePath := filepath.Join(c.listsCacheDir, expectedSum+ext)
					_ = os.WriteFile(cachePath, data, 0o644)
				}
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
	var completed atomic.Int64
	total := int64(len(entries))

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
					n := completed.Add(1)
					c.log("[download] (%d/%d) %s (cached)", n, total, destName)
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
				n := completed.Add(1)
				c.log("[download] (%d/%d) %s (%.1f KB)", n, total, destName, float64(e.Size)/1024)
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
	return c.doWithRetry(ctx, rawURL, func() error {
		u, err := url.Parse(rawURL)
		if err == nil && u.Scheme == "file" {
			data, rErr := os.ReadFile(filepath.FromSlash(u.Path))
			if rErr != nil {
				if errors.Is(rErr, os.ErrNotExist) {
					return errNotFound
				}
				return rErr
			}
			if expectedSHA256 != "" && sha256Hex(data) != expectedSHA256 {
				return fmt.Errorf("SHA256 mismatch for %s", rawURL)
			}
			tmp := destPath + ".tmp"
			if wErr := os.WriteFile(tmp, data, 0o644); wErr != nil {
				return wErr
			}
			return os.Rename(tmp, destPath)
		}

		req, err := newAPTRequest(ctx, rawURL)
		if err != nil {
			return err
		}
		resp, err := c.httpClient.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()

		if resp.StatusCode == http.StatusNotFound {
			return errNotFound
		}
		if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusRequestTimeout && resp.StatusCode != http.StatusTooManyRequests {
			return &permanentHTTPError{code: resp.StatusCode, url: rawURL}
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("HTTP %d for %s", resp.StatusCode, rawURL)
		}

		tmp := destPath + ".tmp"
		out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			return fmt.Errorf("create %s: %w", tmp, err)
		}
		h := sha256.New()
		if _, err := io.Copy(io.MultiWriter(out, h), resp.Body); err != nil {
			_ = out.Close()
			_ = os.Remove(tmp)
			return fmt.Errorf("stream %s: %w", rawURL, err)
		}
		if err := out.Close(); err != nil {
			_ = os.Remove(tmp)
			return err
		}
		if expectedSHA256 != "" {
			got := hex.EncodeToString(h.Sum(nil))
			if got != expectedSHA256 {
				_ = os.Remove(tmp)
				return fmt.Errorf("SHA256 mismatch for %s: got %s, want %s", rawURL, got, expectedSHA256)
			}
		}
		return os.Rename(tmp, destPath)
	})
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

	var result []byte
	err = c.doWithRetry(ctx, rawURL, func() error {
		req, rErr := newAPTRequest(ctx, rawURL)
		if rErr != nil {
			return rErr
		}
		resp, dErr := c.httpClient.Do(req)
		if dErr != nil {
			return dErr
		}
		defer resp.Body.Close()

		if resp.StatusCode == http.StatusNotFound {
			return errNotFound
		}
		if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusRequestTimeout && resp.StatusCode != http.StatusTooManyRequests {
			return &permanentHTTPError{code: resp.StatusCode, url: rawURL}
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("HTTP %d for %s", resp.StatusCode, rawURL)
		}
		data, readErr := io.ReadAll(resp.Body)
		if readErr != nil {
			return readErr
		}
		result = data
		return nil
	})
	return result, err
}

type permanentHTTPError struct {
	code int
	url  string
}

func (e *permanentHTTPError) Error() string {
	return fmt.Sprintf("HTTP %d for %s", e.code, e.url)
}

func newAPTRequest(ctx context.Context, rawURL string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Debian APT-HTTP/1.3 (apt-local)")
	return req, nil
}

func (c *Client) doWithRetry(ctx context.Context, label string, fn func() error) error {
	const maxAttempts = 3
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		err := fn()
		if err == nil || errors.Is(err, errNotFound) {
			return err
		}
		var perm *permanentHTTPError
		if errors.As(err, &perm) {
			return err
		}
		lastErr = err
		if attempt < maxAttempts {
			c.log("[repo] retry %d/%d for %s (%v)", attempt, maxAttempts-1, label, err)
			timer := time.NewTimer(time.Duration(attempt) * time.Second)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
	}
	return lastErr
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
