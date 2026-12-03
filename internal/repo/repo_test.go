package repo

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestParseSourceLineAndPresets(t *testing.T) {
	src, err := ParseSourceLine("deb [trusted=yes arch=amd64] http://archive.ubuntu.com/ubuntu/ noble main universe # comment")
	if err != nil {
		t.Fatalf("ParseSourceLine: %v", err)
	}
	if !src.Trusted || src.URI != "http://archive.ubuntu.com/ubuntu" || src.Suite != "noble" || len(src.Components) != 2 {
		t.Fatalf("unexpected source: %+v", src)
	}

	if srcs, err := PresetSources("bookworm"); err != nil || len(srcs) != 3 {
		t.Fatalf("PresetSources(bookworm) = (%v, %v)", srcs, err)
	}

	tunaNoble, err := PresetSourcesWithOptions("noble", "", true)
	if err != nil || len(tunaNoble) != 3 {
		t.Fatalf("PresetSourcesWithOptions(noble, mainOnly) = (%v, %v)", tunaNoble, err)
	}
	if tunaNoble[0].URI != "https://mirrors.tuna.tsinghua.edu.cn/ubuntu" {
		t.Fatalf("expected Tsinghua mirror default, got %q", tunaNoble[0].URI)
	}
	if len(tunaNoble[0].Components) != 1 || tunaNoble[0].Components[0] != "main" {
		t.Fatalf("expected main-only components, got %v", tunaNoble[0].Components)
	}

	offNoble, err := PresetSourcesWithOptions("noble", "official", false)
	if err != nil || offNoble[0].URI != "http://archive.ubuntu.com/ubuntu" {
		t.Fatalf("expected official mirror override, got (%v, %v)", offNoble, err)
	}
}

func TestFetchPackagesIndexUsesListsCache(t *testing.T) {
	pkgIndex := "Package: hello\nVersion: 2.10-2\nArchitecture: amd64\nFilename: pool/main/h/hello.deb\nSize: 10\nSHA256: abc\n\n"
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte(pkgIndex))
	_ = gw.Close()
	gzBytes := gzBuf.Bytes()
	gzSum := sha256.Sum256(gzBytes)
	gzHex := hex.EncodeToString(gzSum[:])
	releaseTxt := fmt.Sprintf("Suite: noble\nSHA256:\n %s %d main/binary-amd64/Packages.gz\n", gzHex, len(gzBytes))

	var pkgHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dists/noble/Release":
			_, _ = w.Write([]byte(releaseTxt))
		case "/dists/noble/main/binary-amd64/Packages.gz":
			pkgHits.Add(1)
			_, _ = w.Write(gzBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	listsDir := filepath.Join(t.TempDir(), "lists")
	client, err := NewClient(ClientOptions{
		AllowUnsigned: true,
		ListsCacheDir: listsDir,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	src := Source{URI: srv.URL, Suite: "noble", Components: []string{"main"}, Arch: "amd64", Trusted: true}
	if _, err := client.FetchSourceIndexes(context.Background(), src); err != nil {
		t.Fatalf("first FetchSourceIndexes: %v", err)
	}
	if _, err := client.FetchSourceIndexes(context.Background(), src); err != nil {
		t.Fatalf("second FetchSourceIndexes: %v", err)
	}
	if pkgHits.Load() != 1 {
		t.Fatalf("expected Packages.gz downloaded once and cached on second call, got hits=%d", pkgHits.Load())
	}
}

func TestFetchIndexAndDownloadVerified(t *testing.T) {
	fakeDeb := []byte("!<arch>\nfake-deb-payload")
	debSum := sha256.Sum256(fakeDeb)
	debHex := hex.EncodeToString(debSum[:])

	pkgIndex := fmt.Sprintf("Package: hello\nVersion: 2.10-2\nArchitecture: amd64\nFilename: pool/main/h/hello/hello_2.10-2_amd64.deb\nSize: %d\nSHA256: %s\n\n",
		len(fakeDeb), debHex)

	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte(pkgIndex))
	_ = gw.Close()
	gzBytes := gzBuf.Bytes()
	gzSum := sha256.Sum256(gzBytes)
	gzHex := hex.EncodeToString(gzSum[:])

	releaseTxt := fmt.Sprintf("Suite: bookworm\nSHA256:\n %s %d main/binary-amd64/Packages.gz\n", gzHex, len(gzBytes))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dists/bookworm/Release":
			_, _ = w.Write([]byte(releaseTxt))
		case "/dists/bookworm/main/binary-amd64/Packages.gz":
			_, _ = w.Write(gzBytes)
		case "/pool/main/h/hello/hello_2.10-2_amd64.deb":
			_, _ = w.Write(fakeDeb)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := NewClient(ClientOptions{AllowUnsigned: true})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	entries, err := client.FetchSourceIndexes(context.Background(), Source{
		URI:        srv.URL,
		Suite:      "bookworm",
		Components: []string{"main"},
		Arch:       "amd64",
		Trusted:    true,
	})
	if err != nil {
		t.Fatalf("FetchSourceIndexes: %v", err)
	}
	if len(entries) != 1 || entries[0].Meta.Package != "hello" || entries[0].SHA256 != debHex {
		t.Fatalf("unexpected entries: %+v", entries)
	}

	cacheDir := filepath.Join(t.TempDir(), "archives")
	downloaded, err := client.DownloadEntries(context.Background(), entries, cacheDir, 2)
	if err != nil {
		t.Fatalf("DownloadEntries: %v", err)
	}
	if downloaded["hello=2.10-2"] == "" {
		t.Fatalf("expected downloaded path for hello, got %+v", downloaded)
	}
}
