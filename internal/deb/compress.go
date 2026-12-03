package deb

import (
	"compress/bzip2"
	"compress/gzip"
	"fmt"
	"io"
	"strings"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
)

type nopCloser struct {
	io.Reader
}

func (nopCloser) Close() error { return nil }

// OpenTarStream wraps an inner .deb archive member (control.tar.* or data.tar.*)
// in the appropriate decompressor based on its filename suffix.
func OpenTarStream(memberName string, r io.Reader) (io.ReadCloser, error) {
	switch {
	case strings.HasSuffix(memberName, ".tar"):
		return nopCloser{r}, nil
	case strings.HasSuffix(memberName, ".tar.gz"):
		gz, err := gzip.NewReader(r)
		if err != nil {
			return nil, fmt.Errorf("open gzip stream %s: %w", memberName, err)
		}
		return gz, nil
	case strings.HasSuffix(memberName, ".tar.xz"):
		xr, err := xz.NewReader(r)
		if err != nil {
			return nil, fmt.Errorf("open xz stream %s: %w", memberName, err)
		}
		return nopCloser{xr}, nil
	case strings.HasSuffix(memberName, ".tar.zst"):
		zr, err := zstd.NewReader(r)
		if err != nil {
			return nil, fmt.Errorf("open zstd stream %s: %w", memberName, err)
		}
		return zr.IOReadCloser(), nil
	case strings.HasSuffix(memberName, ".tar.bz2"):
		return nopCloser{bzip2.NewReader(r)}, nil
	default:
		return nil, fmt.Errorf("unsupported tar compression for member %q", memberName)
	}
}
