package deb

import (
	"bufio"
	"compress/bzip2"
	"compress/gzip"
	"fmt"
	"io"
	"os/exec"
	"strings"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
)

type nopCloser struct {
	io.Reader
}

func (nopCloser) Close() error { return nil }

type cmdReadCloser struct {
	stdout io.ReadCloser
	cmd    *exec.Cmd
}

func (c *cmdReadCloser) Read(p []byte) (int, error) {
	return c.stdout.Read(p)
}

func (c *cmdReadCloser) Close() error {
	err := c.stdout.Close()
	if c.cmd.Process != nil {
		_ = c.cmd.Process.Kill()
	}
	_ = c.cmd.Wait()
	return err
}

// OpenTarStream wraps an inner .deb archive member (control.tar.* or data.tar.*)
// in the appropriate decompressor based on its filename suffix.
func OpenTarStream(memberName string, r io.Reader) (io.ReadCloser, error) {
	br := bufio.NewReaderSize(r, 256*1024)
	switch {
	case strings.HasSuffix(memberName, ".tar"):
		return nopCloser{br}, nil
	case strings.HasSuffix(memberName, ".tar.gz"):
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil, fmt.Errorf("open gzip stream %s: %w", memberName, err)
		}
		return gz, nil
	case strings.HasSuffix(memberName, ".tar.xz"):
		if xzBin, err := exec.LookPath("xz"); err == nil {
			cmd := exec.Command(xzBin, "-dc")
			cmd.Stdin = br
			stdout, pErr := cmd.StdoutPipe()
			if pErr == nil {
				if sErr := cmd.Start(); sErr == nil {
					return &cmdReadCloser{stdout: stdout, cmd: cmd}, nil
				}
			}
		}
		xr, err := xz.NewReader(br)
		if err != nil {
			return nil, fmt.Errorf("open xz stream %s: %w", memberName, err)
		}
		return nopCloser{xr}, nil
	case strings.HasSuffix(memberName, ".tar.zst"):
		zr, err := zstd.NewReader(br)
		if err != nil {
			return nil, fmt.Errorf("open zstd stream %s: %w", memberName, err)
		}
		return zr.IOReadCloser(), nil
	case strings.HasSuffix(memberName, ".tar.bz2"):
		return nopCloser{bzip2.NewReader(br)}, nil
	default:
		return nil, fmt.Errorf("unsupported tar compression for member %q", memberName)
	}
}
