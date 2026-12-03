package deb

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

const arMagic = "!<arch>\n"

// ArHeader describes a single member inside a Unix ar archive (.deb outer container).
type ArHeader struct {
	Name string
	Size int64
}

// ArReader sequentially reads members from a Unix ar archive.
type ArReader struct {
	r         io.Reader
	remaining int64
	pad       int64
	longNames []byte
}

// NewArReader verifies the ar magic header and returns an ArReader.
func NewArReader(r io.Reader) (*ArReader, error) {
	magic := make([]byte, len(arMagic))
	if _, err := io.ReadFull(r, magic); err != nil {
		return nil, fmt.Errorf("read ar magic: %w", err)
	}
	if string(magic) != arMagic {
		return nil, fmt.Errorf("invalid ar magic %q", string(magic))
	}
	return &ArReader{r: r}, nil
}

// Next advances to the next member in the ar archive.
func (a *ArReader) Next() (*ArHeader, error) {
	if a.remaining > 0 {
		if _, err := io.CopyN(io.Discard, a.r, a.remaining); err != nil {
			return nil, fmt.Errorf("skip unread member bytes: %w", err)
		}
		a.remaining = 0
	}
	if a.pad > 0 {
		if _, err := io.CopyN(io.Discard, a.r, a.pad); err != nil {
			return nil, fmt.Errorf("skip ar padding byte: %w", err)
		}
		a.pad = 0
	}

	var hdrBuf [60]byte
	if _, err := io.ReadFull(a.r, hdrBuf[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.EOF
		}
		return nil, fmt.Errorf("read ar member header: %w", err)
	}

	if hdrBuf[58] != '`' || hdrBuf[59] != '\n' {
		return nil, fmt.Errorf("invalid ar header trailer %q", string(hdrBuf[58:60]))
	}

	rawName := string(hdrBuf[0:16])
	sizeStr := strings.TrimSpace(string(hdrBuf[48:58]))
	size, err := strconv.ParseInt(sizeStr, 10, 64)
	if err != nil || size < 0 {
		return nil, fmt.Errorf("invalid ar member size %q: %w", sizeStr, err)
	}

	name, extraConsumed, err := a.decodeName(rawName, size)
	if err != nil {
		return nil, err
	}
	payloadSize := size - extraConsumed
	a.remaining = payloadSize
	a.pad = size % 2

	// GNU ar long-filename table ("//"): load and advance to the next real member.
	if name == "//" {
		data := make([]byte, payloadSize)
		if _, err := io.ReadFull(a.r, data); err != nil {
			return nil, fmt.Errorf("read GNU ar longnames table: %w", err)
		}
		a.remaining = 0
		a.longNames = data
		return a.Next()
	}

	return &ArHeader{Name: name, Size: payloadSize}, nil
}

func (a *ArReader) decodeName(raw string, size int64) (string, int64, error) {
	trimmed := strings.TrimRight(raw, " ")
	if trimmed == "/" || trimmed == "//" {
		return trimmed, 0, nil
	}
	// BSD long name: #1/<len>
	if strings.HasPrefix(trimmed, "#1/") {
		nLen, err := strconv.ParseInt(strings.TrimPrefix(trimmed, "#1/"), 10, 64)
		if err != nil || nLen < 0 || nLen > size {
			return "", 0, fmt.Errorf("invalid BSD ar name length %q", trimmed)
		}
		buf := make([]byte, nLen)
		if _, err := io.ReadFull(a.r, buf); err != nil {
			return "", 0, fmt.Errorf("read BSD ar long name: %w", err)
		}
		return strings.TrimRight(string(buf), "\x00"), nLen, nil
	}
	// GNU long name reference: /<offset>
	if strings.HasPrefix(trimmed, "/") && len(trimmed) > 1 {
		off, err := strconv.Atoi(strings.TrimPrefix(trimmed, "/"))
		if err != nil || off < 0 || off >= len(a.longNames) {
			return "", 0, fmt.Errorf("invalid GNU ar long name offset %q", trimmed)
		}
		rest := a.longNames[off:]
		if idx := bytes.IndexByte(rest, '/'); idx >= 0 {
			rest = rest[:idx]
		} else if idx := bytes.IndexByte(rest, '\n'); idx >= 0 {
			rest = rest[:idx]
		}
		return string(rest), 0, nil
	}
	// Standard SysV/GNU name ending with '/'
	return strings.TrimSuffix(trimmed, "/"), 0, nil
}

// Read implements io.Reader for the current ar member.
func (a *ArReader) Read(p []byte) (int, error) {
	if a.remaining <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > a.remaining {
		p = p[:a.remaining]
	}
	n, err := a.r.Read(p)
	a.remaining -= int64(n)
	return n, err
}

// BuildAr creates a valid Unix ar archive in memory (useful for building test .deb files).
func BuildAr(members []ArMember) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString(arMagic)
	for _, m := range members {
		nameField := m.Name + "/"
		if len(nameField) > 16 {
			return nil, fmt.Errorf("ar member name %q exceeds 16 bytes", m.Name)
		}
		hdr := fmt.Sprintf("%-16s%-12d%-6d%-6d%-8s%-10d`\n",
			nameField, 0, 0, 0, "100644", len(m.Data))
		if len(hdr) != 60 {
			return nil, fmt.Errorf("internal ar header length %d != 60", len(hdr))
		}
		buf.WriteString(hdr)
		buf.Write(m.Data)
		if len(m.Data)%2 == 1 {
			buf.WriteByte('\n')
		}
	}
	return buf.Bytes(), nil
}

// ArMember represents a member to write into an ar archive.
type ArMember struct {
	Name string
	Data []byte
}
