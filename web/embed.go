package web

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io/fs"
	"mime"
	"path"
	"strings"
)

//go:embed all:dist
var embedded embed.FS

const minPrecompressBytes = 1024

type assetRecord struct {
	raw         []byte
	gz          []byte
	etag        string
	contentType string
}

var (
	distFS     fs.FS
	assetTable map[string]assetRecord
)

func init() {
	sub, err := fs.Sub(embedded, "dist")
	if err != nil {
		panic(err)
	}
	distFS = sub

	table := make(map[string]assetRecord)
	_ = fs.WalkDir(sub, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		raw, rErr := fs.ReadFile(sub, p)
		if rErr != nil {
			return nil
		}
		sum := sha256.Sum256(raw)
		etag := `W/"` + hex.EncodeToString(sum[:8]) + `"`
		ext := strings.ToLower(path.Ext(p))
		ct := assetContentType(ext)

		var gz []byte
		if len(raw) >= minPrecompressBytes && isCompressibleExt(ext) {
			var buf bytes.Buffer
			buf.Grow(len(raw) / 3)
			gw, gErr := gzip.NewWriterLevel(&buf, gzip.BestCompression)
			if gErr == nil {
				_, wErr := gw.Write(raw)
				cErr := gw.Close()
				if wErr == nil && cErr == nil && buf.Len() < len(raw) {
					gz = buf.Bytes()
				}
			}
		}

		table[p] = assetRecord{
			raw:         raw,
			gz:          gz,
			etag:        etag,
			contentType: ct,
		}
		return nil
	})
	assetTable = table
}

func isCompressibleExt(ext string) bool {
	switch ext {
	case ".js", ".mjs", ".css", ".html", ".svg", ".json", ".txt":
		return true
	default:
		return false
	}
}

func assetContentType(ext string) string {
	switch ext {
	case ".js", ".mjs":
		return "application/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".html":
		return "text/html; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".json":
		return "application/json; charset=utf-8"
	case ".txt":
		return "text/plain; charset=utf-8"
	default:
		return mime.TypeByExtension(ext)
	}
}

// DistFS returns the embedded static web UI assets rooted at web/dist.
func DistFS() fs.FS {
	return distFS
}

// AssetEntry returns the embedded raw bytes, pre-compressed gzip-9 bytes
// (nil if not worth compressing / < 1024 bytes or already compressed),
// weak ETag, content type, and existence flag for a clean path relative
// to web/dist (e.g. "js/app.js", "vendor/xterm/xterm.js", "index.html").
func AssetEntry(name string) (raw []byte, gz []byte, etag string, contentType string, ok bool) {
	clean := strings.TrimPrefix(path.Clean("/"+name), "/")
	if clean == "" || clean == "." {
		clean = "index.html"
	}
	rec, exists := assetTable[clean]
	if !exists {
		return nil, nil, "", "", false
	}
	return rec.raw, rec.gz, rec.etag, rec.contentType, true
}
