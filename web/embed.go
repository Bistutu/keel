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
	"sync"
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

type lazyAsset struct {
	once sync.Once
	rec  assetRecord
}

type assetCache struct {
	fsys      fs.FS
	indexOnce sync.Once
	slots     map[string]*lazyAsset
}

func newAssetCache(fsys fs.FS) *assetCache {
	return &assetCache{fsys: fsys}
}

func (c *assetCache) initSlots() {
	slots := make(map[string]*lazyAsset, 48)
	_ = fs.WalkDir(c.fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		slots[p] = &lazyAsset{}
		return nil
	})
	c.slots = slots
}

func (c *assetCache) loadRecord(p string) assetRecord {
	raw, err := fs.ReadFile(c.fsys, p)
	if err != nil {
		return assetRecord{}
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
	return assetRecord{
		raw:         raw,
		gz:          gz,
		etag:        etag,
		contentType: ct,
	}
}

func (c *assetCache) entry(name string) (raw []byte, gz []byte, etag string, contentType string, ok bool) {
	clean, valid := cleanAssetPath(name)
	if !valid {
		return nil, nil, "", "", false
	}
	c.indexOnce.Do(c.initSlots)
	slot, exists := c.slots[clean]
	if !exists {
		return nil, nil, "", "", false
	}
	slot.once.Do(func() {
		slot.rec = c.loadRecord(clean)
	})
	if slot.rec.raw == nil {
		return nil, nil, "", "", false
	}
	return slot.rec.raw, slot.rec.gz, slot.rec.etag, slot.rec.contentType, true
}

func cleanAssetPath(name string) (string, bool) {
	if name == "" || name == "/" || name == "." {
		return "index.html", true
	}
	n := len(name)
	needsClean := name[0] == '/' || name[n-1] == '/'
	segStart := 0
	for i := 0; i <= n; i++ {
		if i < n {
			b := name[i]
			if b == 0 || b == '\\' {
				return "", false
			}
			if b != '/' {
				continue
			}
			if i > 0 && name[i-1] == '/' {
				needsClean = true
			}
		}
		segLen := i - segStart
		if segLen == 1 && name[segStart] == '.' {
			needsClean = true
		} else if segLen == 2 && name[segStart] == '.' && name[segStart+1] == '.' {
			return "", false
		}
		segStart = i + 1
	}
	if !needsClean {
		return name, true
	}
	clean := strings.TrimPrefix(path.Clean("/"+name), "/")
	if clean == "" || clean == "." {
		return "index.html", true
	}
	if !fs.ValidPath(clean) {
		return "", false
	}
	return clean, true
}

var (
	distFS       fs.FS
	defaultCache *assetCache
)

func init() {
	sub, err := fs.Sub(embedded, "dist")
	if err != nil {
		panic(err)
	}
	distFS = sub
	defaultCache = newAssetCache(sub)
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

// AssetEntry returns the embedded raw bytes, lazily pre-compressed gzip-9 bytes
// (nil if not worth compressing / < 1024 bytes or already compressed),
// weak ETag, content type, and existence flag for a clean path relative
// to web/dist (e.g. "js/app.js", "vendor/xterm/xterm.js", "index.html").
func AssetEntry(name string) (raw []byte, gz []byte, etag string, contentType string, ok bool) {
	return defaultCache.entry(name)
}
