package proxy

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	defaultMaxTailBytes     int64 = 2 << 20 // 2 MiB
	maxRecentErrors               = 50
	maxAccessLogLineLen           = 512 * 1024
	maxAccessLogCardinality       = 10000
)

var (
	blockedAccessLogPrefixes = []string{
		"/etc",
		"/private/etc",
		"/proc",
		"/sys",
		"/dev",
		"/boot",
		"/root",
	}
	blockedAccessLogSegments = map[string]bool{
		".ssh":   true,
		".gnupg": true,
		".aws":   true,
		".kube":  true,
	}

	accessLogReaderPool = sync.Pool{
		New: func() any {
			return bufio.NewReaderSize(nil, 64*1024)
		},
	}
)

type counterTable struct {
	idx     map[string]int32
	entries []CountItem
	limit   int
}

func newCounterTable(initCap, limit int) counterTable {
	return counterTable{
		idx:     make(map[string]int32, initCap),
		entries: make([]CountItem, 0, initCap),
		limit:   limit,
	}
}

func (ct *counterTable) inc(b []byte) {
	if i, exists := ct.idx[string(b)]; exists {
		ct.entries[i].Count++
		return
	}
	if len(ct.entries) >= ct.limit {
		return
	}
	k := string(b)
	ct.idx[k] = int32(len(ct.entries))
	ct.entries = append(ct.entries, CountItem{Key: k, Count: 1})
}

func (ct *counterTable) top(limit int) []CountItem {
	if len(ct.entries) == 0 {
		return []CountItem{}
	}
	items := ct.entries
	sort.Slice(items, func(i, j int) bool {
		if items[i].Count == items[j].Count {
			return items[i].Key < items[j].Key
		}
		return items[i].Count > items[j].Count
	})
	if len(items) > limit {
		items = items[:limit]
	}
	return items
}

// ValidateAccessLogPath validates that raw is a safe absolute file path and does
// not target private/system-secret directories (e.g., /etc, /proc, /sys, /dev,
// /boot, /root, or dotfiles directories like .ssh).
func ValidateAccessLogPath(raw string) error {
	lp := strings.TrimSpace(raw)
	if !strings.HasPrefix(lp, "/") || strings.Contains(lp, "..") || strings.ContainsAny(lp, "\x00\r\n\t ;{}'\"`\\") {
		return errors.New("must be a safe absolute path")
	}
	cleaned := filepath.ToSlash(filepath.Clean(lp))
	if cleaned == "/" || cleaned == "." {
		return errors.New("must be a safe absolute path")
	}
	lower := strings.ToLower(cleaned)
	for _, prefix := range blockedAccessLogPrefixes {
		if lower == prefix || strings.HasPrefix(lower, prefix+"/") {
			return errors.New("must not point to a private or system directory")
		}
	}
	for _, seg := range strings.Split(lower, "/") {
		if blockedAccessLogSegments[seg] {
			return errors.New("must not point to a private or system directory")
		}
	}
	return nil
}

type CountItem struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

type LogSample struct {
	Time     string `json:"time,omitempty"`
	ClientIP string `json:"client_ip,omitempty"`
	Method   string `json:"method,omitempty"`
	Path     string `json:"path,omitempty"`
	Status   int    `json:"status"`
	Bytes    int64  `json:"bytes"`
	Raw      string `json:"raw,omitempty"`
}

type AccessStats struct {
	TotalRequests int64       `json:"total_requests"`
	TotalBytes    int64       `json:"total_bytes"`
	Status2xx     int64       `json:"status_2xx"`
	Status3xx     int64       `json:"status_3xx"`
	Status4xx     int64       `json:"status_4xx"`
	Status5xx     int64       `json:"status_5xx"`
	TopPaths      []CountItem `json:"top_paths"`
	TopIPs        []CountItem `json:"top_ips"`
	RecentErrors  []LogSample `json:"recent_errors"`
	Truncated     bool        `json:"truncated,omitempty"`
}

// parsedAccess holds zero-alloc byte slices referencing the current line buffer
// (except when a JSON string contained escape sequences, in which case the
// *Esc flag triggers lazy unescaping).
type parsedAccess struct {
	timeBytes     []byte
	timeIsNum     bool
	timeEsc       bool
	clientIPBytes []byte
	clientIPEsc   bool
	methodBytes   []byte
	methodEsc     bool
	pathBytes     []byte
	pathEsc       bool
	status        int
	bytesSent     int64
}

type errorRingSlot struct {
	time      []byte
	timeIsNum bool
	timeEsc   bool
	clientIP  []byte
	ipEsc     bool
	method    []byte
	methodEsc bool
	path      []byte
	pathEsc   bool
	raw       []byte
	status    int
	bytesSent int64
}

// AnalyzeAccessLogFile reads at most the trailing maxTailBytes (default 2 MiB) of path
// and parses both Nginx combined format and Caddy JSON access log entries.
// It rejects symlinks, non-regular files, and paths inside private/system directories.
func AnalyzeAccessLogFile(path string, maxTailBytes int64, topN int) (AccessStats, error) {
	if maxTailBytes <= 0 {
		maxTailBytes = defaultMaxTailBytes
	}
	if err := ValidateAccessLogPath(path); err != nil {
		return AccessStats{}, errors.New("access_log_path " + err.Error())
	}
	cleaned := filepath.Clean(strings.TrimSpace(path))
	linfo, err := os.Lstat(cleaned)
	if err != nil {
		return AccessStats{}, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return AccessStats{}, errors.New("access_log_path must not be a symlink")
	}
	if !linfo.Mode().IsRegular() {
		return AccessStats{}, errors.New("access_log_path must be a regular file")
	}
	resolved, err := filepath.EvalSymlinks(cleaned)
	if err != nil {
		return AccessStats{}, err
	}
	if err := ValidateAccessLogPath(resolved); err != nil {
		return AccessStats{}, errors.New("access_log_path " + err.Error())
	}
	f, err := os.Open(resolved)
	if err != nil {
		return AccessStats{}, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return AccessStats{}, err
	}
	if !info.Mode().IsRegular() || !os.SameFile(linfo, info) {
		return AccessStats{}, errors.New("access_log_path changed during open")
	}
	truncated := false
	if info.Size() > maxTailBytes {
		truncated = true
		if _, err := f.Seek(info.Size()-maxTailBytes, io.SeekStart); err != nil {
			return AccessStats{}, err
		}
	}
	br := accessLogReaderPool.Get().(*bufio.Reader)
	br.Reset(f)
	defer func() {
		br.Reset(nil)
		accessLogReaderPool.Put(br)
	}()
	if truncated {
		// Discard partial leading line after seek using the single pooled reader.
		for {
			_, rErr := br.ReadSlice('\n')
			if rErr != bufio.ErrBufferFull {
				break
			}
		}
	}
	stats := analyzeAccessLogBufReader(br, topN)
	stats.Truncated = truncated
	return stats, nil
}

// AnalyzeAccessLogReader parses mixed Nginx combined and Caddy JSON log lines safely.
func AnalyzeAccessLogReader(r io.Reader, topN int) AccessStats {
	br := accessLogReaderPool.Get().(*bufio.Reader)
	br.Reset(r)
	defer func() {
		br.Reset(nil)
		accessLogReaderPool.Put(br)
	}()
	return analyzeAccessLogBufReader(br, topN)
}

func analyzeAccessLogBufReader(br *bufio.Reader, topN int) AccessStats {
	if topN <= 0 || topN > 100 {
		topN = 10
	}
	stats := AccessStats{
		TopPaths:     []CountItem{},
		TopIPs:       []CountItem{},
		RecentErrors: []LogSample{},
	}
	pathCounts := newCounterTable(64, maxAccessLogCardinality)
	ipCounts := newCounterTable(64, maxAccessLogCardinality)

	var errRing [maxRecentErrors]errorRingSlot
	errHead := 0
	errCount := 0

	var lineBuf []byte
	var unescBuf []byte

	for {
		line, skip, done := readLineSlice(br, &lineBuf, maxAccessLogLineLen)
		if skip {
			if done {
				break
			}
			continue
		}
		line = trimSpaceBytes(line)
		if len(line) > 0 {
			var sample parsedAccess
			var ok bool
			if line[0] == '{' {
				sample, ok = parseCaddyJSONLine(line)
			} else {
				sample, ok = parseNginxLine(line)
			}
			if ok {
				stats.TotalRequests++
				stats.TotalBytes += sample.bytesSent
				switch {
				case sample.status >= 200 && sample.status < 300:
					stats.Status2xx++
				case sample.status >= 300 && sample.status < 400:
					stats.Status3xx++
				case sample.status >= 400 && sample.status < 500:
					stats.Status4xx++
				case sample.status >= 500 && sample.status < 600:
					stats.Status5xx++
				}
				if len(sample.pathBytes) > 0 {
					basePath := sample.pathBytes
					if sample.pathEsc {
						if dec, dOk := unescapeJSONStringInto(sample.pathBytes, &unescBuf); dOk {
							basePath = dec
						}
					}
					if idx := bytes.IndexByte(basePath, '?'); idx >= 0 {
						basePath = basePath[:idx]
					}
					pathCounts.inc(basePath)
				}
				if len(sample.clientIPBytes) > 0 {
					ipB := sample.clientIPBytes
					if sample.clientIPEsc {
						if dec, dOk := unescapeJSONStringInto(sample.clientIPBytes, &unescBuf); dOk {
							ipB = dec
						}
					}
					ipCounts.inc(ipB)
				}
				if sample.status >= 400 {
					slot := &errRing[errHead]
					slot.time = append(slot.time[:0], sample.timeBytes...)
					slot.timeIsNum = sample.timeIsNum
					slot.timeEsc = sample.timeEsc
					slot.clientIP = append(slot.clientIP[:0], sample.clientIPBytes...)
					slot.ipEsc = sample.clientIPEsc
					slot.method = append(slot.method[:0], sample.methodBytes...)
					slot.methodEsc = sample.methodEsc
					slot.path = append(slot.path[:0], sample.pathBytes...)
					slot.pathEsc = sample.pathEsc
					rawSlice := line
					if len(rawSlice) > 300 {
						rawSlice = rawSlice[:300]
					}
					slot.raw = append(slot.raw[:0], rawSlice...)
					slot.status = sample.status
					slot.bytesSent = sample.bytesSent
					errHead = (errHead + 1) % maxRecentErrors
					if errCount < maxRecentErrors {
						errCount++
					}
				}
			}
		}
		if done {
			break
		}
	}

	stats.TopPaths = pathCounts.top(topN)
	stats.TopIPs = ipCounts.top(topN)
	if errCount > 0 {
		stats.RecentErrors = make([]LogSample, errCount)
		// Emit newest errors first directly from the ring buffer.
		for i := 0; i < errCount; i++ {
			idx := (errHead - 1 - i + maxRecentErrors) % maxRecentErrors
			sl := &errRing[idx]
			ts := decodeField(sl.time, sl.timeEsc, sl.timeIsNum, &unescBuf)
			stats.RecentErrors[i] = LogSample{
				Time:     ts,
				ClientIP: decodeField(sl.clientIP, sl.ipEsc, false, &unescBuf),
				Method:   decodeField(sl.method, sl.methodEsc, false, &unescBuf),
				Path:     decodeField(sl.path, sl.pathEsc, false, &unescBuf),
				Status:   sl.status,
				Bytes:    sl.bytesSent,
				Raw:      string(sl.raw),
			}
		}
	}
	return stats
}

func decodeField(b []byte, escaped, isNum bool, scratch *[]byte) string {
	if len(b) == 0 {
		return ""
	}
	if isNum {
		if f, err := strconv.ParseFloat(string(b), 64); err == nil {
			return strconv.FormatFloat(f, 'f', 3, 64)
		}
		return ""
	}
	if escaped {
		if dec, ok := unescapeJSONStringInto(b, scratch); ok {
			return string(dec)
		}
	}
	return string(b)
}

func readLineSlice(br *bufio.Reader, buf *[]byte, maxLen int) (line []byte, skip bool, done bool) {
	frag, err := br.ReadSlice('\n')
	if err == nil {
		return frag, false, false
	}
	if err == io.EOF {
		return frag, len(frag) == 0, true
	}
	if err != bufio.ErrBufferFull {
		return nil, true, true
	}
	*buf = append((*buf)[:0], frag...)
	oversize := len(*buf) > maxLen
	for {
		frag, err = br.ReadSlice('\n')
		if !oversize {
			if len(*buf)+len(frag) > maxLen {
				oversize = true
			} else {
				*buf = append(*buf, frag...)
			}
		}
		if err == nil {
			return *buf, oversize, false
		}
		if err == io.EOF {
			return *buf, oversize || len(*buf) == 0, true
		}
		if err != bufio.ErrBufferFull {
			return nil, true, true
		}
	}
}

func isASCIISpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n' || b == '\v' || b == '\f'
}

func trimSpaceBytes(b []byte) []byte {
	start := 0
	for start < len(b) && isASCIISpace(b[start]) {
		start++
	}
	end := len(b)
	for end > start && isASCIISpace(b[end-1]) {
		end--
	}
	return b[start:end]
}

// parseNginxLine parses Nginx combined/common access log lines strictly from []byte:
// ^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(\S+)(?:\s+[^"]*)?"\s+(\d{3})\s+(\d+|-)
func parseNginxLine(line []byte) (parsedAccess, bool) {
	n := len(line)
	i := 0
	// Field 1: client IP (\S+)
	ipStart := i
	for i < n && !isASCIISpace(line[i]) {
		i++
	}
	if i == ipStart {
		return parsedAccess{}, false
	}
	ipEnd := i

	// Skip \s+, Field 2 (\S+)
	ws := i
	for i < n && isASCIISpace(line[i]) {
		i++
	}
	if i == ws || i >= n {
		return parsedAccess{}, false
	}
	f2Start := i
	for i < n && !isASCIISpace(line[i]) {
		i++
	}
	if i == f2Start {
		return parsedAccess{}, false
	}

	// Skip \s+, Field 3 (\S+)
	ws = i
	for i < n && isASCIISpace(line[i]) {
		i++
	}
	if i == ws || i >= n {
		return parsedAccess{}, false
	}
	f3Start := i
	for i < n && !isASCIISpace(line[i]) {
		i++
	}
	if i == f3Start {
		return parsedAccess{}, false
	}

	// Skip \s+, bracketed timestamp \[([^\]]+)\]
	ws = i
	for i < n && isASCIISpace(line[i]) {
		i++
	}
	if i == ws || i >= n || line[i] != '[' {
		return parsedAccess{}, false
	}
	i++
	tsStart := i
	relClose := bytes.IndexByte(line[i:], ']')
	if relClose <= 0 {
		return parsedAccess{}, false
	}
	tsEnd := i + relClose
	i = tsEnd + 1

	// Skip \s+, opening quote "
	ws = i
	for i < n && isASCIISpace(line[i]) {
		i++
	}
	if i == ws || i >= n || line[i] != '"' {
		return parsedAccess{}, false
	}
	i++

	// Method ([A-Z]+)
	methodStart := i
	for i < n && line[i] >= 'A' && line[i] <= 'Z' {
		i++
	}
	if i == methodStart {
		return parsedAccess{}, false
	}
	methodEnd := i

	// Skip \s+, path (\S+) up to whitespace or closing quote
	ws = i
	for i < n && isASCIISpace(line[i]) {
		i++
	}
	if i == ws || i >= n {
		return parsedAccess{}, false
	}
	pathStart := i
	for i < n && !isASCIISpace(line[i]) && line[i] != '"' {
		i++
	}
	if i == pathStart || i >= n {
		return parsedAccess{}, false
	}
	pathEnd := i

	// Optional (?:\s+[^"]*)? then closing "
	if line[i] == '"' {
		i++
	} else {
		relQuote := bytes.IndexByte(line[i:], '"')
		if relQuote < 0 {
			return parsedAccess{}, false
		}
		i += relQuote + 1
	}

	// Skip \s+, status (\d{3})
	ws = i
	for i < n && isASCIISpace(line[i]) {
		i++
	}
	if i == ws || i+3 > n {
		return parsedAccess{}, false
	}
	d0, d1, d2 := line[i], line[i+1], line[i+2]
	if d0 < '0' || d0 > '9' || d1 < '0' || d1 > '9' || d2 < '0' || d2 > '9' {
		return parsedAccess{}, false
	}
	status := int(d0-'0')*100 + int(d1-'0')*10 + int(d2-'0')
	i += 3

	// Skip \s+, bytes (\d+|-)
	ws = i
	for i < n && isASCIISpace(line[i]) {
		i++
	}
	if i == ws || i >= n {
		return parsedAccess{}, false
	}
	var bytesSent int64
	if line[i] == '-' {
		i++
	} else {
		bStart := i
		for i < n && line[i] >= '0' && line[i] <= '9' {
			bytesSent = bytesSent*10 + int64(line[i]-'0')
			i++
		}
		if i == bStart {
			return parsedAccess{}, false
		}
	}

	return parsedAccess{
		timeBytes:     line[tsStart:tsEnd],
		clientIPBytes: line[ipStart:ipEnd],
		methodBytes:   line[methodStart:methodEnd],
		pathBytes:     line[pathStart:pathEnd],
		status:        status,
		bytesSent:     bytesSent,
	}, true
}

var jsonStrStop = func() [256]byte {
	var t [256]byte
	for i := 0; i < 0x20; i++ {
		t[i] = 1
	}
	t['"'] = 2
	t['\\'] = 3
	return t
}()

// parseCaddyJSONLine is a strict, zero-reflection JSON line scanner extracting
// ts, status, size/bytes_written, and request.{remote_ip,client_ip,method,uri}
// while validating and skipping nested objects/arrays cleanly.
func parseCaddyJSONLine(line []byte) (parsedAccess, bool) {
	p := jsonScanner{b: line}
	p.skipWS()
	if !p.consume('{') {
		return parsedAccess{}, false
	}
	var out parsedAccess
	var remoteIP []byte
	var remoteIPEsc bool
	var clientIP []byte
	var clientIPEsc bool
	var hasSize bool
	var sizeVal int64
	var bytesWritten int64

	p.skipWS()
	if p.consume('}') {
		return parsedAccess{}, false
	}
	for {
		p.skipWS()
		key, keyEsc, ok := p.scanString()
		if !ok {
			return parsedAccess{}, false
		}
		p.skipWS()
		if !p.consume(':') {
			return parsedAccess{}, false
		}
		p.skipWS()

		matched := false
		if !keyEsc {
			switch len(key) {
			case 2:
				if string(key) == "ts" {
					matched = true
					if p.pos >= len(p.b) {
						return parsedAccess{}, false
					}
					if p.b[p.pos] == '"' {
						v, esc, ok := p.scanString()
						if !ok {
							return parsedAccess{}, false
						}
						out.timeBytes = v
						out.timeEsc = esc
						out.timeIsNum = false
					} else {
						numB, ok := p.scanNumber()
						if !ok {
							return parsedAccess{}, false
						}
						out.timeBytes = numB
						out.timeEsc = false
						out.timeIsNum = true
					}
				}
			case 4:
				if string(key) == "size" {
					matched = true
					v, ok := p.scanInt64()
					if !ok {
						return parsedAccess{}, false
					}
					sizeVal = v
					hasSize = true
				}
			case 6:
				if string(key) == "status" {
					matched = true
					v, ok := p.scanInt64()
					if !ok {
						return parsedAccess{}, false
					}
					out.status = int(v)
				}
			case 7:
				if string(key) == "request" {
					matched = true
					if !p.consume('{') {
						if !p.consumeNull() {
							return parsedAccess{}, false
						}
					} else {
						p.skipWS()
						if !p.consume('}') {
							for {
								p.skipWS()
								rk, rkEsc, ok := p.scanString()
								if !ok {
									return parsedAccess{}, false
								}
								p.skipWS()
								if !p.consume(':') {
									return parsedAccess{}, false
								}
								p.skipWS()

								rMatched := false
								if !rkEsc {
									switch len(rk) {
									case 3:
										if string(rk) == "uri" {
											rMatched = true
											if p.consumeNull() {
												out.pathBytes = nil
												out.pathEsc = false
											} else {
												v, esc, ok := p.scanString()
												if !ok {
													return parsedAccess{}, false
												}
												out.pathBytes = v
												out.pathEsc = esc
											}
										}
									case 6:
										if string(rk) == "method" {
											rMatched = true
											if p.consumeNull() {
												out.methodBytes = nil
												out.methodEsc = false
											} else {
												v, esc, ok := p.scanString()
												if !ok {
													return parsedAccess{}, false
												}
												out.methodBytes = v
												out.methodEsc = esc
											}
										}
									case 9:
										switch string(rk) {
										case "remote_ip":
											rMatched = true
											if p.consumeNull() {
												remoteIP = nil
												remoteIPEsc = false
											} else {
												v, esc, ok := p.scanString()
												if !ok {
													return parsedAccess{}, false
												}
												remoteIP = v
												remoteIPEsc = esc
											}
										case "client_ip":
											rMatched = true
											if p.consumeNull() {
												clientIP = nil
												clientIPEsc = false
											} else {
												v, esc, ok := p.scanString()
												if !ok {
													return parsedAccess{}, false
												}
												clientIP = v
												clientIPEsc = esc
											}
										}
									}
								}
								if !rMatched {
									if !p.skipValue(0) {
										return parsedAccess{}, false
									}
								}
								p.skipWS()
								if p.consume(',') {
									continue
								}
								if p.consume('}') {
									break
								}
								return parsedAccess{}, false
							}
						}
					}
				}
			case 13:
				if string(key) == "bytes_written" {
					matched = true
					v, ok := p.scanInt64()
					if !ok {
						return parsedAccess{}, false
					}
					bytesWritten = v
				}
			}
		}
		if !matched {
			if !p.skipValue(0) {
				return parsedAccess{}, false
			}
		}

		p.skipWS()
		if p.consume(',') {
			continue
		}
		if p.consume('}') {
			break
		}
		return parsedAccess{}, false
	}

	p.skipWS()
	if p.pos != len(p.b) {
		return parsedAccess{}, false
	}
	if out.status < 100 || out.status >= 600 {
		return parsedAccess{}, false
	}
	if len(clientIP) > 0 {
		out.clientIPBytes = clientIP
		out.clientIPEsc = clientIPEsc
	} else {
		out.clientIPBytes = remoteIP
		out.clientIPEsc = remoteIPEsc
	}
	if hasSize && (sizeVal != 0 || bytesWritten == 0) {
		out.bytesSent = sizeVal
	} else {
		out.bytesSent = bytesWritten
	}
	return out, true
}

type jsonScanner struct {
	b   []byte
	pos int
}

func (s *jsonScanner) skipWS() {
	b := s.b
	i := s.pos
	n := len(b)
	if i < n && b[i] > ' ' {
		return
	}
	for i < n {
		c := b[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			i++
			continue
		}
		break
	}
	s.pos = i
}

func (s *jsonScanner) consume(c byte) bool {
	if s.pos < len(s.b) && s.b[s.pos] == c {
		s.pos++
		return true
	}
	return false
}

func (s *jsonScanner) consumeNull() bool {
	if s.pos+4 <= len(s.b) && string(s.b[s.pos:s.pos+4]) == "null" {
		s.pos += 4
		return true
	}
	return false
}

func (s *jsonScanner) scanString() (inner []byte, escaped bool, ok bool) {
	b := s.b
	n := len(b)
	i := s.pos
	if i >= n || b[i] != '"' {
		return nil, false, false
	}
	i++
	start := i
	for i+4 <= n {
		if jsonStrStop[b[i]]|jsonStrStop[b[i+1]]|jsonStrStop[b[i+2]]|jsonStrStop[b[i+3]] != 0 {
			break
		}
		i += 4
	}
	for i < n {
		st := jsonStrStop[b[i]]
		if st == 0 {
			i++
			continue
		}
		if st == 2 {
			s.pos = i + 1
			return b[start:i], false, true
		}
		return s.scanStringSlow(start, i)
	}
	return nil, false, false
}

func (s *jsonScanner) scanStringSlow(start, i int) (inner []byte, escaped bool, ok bool) {
	b := s.b
	n := len(b)
	for i < n {
		c := b[i]
		if c == '"' {
			s.pos = i + 1
			return b[start:i], escaped, true
		}
		if c == '\\' {
			escaped = true
			i++
			if i >= n {
				return nil, false, false
			}
			switch b[i] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				i++
			case 'u':
				if i+5 > n {
					return nil, false, false
				}
				if !isHexDigit(b[i+1]) || !isHexDigit(b[i+2]) || !isHexDigit(b[i+3]) || !isHexDigit(b[i+4]) {
					return nil, false, false
				}
				i += 5
			default:
				return nil, false, false
			}
			continue
		}
		if c < 0x20 {
			return nil, false, false
		}
		i++
	}
	return nil, false, false
}

func (s *jsonScanner) scanNumber() ([]byte, bool) {
	b := s.b
	n := len(b)
	i := s.pos
	start := i
	if i < n && b[i] == '-' {
		i++
	}
	if i >= n {
		return nil, false
	}
	if b[i] == '0' {
		i++
	} else if b[i] >= '1' && b[i] <= '9' {
		i++
		for i < n && b[i] >= '0' && b[i] <= '9' {
			i++
		}
	} else {
		return nil, false
	}
	if i < n && b[i] == '.' {
		i++
		dStart := i
		for i < n && b[i] >= '0' && b[i] <= '9' {
			i++
		}
		if i == dStart {
			return nil, false
		}
	}
	if i < n && (b[i] == 'e' || b[i] == 'E') {
		i++
		if i < n && (b[i] == '+' || b[i] == '-') {
			i++
		}
		dStart := i
		for i < n && b[i] >= '0' && b[i] <= '9' {
			i++
		}
		if i == dStart {
			return nil, false
		}
	}
	s.pos = i
	return b[start:i], true
}

func (s *jsonScanner) scanInt64() (int64, bool) {
	b := s.b
	n := len(b)
	i := s.pos
	if i >= n {
		return 0, false
	}
	neg := false
	if b[i] == '-' {
		neg = true
		i++
		if i >= n {
			return 0, false
		}
	}
	var val uint64
	if b[i] == '0' {
		i++
		if i < n && b[i] >= '0' && b[i] <= '9' {
			return 0, false
		}
	} else if b[i] >= '1' && b[i] <= '9' {
		const maxU64Div10 = (1<<63 - 1) / 10
		val = uint64(b[i] - '0')
		i++
		for i < n && b[i] >= '0' && b[i] <= '9' {
			d := uint64(b[i] - '0')
			if val > maxU64Div10 {
				// Fall back to strconv for edge-case 64-bit boundary values (e.g. MinInt64).
				start := s.pos
				for i < n && b[i] >= '0' && b[i] <= '9' {
					i++
				}
				if i < n && (b[i] == '.' || b[i] == 'e' || b[i] == 'E') {
					return 0, false
				}
				v, err := strconv.ParseInt(string(b[start:i]), 10, 64)
				if err != nil {
					return 0, false
				}
				s.pos = i
				return v, true
			}
			val = val*10 + d
			i++
		}
	} else {
		return 0, false
	}
	if i < n && (b[i] == '.' || b[i] == 'e' || b[i] == 'E') {
		return 0, false
	}
	s.pos = i
	if neg {
		if val > 1<<63 {
			return 0, false
		}
		return -int64(val), true
	}
	if val > 1<<63-1 {
		return 0, false
	}
	return int64(val), true
}

func (s *jsonScanner) skipValue(depth int) bool {
	if depth > 64 || s.pos >= len(s.b) {
		return false
	}
	switch s.b[s.pos] {
	case '"':
		_, _, ok := s.scanString()
		return ok
	case '{':
		s.pos++
		s.skipWS()
		if s.consume('}') {
			return true
		}
		for {
			s.skipWS()
			if _, _, ok := s.scanString(); !ok {
				return false
			}
			s.skipWS()
			if !s.consume(':') {
				return false
			}
			s.skipWS()
			if !s.skipValue(depth + 1) {
				return false
			}
			s.skipWS()
			if s.consume(',') {
				continue
			}
			return s.consume('}')
		}
	case '[':
		s.pos++
		s.skipWS()
		if s.consume(']') {
			return true
		}
		for {
			s.skipWS()
			if !s.skipValue(depth + 1) {
				return false
			}
			s.skipWS()
			if s.consume(',') {
				continue
			}
			return s.consume(']')
		}
	case 't':
		if s.pos+4 <= len(s.b) && string(s.b[s.pos:s.pos+4]) == "true" {
			s.pos += 4
			return true
		}
		return false
	case 'f':
		if s.pos+5 <= len(s.b) && string(s.b[s.pos:s.pos+5]) == "false" {
			s.pos += 5
			return true
		}
		return false
	case 'n':
		return s.consumeNull()
	default:
		_, ok := s.scanNumber()
		return ok
	}
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func parseHex4(b []byte) (rune, bool) {
	var v rune
	for i := 0; i < 4; i++ {
		c := b[i]
		v <<= 4
		switch {
		case c >= '0' && c <= '9':
			v |= rune(c - '0')
		case c >= 'a' && c <= 'f':
			v |= rune(c - 'a' + 10)
		case c >= 'A' && c <= 'F':
			v |= rune(c - 'A' + 10)
		default:
			return 0, false
		}
	}
	return v, true
}

func unescapeJSONStringInto(src []byte, dst *[]byte) ([]byte, bool) {
	out := (*dst)[:0]
	for i := 0; i < len(src); i++ {
		c := src[i]
		if c != '\\' {
			out = append(out, c)
			continue
		}
		i++
		if i >= len(src) {
			return nil, false
		}
		switch src[i] {
		case '"', '\\', '/':
			out = append(out, src[i])
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'u':
			if i+4 >= len(src) {
				return nil, false
			}
			r1, ok := parseHex4(src[i+1 : i+5])
			if !ok {
				return nil, false
			}
			i += 4
			if utf16.IsSurrogate(r1) && i+6 < len(src) && src[i+1] == '\\' && src[i+2] == 'u' {
				if r2, ok2 := parseHex4(src[i+3 : i+7]); ok2 {
					r1 = utf16.DecodeRune(r1, r2)
					i += 6
				}
			}
			var ubuf [utf8.UTFMax]byte
			n := utf8.EncodeRune(ubuf[:], r1)
			out = append(out, ubuf[:n]...)
		default:
			return nil, false
		}
	}
	*dst = out
	return out, true
}

func topCounts(m map[string]int, limit int) []CountItem {
	items := make([]CountItem, 0, len(m))
	for k, v := range m {
		items = append(items, CountItem{Key: k, Count: v})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Count == items[j].Count {
			return items[i].Key < items[j].Key
		}
		return items[i].Count > items[j].Count
	})
	if len(items) > limit {
		items = items[:limit]
	}
	return items
}
