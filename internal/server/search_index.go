package server

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/Bistutu/keel/internal/catalog"
	"github.com/Bistutu/keel/internal/model"
)

const (
	searchIndexTTL      = 10 * time.Second
	maxSearchHits       = 40
	maxSearchPrefixLen  = 8
	searchScanFastLimit = 256
)

type searchDoc struct {
	hit           model.SearchHit
	kindRank      int
	titleLower    string
	subtitleLower string
	hayLower      string
}

type searchSnapshot struct {
	builtAt        time.Time
	docs           []searchDoc
	prefixPostings map[string][]uint32
	trigrams       map[string][]uint32
}

type searchIndex struct {
	buildMu sync.Mutex
	snap    atomic.Pointer[searchSnapshot]
}

var (
	staticCatalogSearchOnce sync.Once
	staticCatalogSearchDocs []searchDoc
)

func cachedCatalogSearchDocs() []searchDoc {
	staticCatalogSearchOnce.Do(func() {
		zhApps := catalog.ListLang("", "", "zh")
		enApps := catalog.ListLang("", "", "en")
		enByID := make(map[string]catalog.Template, len(enApps))
		for _, ea := range enApps {
			enByID[ea.ID] = ea
		}
		docs := make([]searchDoc, 0, len(zhApps))
		for _, tpl := range zhApps {
			ea := enByID[tpl.ID]
			hit := model.SearchHit{
				Kind:     "app",
				ID:       tpl.ID,
				Title:    tpl.Name,
				Subtitle: tpl.Category + " · " + tpl.Summary,
				Route:    "apps",
			}
			hay := strings.ToLower(strings.Join([]string{
				tpl.ID, tpl.Name, tpl.Category,
				tpl.Summary, ea.Summary,
				tpl.Description, ea.Description,
				tpl.Image,
			}, " "))
			docs = append(docs, searchDoc{
				hit:           hit,
				kindRank:      5,
				titleLower:    strings.ToLower(hit.Title),
				subtitleLower: strings.ToLower(hit.Subtitle),
				hayLower:      hay,
			})
		}
		staticCatalogSearchDocs = docs
	})
	return staticCatalogSearchDocs
}

func (s *Server) searchIdx() *searchIndex {
	return &s.searchIndex
}

// InvalidateSearchIndex clears the cached global search snapshot so the next query
// rebuilds from current store and runtime state.
func (s *Server) InvalidateSearchIndex() {
	if s == nil {
		return
	}
	s.searchIndex.snap.Store(nil)
}

func (s *Server) querySearchIndex(ctx context.Context, rawQuery string, fresh bool) []model.SearchHit {
	q := strings.ToLower(strings.TrimSpace(rawQuery))
	if q == "" {
		return []model.SearchHit{}
	}
	snap := s.getSearchSnapshot(ctx, fresh)
	if snap == nil || len(snap.docs) == 0 {
		return []model.SearchHit{}
	}
	return snap.search(q, maxSearchHits)
}

func (s *Server) getSearchSnapshot(ctx context.Context, fresh bool) *searchSnapshot {
	idx := &s.searchIndex
	now := time.Now()
	if !fresh {
		if snap := idx.snap.Load(); snap != nil && now.Sub(snap.builtAt) < searchIndexTTL {
			return snap
		}
	}

	// Singleflight rebuild so concurrent keystrokes never stampede backends.
	idx.buildMu.Lock()
	defer idx.buildMu.Unlock()
	now = time.Now()
	if !fresh {
		if snap := idx.snap.Load(); snap != nil && now.Sub(snap.builtAt) < searchIndexTTL {
			return snap
		}
	}
	snap := s.buildSearchSnapshot(ctx, now)
	idx.snap.Store(snap)
	return snap
}

func (s *Server) buildSearchSnapshot(ctx context.Context, now time.Time) *searchSnapshot {
	if ctx == nil {
		ctx = context.Background()
	}
	catDocs := cachedCatalogSearchDocs()
	docs := make([]searchDoc, 0, len(catDocs)+64)
	add := func(kindRank int, hit model.SearchHit, extraHay string) {
		tl := strings.ToLower(hit.Title)
		sl := strings.ToLower(hit.Subtitle)
		hay := strings.ToLower(extraHay)
		if hay == "" {
			hay = tl + " " + sl
		}
		docs = append(docs, searchDoc{
			hit:           hit,
			kindRank:      kindRank,
			titleLower:    tl,
			subtitleLower: sl,
			hayLower:      hay,
		})
	}

	if s.proxy != nil {
		if sites, err := s.proxy.ListSites(); err == nil {
			for _, st := range sites {
				domains := strings.Join(st.Domains, " ")
				add(0, model.SearchHit{
					Kind:     "site",
					ID:       st.Name,
					Title:    st.Name,
					Subtitle: strings.Join(st.Domains, ", "),
					Route:    "sites?tab=sites",
				}, st.Name+" "+domains)
			}
		}
	}
	if s.runtime != nil && ctx.Err() == nil {
		if stacks, err := s.runtime.ListStacks(); err == nil {
			for _, st := range stacks {
				add(1, model.SearchHit{
					Kind:     "stack",
					ID:       st.Name,
					Title:    st.Name,
					Subtitle: st.Status,
					Route:    "containers?tab=stacks",
				}, st.Name+" "+st.Description)
			}
		}
		if svcs, err := s.runtime.ListServices(); err == nil {
			for _, sv := range svcs {
				add(2, model.SearchHit{
					Kind:     "service",
					ID:       sv.Name,
					Title:    sv.Name,
					Subtitle: sv.ExecStart,
					Route:    "services",
				}, sv.Name+" "+sv.Description)
			}
		}
		if caps, _ := s.capabilitiesCached(false); caps.Docker && ctx.Err() == nil {
			if cs, err := s.runtime.ListContainers(ctx, true); err == nil {
				for _, c := range cs {
					add(3, model.SearchHit{
						Kind:     "container",
						ID:       c.ID,
						Title:    c.Name,
						Subtitle: c.Image,
						Route:    "containers?tab=containers",
					}, c.Name+" "+c.Image)
				}
			}
		}
	}
	if s.plans != nil {
		if plist, err := s.plans.ListSummaries("", 200); err == nil {
			for _, p := range plist {
				add(4, model.SearchHit{
					Kind:     "plan",
					ID:       p.ID,
					Title:    p.Title,
					Subtitle: p.Status,
					Route:    "plans?tab=pending",
				}, p.Title+" "+p.ResourceName)
			}
		}
	}

	// Static offline catalog docs are pre-built once and appended directly.
	docs = append(docs, catDocs...)

	for _, c := range s.loadCertMeta() {
		add(6, model.SearchHit{
			Kind:     "cert",
			ID:       c.ID,
			Title:    c.Host,
			Subtitle: fmt.Sprintf("%dd left", c.DaysRemaining),
			Route:    "sites?tab=certs",
		}, c.Host+" "+c.Issuer)
	}
	if s.backup != nil {
		if scheds, err := s.backup.ListSchedules(); err == nil {
			for _, sc := range scheds {
				add(7, model.SearchHit{
					Kind:     "schedule",
					ID:       sc.ID,
					Title:    sc.Name,
					Subtitle: sc.CronExpr,
					Route:    "automation?tab=cron",
				}, sc.Name+" "+sc.Command)
			}
		}
	}
	if s.dbmgr != nil {
		if conns, err := s.dbmgr.ListConnections(); err == nil {
			for _, cn := range conns {
				// Intentionally exclude Password/SecretKey from indexed haystack.
				hay := strings.Join([]string{cn.Name, cn.Engine, cn.Host, cn.Database, cn.Notes}, " ")
				sub := cn.Engine
				if cn.Host != "" {
					if cn.Port > 0 {
						sub = fmt.Sprintf("%s · %s:%d", cn.Engine, cn.Host, cn.Port)
					} else {
						sub = fmt.Sprintf("%s · %s", cn.Engine, cn.Host)
					}
				} else if cn.FilePath != "" {
					sub = fmt.Sprintf("%s · %s", cn.Engine, cn.FilePath)
				}
				add(8, model.SearchHit{
					Kind:     "database",
					ID:       cn.ID,
					Title:    cn.Name,
					Subtitle: sub,
					Route:    "databases",
				}, hay)
			}
		}
	}
	if s.acme != nil {
		for _, ord := range s.acme.ListOrders() {
			// Intentionally exclude token keys and challenge secrets from indexed haystack.
			domains := strings.Join(ord.Domains, ", ")
			hay := strings.Join([]string{domains, ord.ID, ord.Status, ord.ChallengeType, ord.DNSProvider}, " ")
			title := domains
			if title == "" {
				title = ord.ID
			}
			sub := ord.Status
			if ord.ChallengeType != "" {
				sub = fmt.Sprintf("%s · %s", ord.Status, ord.ChallengeType)
			}
			add(9, model.SearchHit{
				Kind:     "acme",
				ID:       ord.ID,
				Title:    title,
				Subtitle: sub,
				Route:    "sites?tab=acme",
			}, hay)
		}
	}
	if s.alerts != nil {
		for _, rl := range s.alerts.ListRules() {
			hay := strings.Join([]string{rl.Name, rl.Type, rl.Target, rl.Severity}, " ")
			add(10, model.SearchHit{
				Kind:     "alert",
				ID:       rl.ID,
				Title:    rl.Name,
				Subtitle: fmt.Sprintf("%s · %s", rl.Severity, rl.Type),
				Route:    "alerts?tab=rules",
			}, hay)
		}
		for _, ch := range s.alerts.ListChannels() {
			// Intentionally exclude TargetURL, SecretKey, and ChatID to prevent secret leakage.
			add(10, model.SearchHit{
				Kind:     "alert",
				ID:       ch.ID,
				Title:    ch.Name,
				Subtitle: ch.Type,
				Route:    "alerts?tab=channels",
			}, ch.Name+" "+ch.Type)
		}
	}
	if s.firewall != nil {
		if fwState, err := s.firewall.GetState(); err == nil {
			for _, rl := range fwState.Rules {
				hay := strings.Join([]string{rl.Comment, rl.Port, rl.Source, rl.Action, rl.Protocol}, " ")
				title := strings.TrimSpace(rl.Comment)
				if title == "" {
					title = fmt.Sprintf("%s %s/%s", rl.Action, rl.Protocol, rl.Port)
				}
				sub := fmt.Sprintf("%s %s", rl.Action, rl.Direction)
				if rl.Port != "" {
					sub += " " + rl.Protocol + "/" + rl.Port
				}
				if rl.Source != "" {
					sub += " from " + rl.Source
				}
				add(11, model.SearchHit{
					Kind:     "firewall",
					ID:       rl.ID,
					Title:    title,
					Subtitle: sub,
					Route:    "firewall",
				}, hay)
			}
		}
	}
	if s.backup != nil {
		if archs, err := s.backup.ListArchives(); err == nil {
			for _, a := range archs {
				hay := strings.Join([]string{a.Filename, a.ID, a.PolicyID}, " ")
				sub := a.PolicyID
				if a.Encrypted {
					if sub != "" {
						sub += " · encrypted"
					} else {
						sub = "encrypted"
					}
				}
				add(12, model.SearchHit{
					Kind:     "backup",
					ID:       a.ID,
					Title:    a.Filename,
					Subtitle: sub,
					Route:    "automation?tab=backups",
				}, hay)
			}
		}
	}
	if s.probes != nil {
		for _, ps := range s.probes.ListStatuses() {
			hay := strings.Join([]string{ps.Target.Name, ps.Target.Type, ps.Target.URLOrAddr, ps.State}, " ")
			add(13, model.SearchHit{
				Kind:     "probe",
				ID:       ps.Target.ID,
				Title:    ps.Target.Name,
				Subtitle: fmt.Sprintf("%s · %s", strings.ToUpper(ps.Target.Type), ps.State),
				Route:    "overview",
			}, hay)
		}
	}

	var prefixPostings map[string][]uint32
	var trigrams map[string][]uint32
	// lookupCandidates uses direct linear scan when len(docs) <= searchScanFastLimit;
	// skip allocating inverted maps entirely in that common case.
	if len(docs) > searchScanFastLimit {
		prefixPostings = make(map[string][]uint32, len(docs)*8)
		trigrams = make(map[string][]uint32, len(docs)*12)
		for i := range docs {
			id := uint32(i)
			toks := splitSearchTokens(docs[i].hayLower)
			seenPrefix := make(map[string]struct{}, len(toks)*4)
			seenTri := make(map[string]struct{}, 16)
			for _, tok := range toks {
				runes := []rune(tok)
				limit := len(runes)
				if limit == 0 {
					continue
				}
				pMax := min(limit, maxSearchPrefixLen)
				for n := 1; n <= pMax; n++ {
					p := string(runes[:n])
					if _, dup := seenPrefix[p]; !dup {
						seenPrefix[p] = struct{}{}
						prefixPostings[p] = append(prefixPostings[p], id)
					}
				}
				if limit >= 3 {
					for start := 0; start+3 <= limit; start++ {
						tri := string(runes[start : start+3])
						if _, dup := seenTri[tri]; !dup {
							seenTri[tri] = struct{}{}
							trigrams[tri] = append(trigrams[tri], id)
						}
					}
				}
			}
		}
	}

	return &searchSnapshot{
		builtAt:        now,
		docs:           docs,
		prefixPostings: prefixPostings,
		trigrams:       trigrams,
	}
}

func (snap *searchSnapshot) search(q string, limit int) []model.SearchHit {
	type scoredHit struct {
		doc   *searchDoc
		score int
	}

	candidates := snap.lookupCandidates(q)
	var matches []scoredHit
	if candidates != nil {
		matches = make([]scoredHit, 0, min(len(candidates), limit))
		for _, id := range candidates {
			d := &snap.docs[id]
			if !strings.Contains(d.hayLower, q) {
				continue
			}
			matches = append(matches, scoredHit{doc: d, score: scoreSearchDoc(d, q)})
		}
	} else {
		matches = make([]scoredHit, 0, min(len(snap.docs), limit))
		for i := range snap.docs {
			d := &snap.docs[i]
			if !strings.Contains(d.hayLower, q) {
				continue
			}
			matches = append(matches, scoredHit{doc: d, score: scoreSearchDoc(d, q)})
		}
	}

	if len(matches) == 0 {
		return []model.SearchHit{}
	}
	sort.Slice(matches, func(i, j int) bool {
		if matches[i].score != matches[j].score {
			return matches[i].score > matches[j].score
		}
		if matches[i].doc.kindRank != matches[j].doc.kindRank {
			return matches[i].doc.kindRank < matches[j].doc.kindRank
		}
		if matches[i].doc.hit.Title != matches[j].doc.hit.Title {
			return matches[i].doc.hit.Title < matches[j].doc.hit.Title
		}
		return matches[i].doc.hit.ID < matches[j].doc.hit.ID
	})
	if len(matches) > limit {
		matches = matches[:limit]
	}
	out := make([]model.SearchHit, len(matches))
	for i, m := range matches {
		out[i] = m.doc.hit
	}
	return out
}

func (snap *searchSnapshot) lookupCandidates(q string) []uint32 {
	if len(snap.docs) <= searchScanFastLimit {
		return nil // direct contiguous scan is faster & catches every substring with zero map lookups
	}
	toks := splitSearchTokens(q)
	if len(toks) == 0 {
		return nil
	}
	var lists [][]uint32
	for idx, tok := range toks {
		runes := []rune(tok)
		if len(runes) == 0 {
			continue
		}
		if idx == 0 {
			// The first token may start mid-token in hayLower (e.g. "e-042" matching "node-0420"
			// or "yzzy" matching "xyzzy"), so only trigram lookup is sound (skip if < 3 runes).
			if len(runes) >= 3 {
				tri := string(runes[:3])
				tlist := snap.trigrams[tri]
				if len(tlist) == 0 {
					return []uint32{}
				}
				lists = append(lists, tlist)
			}
			continue
		}
		// Subsequent tokens follow a separator in q, so they MUST match the prefix of a doc token.
		key := tok
		if len(runes) > maxSearchPrefixLen {
			key = string(runes[:maxSearchPrefixLen])
		}
		plist := snap.prefixPostings[key]
		if len(plist) == 0 {
			return []uint32{}
		}
		lists = append(lists, plist)
	}
	if len(lists) == 0 {
		return nil
	}
	sort.Slice(lists, func(i, j int) bool { return len(lists[i]) < len(lists[j]) })
	acc := lists[0]
	for _, next := range lists[1:] {
		acc = intersectSortedUint32(acc, next)
		if len(acc) == 0 {
			return acc
		}
	}
	return acc
}

func scoreSearchDoc(d *searchDoc, q string) int {
	switch {
	case d.titleLower == q:
		return 400
	case strings.HasPrefix(d.titleLower, q):
		return 300
	case strings.Contains(d.titleLower, q):
		return 200
	case strings.Contains(d.subtitleLower, q):
		return 150
	default:
		return 100
	}
}

func splitSearchTokens(s string) []string {
	var out []string
	start := -1
	for i, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			if start < 0 {
				start = i
			}
		} else if start >= 0 {
			out = append(out, s[start:i])
			start = -1
		}
	}
	if start >= 0 {
		out = append(out, s[start:])
	}
	return out
}

func intersectSortedUint32(a, b []uint32) []uint32 {
	out := make([]uint32, 0, min(len(a), len(b)))
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		switch {
		case a[i] == b[j]:
			out = append(out, a[i])
			i++
			j++
		case a[i] < b[j]:
			i++
		default:
			j++
		}
	}
	return out
}
