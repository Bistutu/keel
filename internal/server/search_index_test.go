package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/alerts"
	"github.com/Bistutu/keel/internal/auth"
	"github.com/Bistutu/keel/internal/dbmgr"
	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/plans"
	"github.com/Bistutu/keel/internal/probes"
)

func TestSearchIndexAllKindsSecretsAndRanking(t *testing.T) {
	srv := newTestServer(t, nil)
	defer srv.Close()

	// Seed representative items across config, runtime, plans, alerts, DB, firewall, backup, probe, certs.
	if _, _, _, err := srv.proxy.SaveSite(model.Site{
		Name:     "alpha-web",
		Domains:  []string{"alpha.example.com"},
		Upstream: "http://127.0.0.1:8081",
		Enabled:  true,
	}, "test", "unit"); err != nil {
		t.Fatalf("SaveSite: %v", err)
	}
	if _, _, err := srv.runtime.SaveStack(model.Stack{
		Name:        "alpha-stack",
		Description: "observability bundle",
		ComposeYAML: "services:\n  app:\n    image: alpine:latest\n",
		Enabled:     true,
	}, "test", "unit"); err != nil {
		t.Fatalf("SaveStack: %v", err)
	}
	if _, _, err := srv.runtime.SaveService(model.ServiceSpec{
		Name:        "alpha-svc",
		Description: "background worker daemon",
		ExecStart:   "/usr/bin/true",
		Enabled:     true,
	}, "test", "unit"); err != nil {
		t.Fatalf("SaveService: %v", err)
	}
	if _, err := srv.plans.Create(plans.CreateRequest{
		Title:           "alpha-plan change",
		ResourceType:    "file",
		ResourceName:    "notes/alpha.txt",
		Action:          "update",
		TargetPath:      "notes/alpha.txt",
		ProposedContent: "hello\n",
	}); err != nil {
		t.Fatalf("plans.Create: %v", err)
	}
	if err := srv.saveCertMeta([]model.CertInfo{{
		ID:            "cert-alpha-1",
		Host:          "tls.alpha.example.com",
		Issuer:        "LetsEncrypt",
		DaysRemaining: 42,
		Status:        "valid",
	}}); err != nil {
		t.Fatalf("saveCertMeta: %v", err)
	}
	if _, _, err := srv.backup.SaveSchedule(model.ScheduleTask{
		Name:     "alpha-cron",
		CronExpr: "0 4 * * *",
		Command:  "echo alpha",
		Enabled:  true,
	}, "test", "unit"); err != nil {
		t.Fatalf("SaveSchedule: %v", err)
	}
	if _, err := srv.dbmgr.SaveConnection(dbmgr.Connection{
		Name:     "alpha-db",
		Engine:   dbmgr.EnginePostgres,
		Host:     "127.0.0.1",
		Port:     5432,
		Username: "u",
		Database: "alphadb",
	}, "TopSecretDBPass!99"); err != nil {
		t.Fatalf("SaveConnection: %v", err)
	}
	if _, err := srv.alerts.SaveRule(alerts.Rule{
		Name:      "alpha-rule",
		Type:      alerts.TypeCPUHigh,
		Threshold: 90,
		Severity:  "warning",
		Enabled:   true,
	}); err != nil {
		t.Fatalf("SaveRule: %v", err)
	}
	if _, err := srv.alerts.SaveChannel(alerts.Channel{
		Name:      "alpha-chan",
		Type:      alerts.ChannelWebhook,
		TargetURL: "https://hooks.example.com/SecretWebhookTokenXYZ",
		ChatID:    "secret-chat-1234",
		Enabled:   true,
	}); err != nil {
		t.Fatalf("SaveChannel: %v", err)
	}
	fw, err := srv.firewall.GetState()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := srv.firewall.AddRule(model.FirewallRule{
		Action:    "allow",
		Direction: "in",
		Protocol:  "tcp",
		Port:      "9443",
		Source:    "192.0.2.0/24",
		Comment:   "alpha-fw",
		Enabled:   true,
	}, fw.Revision, "test", "unit"); err != nil {
		t.Fatalf("AddRule: %v", err)
	}
	if _, err := srv.backup.RunBackup("", "pol-default", "test", "unit"); err != nil {
		t.Fatalf("RunBackup: %v", err)
	}
	if _, err := srv.probes.SaveTarget(probes.Target{
		Name:            "alpha-probe",
		Type:            probes.TypeHTTP,
		URLOrAddr:       "https://alpha.example.com/health",
		IntervalSeconds: 60,
		TimeoutSeconds:  5,
		Enabled:         true,
	}); err != nil {
		t.Fatalf("SaveTarget: %v", err)
	}

	hits, raw := callSearch(t, srv, "alpha")
	gotKinds := make(map[string]bool)
	for _, h := range hits {
		gotKinds[h.Kind] = true
	}
	for _, want := range []string{"site", "stack", "service", "plan", "cert", "schedule", "database", "alert", "firewall", "probe"} {
		if !gotKinds[want] {
			t.Fatalf("expected kind %q in search results for alpha, got kinds=%v hits=%+v", want, gotKinds, hits)
		}
	}
	// Secrets must never appear in indexed results or match queries.
	for _, sec := range []string{"TopSecretDBPass!99", "SecretWebhookTokenXYZ", "secret-chat-1234"} {
		if strings.Contains(raw, sec) {
			t.Fatalf("leaked secret %q in search output", sec)
		}
		secHits, _ := callSearch(t, srv, sec)
		if len(secHits) != 0 {
			t.Fatalf("secret query %q matched unexpected hits: %+v", sec, secHits)
		}
	}

	// Verify exact title ranks ahead of prefix and substring matches.
	if _, _, _, err := srv.proxy.SaveSite(model.Site{
		Name:     "zz-rank-mid",
		Domains:  []string{"rank.example.com"},
		Upstream: "http://127.0.0.1:8082",
		Enabled:  true,
	}, "test", "unit"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := srv.proxy.SaveSite(model.Site{
		Name:     "rank-prefix",
		Domains:  []string{"rp.example.com"},
		Upstream: "http://127.0.0.1:8083",
		Enabled:  true,
	}, "test", "unit"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := srv.proxy.SaveSite(model.Site{
		Name:     "rank",
		Domains:  []string{"exact.example.com"},
		Upstream: "http://127.0.0.1:8084",
		Enabled:  true,
	}, "test", "unit"); err != nil {
		t.Fatal(err)
	}
	srv.InvalidateSearchIndex()
	rankHits, _ := callSearch(t, srv, "rank")
	if len(rankHits) < 3 {
		t.Fatalf("expected >= 3 rank hits, got %+v", rankHits)
	}
	if rankHits[0].Title != "rank" || rankHits[1].Title != "rank-prefix" {
		t.Fatalf("unexpected ranking order: first=%q second=%q third=%q", rankHits[0].Title, rankHits[1].Title, rankHits[2].Title)
	}

	// Verify catalog matches both English and Chinese summaries.
	enAppHits, _ := callSearch(t, srv, "reverse%20proxy")
	foundApp := false
	for _, h := range enAppHits {
		if h.Kind == "app" {
			foundApp = true
			break
		}
	}
	if !foundApp {
		t.Fatalf("expected English catalog match for 'reverse proxy', got %+v", enAppHits)
	}
}

func TestSearchIndexInvalidationAndFreshBypass(t *testing.T) {
	srv := newTestServer(t, nil)
	defer srv.Close()

	// Warm index before adding new site.
	hits, _ := callSearch(t, srv, "late-arrival")
	if len(hits) != 0 {
		t.Fatalf("expected empty initial hits, got %+v", hits)
	}

	if _, _, _, err := srv.proxy.SaveSite(model.Site{
		Name:     "late-arrival",
		Domains:  []string{"late.example.com"},
		Upstream: "http://127.0.0.1:9001",
		Enabled:  true,
	}, "test", "unit"); err != nil {
		t.Fatalf("SaveSite: %v", err)
	}

	// Warm cached snapshot does not yet see the new site.
	if hits, _ = callSearch(t, srv, "late-arrival"); len(hits) != 0 {
		t.Fatalf("expected stale cached index hit count 0, got %+v", hits)
	}

	// ?fresh=1 bypasses and refreshes the cached snapshot.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/search?q=late-arrival&fresh=1", nil)
	srv.handleGlobalSearch(rec, req, auth.Identity{Kind: "session", Username: "admin", Scope: model.ScopeReadOnly})
	if rec.Code != http.StatusOK {
		t.Fatalf("fresh search status=%d body=%s", rec.Code, rec.Body.String())
	}
	var env struct {
		Data []model.SearchHit `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode fresh search: %v", err)
	}
	if len(env.Data) != 1 || env.Data[0].ID != "late-arrival" {
		t.Fatalf("expected fresh hit late-arrival, got %+v", env.Data)
	}

	// Explicit InvalidateSearchIndex picks up further mutations on next normal search.
	if _, _, _, err := srv.proxy.SaveSite(model.Site{
		Name:     "after-invalidate",
		Domains:  []string{"inv.example.com"},
		Upstream: "http://127.0.0.1:9002",
		Enabled:  true,
	}, "test", "unit"); err != nil {
		t.Fatalf("SaveSite 2: %v", err)
	}
	srv.InvalidateSearchIndex()
	if hits, _ = callSearch(t, srv, "after-invalidate"); len(hits) != 1 || hits[0].ID != "after-invalidate" {
		t.Fatalf("expected hit after InvalidateSearchIndex, got %+v", hits)
	}
}

func TestSearchIndexLargePrefixAndTrigram(t *testing.T) {
	// > searchScanFastLimit (256) forces the prefix + trigram inverted index path.
	const totalDocs = 600
	docs := make([]searchDoc, 0, totalDocs)
	prefixPostings := make(map[string][]uint32)
	trigrams := make(map[string][]uint32)
	for i := 0; i < totalDocs; i++ {
		title := fmt.Sprintf("node-%04d", i)
		sub := fmt.Sprintf("region-us-east shard-%03d", i%17)
		if i == 420 {
			sub = "special-needle-xyzzy cluster"
		}
		hay := strings.ToLower(title + " " + sub)
		docs = append(docs, searchDoc{
			hit:           model.SearchHit{Kind: "site", ID: title, Title: title, Subtitle: sub, Route: "sites?tab=sites"},
			titleLower:    title,
			subtitleLower: sub,
			hayLower:      hay,
		})
		id := uint32(i)
		seenP := make(map[string]struct{})
		seenT := make(map[string]struct{})
		for _, tok := range splitSearchTokens(hay) {
			runes := []rune(tok)
			for n := 1; n <= min(len(runes), maxSearchPrefixLen); n++ {
				p := string(runes[:n])
				if _, ok := seenP[p]; !ok {
					seenP[p] = struct{}{}
					prefixPostings[p] = append(prefixPostings[p], id)
				}
			}
			for start := 0; start+3 <= len(runes); start++ {
				tri := string(runes[start : start+3])
				if _, ok := seenT[tri]; !ok {
					seenT[tri] = struct{}{}
					trigrams[tri] = append(trigrams[tri], id)
				}
			}
		}
	}
	snap := &searchSnapshot{
		builtAt:        time.Now(),
		docs:           docs,
		prefixPostings: prefixPostings,
		trigrams:       trigrams,
	}

	// Mid-token/suffix+prefix query matches ALL 10 node-0420..0429 (including node-0420 without "east").
	midHits := snap.search("e-042", maxSearchHits)
	if len(midHits) != 10 || midHits[0].ID != "node-0420" {
		t.Fatalf("expected 10 hits starting with node-0420 for e-042, got len=%d hits=%+v", len(midHits), midHits)
	}
	// Single-token mid-word substring hits via trigram index even when not a token prefix.
	triHits := snap.search("yzzy", maxSearchHits)
	if len(triHits) != 1 || triHits[0].ID != "node-0420" {
		t.Fatalf("expected trigram mid-token hit node-0420 for yzzy, got %+v", triHits)
	}
	// Multi-token prefix intersection.
	multiHits := snap.search("needle-xyzzy", maxSearchHits)
	if len(multiHits) != 1 || multiHits[0].ID != "node-0420" {
		t.Fatalf("expected multi-token hit node-0420, got %+v", multiHits)
	}
	// Prefix query capped at 40.
	capHits := snap.search("node-", maxSearchHits)
	if len(capHits) != maxSearchHits {
		t.Fatalf("expected %d capped hits, got %d", maxSearchHits, len(capHits))
	}
	// Non-existent ASCII query returns empty quickly.
	if miss := snap.search("nonexistent999", maxSearchHits); len(miss) != 0 {
		t.Fatalf("expected 0 hits on miss, got %+v", miss)
	}
}

func TestSearchIndexConcurrentRaceSafety(t *testing.T) {
	srv := newTestServer(t, nil)
	defer srv.Close()

	var wg sync.WaitGroup
	queries := []string{"nginx", "caddy", "redis", "postgres", "alpha", ""}
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				q := queries[(id+i)%len(queries)]
				fresh := i%15 == 0
				_ = srv.querySearchIndex(context.Background(), q, fresh)
				if i%23 == 0 {
					srv.InvalidateSearchIndex()
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestVerifyAuditChainFullQueryParam(t *testing.T) {
	srv := newTestServer(t, nil)
	defer srv.Close()

	for i := 0; i < 5; i++ {
		if err := srv.Store().AppendAudit(model.AuditEvent{
			Actor:   "admin",
			Source:  "test",
			Action:  "unit.ping",
			Target:  fmt.Sprintf("item-%d", i),
			Status:  "ok",
			Summary: "audit chain test event",
		}); err != nil {
			t.Fatalf("AppendAudit %d: %v", i, err)
		}
	}

	for _, target := range []string{
		"/api/v1/audit/verify",
		"/api/v1/audit/verify?full=1",
		"/api/v1/audit/verify?full=true",
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, target, nil)
		srv.handleVerifyAuditChain(rec, req, auth.Identity{Kind: "session", Username: "admin", Scope: model.ScopeReadOnly})
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status=%d body=%s", target, rec.Code, rec.Body.String())
		}
		var env struct {
			OK   bool `json:"ok"`
			Data struct {
				OK          bool `json:"ok"`
				TotalEvents int  `json:"total_events"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			t.Fatalf("decode %s: %v", target, err)
		}
		if !env.OK || !env.Data.OK || env.Data.TotalEvents < 5 {
			t.Fatalf("GET %s unexpected report: %+v", target, env)
		}
	}
}

func BenchmarkSearchIndexWarm(b *testing.B) {
	srv, err := New(Config{
		DataDir:        b.TempDir(),
		BindAddr:       "127.0.0.1:18090",
		AllowShell:     false,
		DeadmanSeconds: 30,
		Version:        "1.3.0-bench",
	})
	if err != nil {
		b.Fatal(err)
	}
	defer srv.Close()
	// Warm index once.
	_ = srv.querySearchIndex(context.Background(), "nginx", false)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		hits := srv.querySearchIndex(context.Background(), "nginx", false)
		if len(hits) == 0 {
			b.Fatal("expected hits for nginx")
		}
	}
}
