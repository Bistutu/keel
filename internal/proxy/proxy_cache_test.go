package proxy

import (
	"fmt"
	"testing"

	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/store"
)

func TestListSitesMutationGenCacheAndDefensiveClone(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := New(st)

	if _, _, _, err := m.SaveSite(model.Site{
		Name:     "web",
		Domains:  []string{"web.example.com"},
		Upstream: "http://127.0.0.1:8080",
		Headers:  map[string]string{"X-Env": "prod"},
		Enabled:  true,
	}, "tester", "unit"); err != nil {
		t.Fatalf("SaveSite: %v", err)
	}

	first, err := m.ListSites()
	if err != nil || len(first) != 1 || first[0].Name != "web" {
		t.Fatalf("unexpected first ListSites: %+v err=%v", first, err)
	}
	// Mutating returned slice/map must never corrupt the internal cache.
	first[0].Domains[0] = "corrupted.example.com"
	first[0].Headers["X-Env"] = "mutated"

	second, err := m.ListSites()
	if err != nil || len(second) != 1 || second[0].Domains[0] != "web.example.com" || second[0].Headers["X-Env"] != "prod" {
		t.Fatalf("cache was mutated by caller: %+v err=%v", second, err)
	}

	// Saving a second site bumps store.MutationGen and invalidates cache immediately.
	if _, _, _, err := m.SaveSite(model.Site{
		Name:     "api",
		Domains:  []string{"api.example.com"},
		Upstream: "http://127.0.0.1:8081",
		Enabled:  true,
	}, "tester", "unit"); err != nil {
		t.Fatalf("SaveSite api: %v", err)
	}
	third, err := m.ListSites()
	if err != nil || len(third) != 2 || third[0].Name != "api" || third[1].Name != "web" {
		t.Fatalf("expected 2 sites after mutation, got %+v err=%v", third, err)
	}

	// Deleting a site invalidates cache immediately.
	if _, err := m.DeleteSite("web", "tester", "unit"); err != nil {
		t.Fatalf("DeleteSite: %v", err)
	}
	fourth, err := m.ListSites()
	if err != nil || len(fourth) != 1 || fourth[0].Name != "api" {
		t.Fatalf("expected 1 site after delete, got %+v err=%v", fourth, err)
	}
}

func BenchmarkListSitesCached(b *testing.B) {
	st, err := store.New(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()
	m := New(st)
	for i := 0; i < 16; i++ {
		if _, _, _, err := m.SaveSite(model.Site{
			Name:     fmt.Sprintf("site-%02d", i),
			Domains:  []string{fmt.Sprintf("s%02d.example.com", i)},
			Upstream: fmt.Sprintf("http://127.0.0.1:%d", 8000+i),
			Enabled:  true,
		}, "bench", "unit"); err != nil {
			b.Fatal(err)
		}
	}
	if _, err := m.ListSites(); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sites, err := m.ListSites()
		if err != nil || len(sites) != 16 {
			b.Fatalf("unexpected sites=%d err=%v", len(sites), err)
		}
	}
}
