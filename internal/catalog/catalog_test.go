package catalog

import (
	"strings"
	"testing"
)

func TestCatalogCompletenessAndFilters(t *testing.T) {
	all := List("", "")
	wantIDs := []string{
		"nginx", "caddy", "postgresql", "redis", "mariadb", "mysql",
		"uptime-kuma", "gitea", "minio", "vaultwarden", "prometheus",
		"grafana", "n8n", "memos", "wordpress", "portainer",
	}
	if len(all) != len(wantIDs) {
		t.Fatalf("expected %d templates, got %d", len(wantIDs), len(all))
	}
	got := make(map[string]bool, len(all))
	for _, tpl := range all {
		got[tpl.ID] = true
		if tpl.Name == "" || tpl.Category == "" || tpl.Image == "" {
			t.Fatalf("incomplete template metadata: %+v", tpl)
		}
	}
	for _, id := range wantIDs {
		if !got[id] {
			t.Fatalf("missing required template %q", id)
		}
	}

	dbs := List("database", "")
	if len(dbs) != 4 {
		t.Fatalf("expected 4 database templates, got %d", len(dbs))
	}
	hits := List("", "vault")
	if len(hits) != 1 || hits[0].ID != "vaultwarden" {
		t.Fatalf("expected vaultwarden search hit, got %+v", hits)
	}
	if len(Categories()) < 6 {
		t.Fatalf("expected >=6 categories, got %v", Categories())
	}

	// Verify callers cannot mutate internal catalog slices.
	tpl, ok := Get("nginx")
	if !ok {
		t.Fatal("expected nginx template")
	}
	tpl.Name = "MUTATED"
	tpl2, _ := Get("nginx")
	if tpl2.Name != "Nginx" {
		t.Fatalf("catalog was mutated: %q", tpl2.Name)
	}
}

func TestRenderAllTemplatesAndSecretGeneration(t *testing.T) {
	for _, tpl := range List("", "") {
		app, err := Render(tpl.ID, nil)
		if err != nil {
			t.Fatalf("default Render(%q) failed: %v", tpl.ID, err)
		}
		if !strings.Contains(app.ComposeYAML, "services:") {
			t.Fatalf("template %q compose missing services: section", tpl.ID)
		}
		if strings.Contains(app.ComposeYAML, "\t") {
			t.Fatalf("template %q compose contains tab indentation", tpl.ID)
		}
		for _, f := range tpl.Fields {
			if f.Secret && len(app.Warnings) == 0 {
				t.Fatalf("template %q has secret field %q but emitted no auto-generation warning", tpl.ID, f.Key)
			}
		}
	}

	pg1, err := Render("postgresql", map[string]string{"app_name": "my-pg", "db_port": "15432"})
	if err != nil {
		t.Fatalf("render postgresql: %v", err)
	}
	pg2, err := Render("postgresql", map[string]string{"app_name": "my-pg", "db_port": "15432"})
	if err != nil {
		t.Fatalf("render postgresql 2: %v", err)
	}
	if pg1.Env["POSTGRES_PASSWORD"] == "" || len(pg1.Env["POSTGRES_PASSWORD"]) < 24 {
		t.Fatalf("expected strong auto-generated password, got len=%d", len(pg1.Env["POSTGRES_PASSWORD"]))
	}
	if pg1.Env["POSTGRES_PASSWORD"] == pg2.Env["POSTGRES_PASSWORD"] {
		t.Fatal("expected distinct cryptographic passwords per render")
	}
	if !strings.Contains(pg1.ComposeYAML, "127.0.0.1:15432:5432") {
		t.Fatalf("expected custom loopback port binding in compose:\n%s", pg1.ComposeYAML)
	}
}

func TestRenderRejectsInjectionAndInvalidInputs(t *testing.T) {
	cases := []struct {
		name string
		id   string
		vals map[string]string
	}{
		{"unknown template", "nonexistent", nil},
		{"bad app_name", "nginx", map[string]string{"app_name": "../evil"}},
		{"newline injection", "gitea", map[string]string{"tz": "UTC\n  privileged: true"}},
		{"invalid port", "redis", map[string]string{"redis_port": "99999"}},
		{"invalid domain", "nginx", map[string]string{"domain": "bad;domain.com"}},
		{"invalid bool", "redis", map[string]string{"appendonly": "maybe"}},
		{"invalid select", "prometheus", map[string]string{"retention": "999y"}},
	}
	for _, tc := range cases {
		if _, err := Render(tc.id, tc.vals); err == nil {
			t.Fatalf("%s: expected error but succeeded", tc.name)
		}
	}
	p, err := Render("portainer", nil)
	if err != nil || len(p.Warnings) == 0 {
		t.Fatalf("expected docker.sock security warning for portainer, err=%v warnings=%v", err, p.Warnings)
	}
}
