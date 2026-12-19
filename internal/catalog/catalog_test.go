package catalog

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode"
)

func containsCJK(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func TestCatalogCompletenessAndFilters(t *testing.T) {
	all := List("", "")
	wantIDs := []string{
		"nginx", "caddy", "traefik",
		"postgresql", "redis", "mariadb", "mysql", "mongodb", "phpmyadmin", "adminer",
		"rabbitmq",
		"uptime-kuma", "prometheus", "grafana",
		"gitea",
		"minio", "nextcloud", "alist", "syncthing",
		"vaultwarden", "n8n", "memos", "wordpress", "portainer",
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
	if len(dbs) != 7 {
		t.Fatalf("expected 7 database templates, got %d", len(dbs))
	}
	hits := List("", "vault")
	if len(hits) != 1 || hits[0].ID != "vaultwarden" {
		t.Fatalf("expected vaultwarden search hit, got %+v", hits)
	}
	enHits := ListLang("", "NoSQL", "en")
	if len(enHits) != 1 || enHits[0].ID != "mongodb" {
		t.Fatalf("expected mongodb English search hit, got %+v", enHits)
	}
	if len(Categories()) < 8 {
		t.Fatalf("expected >=8 categories, got %v", Categories())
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

func TestBilingualCompletenessAndNoCJKLeakInEN(t *testing.T) {
	if len(specs) != 24 {
		t.Fatalf("expected 24 specs, got %d", len(specs))
	}
	for _, sp := range specs {
		if strings.TrimSpace(sp.tpl.Summary) == "" || strings.TrimSpace(sp.tpl.SummaryEN) == "" {
			t.Fatalf("template %q missing ZH/EN summary", sp.tpl.ID)
		}
		if strings.TrimSpace(sp.tpl.Description) == "" || strings.TrimSpace(sp.tpl.DescriptionEN) == "" {
			t.Fatalf("template %q missing ZH/EN description", sp.tpl.ID)
		}
		for _, f := range sp.tpl.Fields {
			if strings.TrimSpace(f.Label) == "" || strings.TrimSpace(f.LabelEN) == "" {
				t.Fatalf("template %q field %q missing ZH/EN label", sp.tpl.ID, f.Key)
			}
			if (f.Help != "" || f.HelpEN != "") && (f.Help == "" || f.HelpEN == "") {
				t.Fatalf("template %q field %q must provide both ZH and EN help text", sp.tpl.ID, f.Key)
			}
		}
	}

	enList := ListLang("", "", "en")
	b, err := json.Marshal(enList)
	if err != nil {
		t.Fatal(err)
	}
	if containsCJK(string(b)) {
		t.Fatalf("English catalog JSON leaked CJK characters: %s", string(b))
	}

	for _, tpl := range enList {
		got, ok := GetLang(tpl.ID, "en-US")
		if !ok {
			t.Fatalf("GetLang(%q, en-US) missing", tpl.ID)
		}
		gb, _ := json.Marshal(got)
		if containsCJK(string(gb)) {
			t.Fatalf("GetLang(%q, en-US) leaked CJK: %s", tpl.ID, string(gb))
		}
		ren, err := RenderLang(tpl.ID, nil, "en")
		if err != nil {
			t.Fatalf("RenderLang(%q, en) failed: %v", tpl.ID, err)
		}
		rb, _ := json.Marshal(ren)
		if containsCJK(string(rb)) {
			t.Fatalf("RenderLang(%q, en) leaked CJK: %s", tpl.ID, string(rb))
		}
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

	// Spot-check newly added templates.
	mg, err := Render("mongodb", map[string]string{"db_port": "27018"})
	if err != nil || !strings.Contains(mg.ComposeYAML, "127.0.0.1:27018:27017") || len(mg.Env["MONGO_INITDB_ROOT_PASSWORD"]) < 24 {
		t.Fatalf("unexpected mongodb render: err=%v env=%v", err, mg.Env)
	}
	rmq, err := Render("rabbitmq", nil)
	if err != nil || len(rmq.Env["RABBITMQ_DEFAULT_PASS"]) < 24 || rmq.ProxyPort != 15672 {
		t.Fatalf("unexpected rabbitmq render: err=%v proxyPort=%d", err, rmq.ProxyPort)
	}
	tr, err := Render("traefik", nil)
	if err != nil || len(tr.Warnings) == 0 {
		t.Fatalf("expected traefik docker.sock warning, err=%v warnings=%v", err, tr.Warnings)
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
