package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type fakePR struct {
	Number  int
	Title   string
	Created time.Time
	Files   []fakeFile
}

type fakeFile struct {
	Name    string
	Status  string
	Content string
}

type fakeGitHub struct {
	srv       *httptest.Server
	prs       []fakePR // newest first
	rawFail   atomic.Bool
	authSeen  atomic.Value
	rawAuth   atomic.Value
	listCalls atomic.Int32
}

func newFakeGitHub(t *testing.T, prs []fakePR) *fakeGitHub {
	f := &fakeGitHub{prs: prs}
	mux := http.NewServeMux()
	base := "/repos/" + defaultRepo + "/pulls"
	mux.HandleFunc(base, func(w http.ResponseWriter, r *http.Request) {
		f.listCalls.Add(1)
		f.authSeen.Store(r.Header.Get("Authorization"))
		page := 1
		fmt.Sscan(r.URL.Query().Get("page"), &page)
		per := 2 // force pagination
		start, end := (page-1)*per, page*per
		if end > len(f.prs) {
			end = len(f.prs)
		}
		if end < len(f.prs) {
			w.Header().Set("Link", fmt.Sprintf(`<%s%s?page=%d>; rel="next"`, f.srv.URL, base, page+1))
		}
		var out []map[string]any
		for _, p := range f.prs[start:end] {
			out = append(out, map[string]any{
				"number":     p.Number,
				"title":      p.Title,
				"created_at": p.Created.Format(time.RFC3339),
				"html_url":   fmt.Sprintf("https://github.com/%s/pull/%d", defaultRepo, p.Number),
				"user":       map[string]any{"login": "someone"},
				"head":       map[string]any{"sha": fmt.Sprintf("sha%d", p.Number)},
			})
		}
		json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc(base+"/", func(w http.ResponseWriter, r *http.Request) {
		var num int
		fmt.Sscanf(strings.TrimPrefix(r.URL.Path, base+"/"), "%d/files", &num)
		var out []map[string]any
		for _, p := range f.prs {
			if p.Number != num {
				continue
			}
			for _, file := range p.Files {
				out = append(out, map[string]any{
					"filename": file.Name,
					"status":   file.Status,
					"raw_url":  f.srv.URL + "/raw/" + url.PathEscape(file.Name),
				})
			}
		}
		json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("/raw/", func(w http.ResponseWriter, r *http.Request) {
		f.rawAuth.Store(r.Header.Get("Authorization"))
		if f.rawFail.Load() {
			http.Error(w, "boom", http.StatusBadGateway)
			return
		}
		name, _ := url.PathUnescape(strings.TrimPrefix(r.URL.EscapedPath(), "/raw/"))
		for _, p := range f.prs {
			for _, file := range p.Files {
				if file.Name == name {
					fmt.Fprint(w, file.Content)
					return
				}
			}
		}
		http.NotFound(w, r)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func testApp(t *testing.T, f *fakeGitHub, cfg config, token string) (*app, *bytes.Buffer) {
	t.Helper()
	if cfg.owner == "" {
		if err := cfg.parse(defaultRepo, defaultTitleMatch, "", "", ""); err != nil {
			t.Fatal(err)
		}
	}
	var out, errOut bytes.Buffer
	a := newApp(cfg, token, &out, &errOut)
	u, _ := url.Parse(f.srv.URL + "/")
	a.gh.BaseURL = u
	a.apiTransport.host = u.Host
	a.retryDelay = time.Millisecond
	a.now = func() time.Time { return time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC) }
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("stderr:\n%s", errOut.String())
		}
	})
	return a, &out
}

var now = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

func samplePRs() []fakePR {
	return []fakePR{
		{Number: 105, Title: "Create CVE-2026-0005.yaml", Created: now.Add(-1 * time.Hour), Files: []fakeFile{
			{Name: "http/cves/2026/CVE-2026-0005.yaml", Status: "added", Content: "id: CVE-2026-0005\ninfo:\n  name: x\n  severity: critical\n  tags: cve,cve2026,rce,kev\n"},
			{Name: ".github/workflows/ci.yml", Status: "modified", Content: "x"},
			{Name: "http/cves/2026/old.yaml", Status: "removed"},
			{Name: "README.md", Status: "modified", Content: "x"},
		}},
		{Number: 104, Title: "Fix typo in wordpress template", Created: now.Add(-2 * time.Hour)},
		{Number: 103, Title: "cve-2026-0003 update", Created: now.Add(-3 * time.Hour), Files: []fakeFile{
			{Name: "network/cves/2026/CVE-2026-0003.yml", Status: "modified", Content: "id: CVE-2026-0003\ninfo:\n  severity: medium\n  tags:\n    - cve\n    - network\n"},
		}},
		{Number: 90, Title: "Create CVE-2020-0001.yaml", Created: now.Add(-60 * 24 * time.Hour)},
	}
}

func TestFirstRunAndDedup(t *testing.T) {
	f := newFakeGitHub(t, samplePRs())
	state := filepath.Join(t.TempDir(), "state.json")
	cfg := config{outputFile: state, state: "all", silent: true, lookback: 30 * 24 * time.Hour}

	a, out := testApp(t, f, cfg, "")
	if err := a.runCheck(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := "cve-2026-0003 update - https://github.com/projectdiscovery/nuclei-templates/pull/103\n" +
		"Create CVE-2026-0005.yaml - https://github.com/projectdiscovery/nuclei-templates/pull/105\n"
	if out.String() != want {
		t.Fatalf("stdout:\n%s\nwant:\n%s", out, want)
	}

	data, err := loadState(state, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(data.PRs) != 2 || !data.LastRun.Equal(now.Add(-time.Hour)) {
		t.Fatalf("state: %d PRs, last_run %s", len(data.PRs), data.LastRun)
	}

	// Second run: nothing new, nothing printed in silent mode.
	a2, out2 := testApp(t, f, cfg, "")
	if err := a2.runCheck(context.Background()); err != nil {
		t.Fatal(err)
	}
	if out2.Len() != 0 {
		t.Fatalf("second run printed %q", out2)
	}

	// A new PR shows up: only it is reported.
	f.prs = append([]fakePR{{Number: 106, Title: "Add CVE-2026-0006", Created: now.Add(-10 * time.Minute)}}, f.prs...)
	a3, out3 := testApp(t, f, cfg, "")
	if err := a3.runCheck(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out3.String(), "/pull/106") || strings.Count(out3.String(), "\n") != 1 {
		t.Fatalf("third run printed %q", out3)
	}
}

func TestDownloadAndRetry(t *testing.T) {
	f := newFakeGitHub(t, samplePRs())
	dir := t.TempDir()
	state := filepath.Join(dir, "state.json")
	dl := filepath.Join(dir, "templates")
	os.MkdirAll(dl, 0o755)
	cfg := config{outputFile: state, state: "all", silent: true, download: true, downloadDir: dl, lookback: 30 * 24 * time.Hour}

	f.rawFail.Store(true)
	a, _ := testApp(t, f, cfg, "")
	if err := a.runCheck(context.Background()); err != nil {
		t.Fatal(err)
	}
	data, _ := loadState(state, time.Time{})
	for _, pr := range data.PRs {
		if !pr.Pending {
			t.Fatalf("PR %d should still be pending after failed download", pr.Number)
		}
	}

	f.rawFail.Store(false)
	a2, out2 := testApp(t, f, cfg, "")
	if err := a2.runCheck(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The PRs couldn't be inspected on the first run, so they're reported now.
	want := "[medium] cve-2026-0003 update - https://github.com/projectdiscovery/nuclei-templates/pull/103\n" +
		"[critical] Create CVE-2026-0005.yaml - https://github.com/projectdiscovery/nuclei-templates/pull/105\n"
	if out2.String() != want {
		t.Fatalf("retry run output:\n%s\nwant:\n%s", out2, want)
	}
	entries, _ := os.ReadDir(dl)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if strings.Join(names, ",") != "CVE-2026-0003.yml,CVE-2026-0005.yaml,state.json" && strings.Join(names, ",") != "CVE-2026-0003.yml,CVE-2026-0005.yaml" {
		t.Fatalf("downloaded files: %v", names)
	}
	data, _ = loadState(state, time.Time{})
	for _, pr := range data.PRs {
		if pr.Pending || pr.DownloadPending {
			t.Fatalf("PR %d still pending after successful download", pr.Number)
		}
	}
	// Third run: nothing is reported again.
	a3, out3 := testApp(t, f, cfg, "")
	if err := a3.runCheck(context.Background()); err != nil || out3.Len() != 0 {
		t.Fatalf("third run: err=%v out=%q", err, out3)
	}
}

func TestCorruptStateIsNotOverwritten(t *testing.T) {
	f := newFakeGitHub(t, samplePRs())
	state := filepath.Join(t.TempDir(), "state.json")
	os.WriteFile(state, []byte("{not json"), 0o644)
	a, _ := testApp(t, f, config{outputFile: state, state: "all", silent: true, lookback: time.Hour}, "")
	if err := a.runCheck(context.Background()); err == nil {
		t.Fatal("expected an error for a corrupt state file")
	}
	if b, _ := os.ReadFile(state); string(b) != "{not json" {
		t.Fatalf("state file was modified: %q", b)
	}
	if f.listCalls.Load() != 0 {
		t.Fatal("API was called despite unreadable state")
	}
}

func TestTokenOnlySentToAPI(t *testing.T) {
	f := newFakeGitHub(t, samplePRs())
	dir := t.TempDir()
	cfg := config{outputFile: filepath.Join(dir, "s.json"), state: "all", silent: true, download: true, downloadDir: dir, lookback: 24 * time.Hour}
	a, _ := testApp(t, f, cfg, "s3cret")
	if err := a.runCheck(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := f.authSeen.Load(); got != "Bearer s3cret" {
		t.Fatalf("API Authorization = %v", got)
	}
	if got := f.rawAuth.Load(); got != "" {
		t.Fatalf("token leaked to raw download: %v", got)
	}
}

func TestOldStateFormatCompatible(t *testing.T) {
	// State written by v0.2.x: no number field, local-time last_run.
	old := `{"last_run":"2026-12-10T13:30:00+04:00","prs":[{"title":"Create CVE-2026-0005.yaml","created_at":"2026-12-10T11:00:00Z","html_url":"https://github.com/projectdiscovery/nuclei-templates/pull/105","user":{"login":"x"},"head":{"sha":"y"}}]}`
	f := newFakeGitHub(t, samplePRs())
	state := filepath.Join(t.TempDir(), "state.json")
	os.WriteFile(state, []byte(old), 0o644)
	a, out := testApp(t, f, config{outputFile: state, state: "all", silent: true, lookback: time.Hour}, "")
	if err := a.runCheck(context.Background()); err != nil {
		t.Fatal(err)
	}
	// last_run 09:30Z: only #105 (11:00Z) is newer and it's already recorded.
	if out.Len() != 0 {
		t.Fatalf("unexpected output %q", out)
	}
}

func TestHelpers(t *testing.T) {
	versions := []struct {
		remote, current string
		newer           bool
	}{
		{"v0.10.0", "0.2.2", true},
		{"0.2.10", "0.2.9", true},
		{"v0.3.0", "0.3.0", false},
		{"0.2.2", "0.3.0", false},
		{"v1.0.0-rc1", "0.9.9", true},
		{"0.3", "0.3.0", false},
	}
	for _, v := range versions {
		if got := isNewerVersion(v.remote, v.current); got != v.newer {
			t.Errorf("isNewerVersion(%q, %q) = %v", v.remote, v.current, got)
		}
	}
	names := map[string]string{
		"http/cves/2026/CVE-2026-1.yaml": "CVE-2026-1.yaml",
		"../../etc/passwd.yaml":          "passwd.yaml",
		`a\..\..\evil.yaml`:              "evil.yaml",
		"..":                             "",
	}
	for in, want := range names {
		if got := safeFileName(in); got != want {
			t.Errorf("safeFileName(%q) = %q, want %q", in, got, want)
		}
	}
	if n := prNumberFromURL("https://github.com/projectdiscovery/nuclei-templates/pull/18366"); n != 18366 {
		t.Errorf("prNumberFromURL = %d", n)
	}
	tpl := parseTemplate([]byte("id: X\ninfo:\n  severity: High\n  tags: a, B ,c\n"))
	if tpl.ID != "X" || tpl.Severity != "high" || strings.Join(tpl.Tags, ",") != "a,b,c" {
		t.Errorf("parseTemplate = %+v", tpl)
	}
	if got := highestSeverity([]Template{{Severity: "low"}, {Severity: "critical"}, {Severity: "medium"}}); got != "critical" {
		t.Errorf("highestSeverity = %q", got)
	}
	if parseTemplate([]byte(":\n\t- not yaml")).ID != "" {
		t.Error("bad YAML should parse to empty template")
	}
	if !isTemplateFile("x/CVE.YML", "added") || isTemplateFile(".github/workflows/a.yaml", "added") || isTemplateFile("a.yaml", "removed") {
		t.Error("isTemplateFile filter wrong")
	}
}

func filterCfg(t *testing.T, dir, match, exclude, sev, tags string, newOnly, jsonOut bool) config {
	t.Helper()
	cfg := config{outputFile: filepath.Join(dir, "state.json"), state: "all", silent: true, lookback: 30 * 24 * time.Hour, newOnly: newOnly, jsonOut: jsonOut}
	if err := cfg.parse(defaultRepo, match, exclude, sev, tags); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestFilters(t *testing.T) {
	cases := []struct {
		name                     string
		match, exclude, sev, tag string
		newOnly                  bool
		want                     []string // PR numbers in output order
	}{
		{"severity critical", defaultTitleMatch, "", "critical", "", false, []string{"/pull/105"}},
		{"severity medium", defaultTitleMatch, "", "medium", "", false, []string{"/pull/103"}},
		{"severity low", defaultTitleMatch, "", "low", "", false, nil},
		{"tag network", defaultTitleMatch, "", "", "network", false, []string{"/pull/103"}},
		{"tag kev,rce", defaultTitleMatch, "", "", "KEV,rce", false, []string{"/pull/105"}},
		{"new only", defaultTitleMatch, "", "", "", true, []string{"/pull/105"}},
		{"exclude update", defaultTitleMatch, "(?i)update", "", "", false, []string{"/pull/105"}},
		{"match everything", ".", "", "", "", false, []string{"/pull/105", "/pull/104", "/pull/103"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeGitHub(t, samplePRs())
			cfg := filterCfg(t, t.TempDir(), c.match, c.exclude, c.sev, c.tag, c.newOnly, false)
			a, out := testApp(t, f, cfg, "")
			if err := a.runCheck(context.Background()); err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(strings.TrimSpace(out.String()), "\n")
			if out.Len() == 0 {
				lines = nil
			}
			if len(lines) != len(c.want) {
				t.Fatalf("output:\n%s\nwant %v", out, c.want)
			}
			for _, w := range c.want {
				if !strings.Contains(out.String(), w) {
					t.Fatalf("missing %s in:\n%s", w, out)
				}
			}
			// Filtered PRs are remembered and never reported later.
			a2, out2 := testApp(t, f, cfg, "")
			if err := a2.runCheck(context.Background()); err != nil || out2.Len() != 0 {
				t.Fatalf("second run: err=%v out=%q", err, out2)
			}
		})
	}
}

func TestJSONOutput(t *testing.T) {
	f := newFakeGitHub(t, samplePRs())
	cfg := filterCfg(t, t.TempDir(), defaultTitleMatch, "", "critical,high", "", false, true)
	a, out := testApp(t, f, cfg, "")
	if err := a.runCheck(context.Background()); err != nil {
		t.Fatal(err)
	}
	var got jsonPR
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if got.Number != 105 || got.Severity != "critical" || len(got.Templates) != 1 || got.Templates[0].ID != "CVE-2026-0005" || got.Templates[0].Status != "added" {
		t.Fatalf("json = %+v", got)
	}
}

func TestConfigValidation(t *testing.T) {
	bad := [][5]string{
		{"projectdiscovery", ".", "", "", ""},
		{"a/b/c", ".", "", "", ""},
		{defaultRepo, "(", "", "", ""},
		{defaultRepo, ".", "(", "", ""},
		{defaultRepo, ".", "", "severe", ""},
	}
	for _, b := range bad {
		cfg := config{state: "all", lookback: time.Hour}
		if err := cfg.parse(b[0], b[1], b[2], b[3], b[4]); err == nil {
			t.Errorf("parse(%q) should fail", b)
		}
	}
}
