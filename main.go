package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/google/go-github/v39/github"
	"gopkg.in/yaml.v3"
)

const (
	Version = "0.3.3"

	defaultRepo = "projectdiscovery/nuclei-templates"

	selfOwner = "admiralhr99"
	selfRepo  = "ntFetcher"

	httpTimeout          = 30 * time.Second
	maxTemplateSize      = 5 << 20 // refuse to save anything larger than 5 MB
	maxTemplatesPerPR    = 100     // bulk PRs: inspect at most this many templates
	downloadRetries      = 3
	defaultTitleMatch    = `(?i)cve`
	severityUnknownLevel = -1
)

var severityLevels = map[string]int{"info": 0, "unknown": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

// Template is a nuclei template touched by a pull request.
type Template struct {
	Path     string   `json:"path"`
	Status   string   `json:"status,omitempty"` // added, modified, renamed...
	ID       string   `json:"id,omitempty"`
	Severity string   `json:"severity,omitempty"`
	Tags     []string `json:"tags,omitempty"`
}

type PullRequest struct {
	Number    int       `json:"number,omitempty"`
	Title     string    `json:"title"`
	CreatedAt time.Time `json:"created_at"`
	HTMLURL   string    `json:"html_url"`
	User      struct {
		Login string `json:"login"`
	} `json:"user"`
	Head struct {
		SHA string `json:"sha"`
	} `json:"head"`

	// Filled in when templates are inspected (-download, -severity, -tags, -new).
	Severity  string     `json:"severity,omitempty"` // highest template severity
	Templates []Template `json:"templates,omitempty"`
	// Filtered PRs were seen but didn't match -severity/-tags/-new.
	Filtered bool `json:"filtered,omitempty"`
	// Pending PRs couldn't be inspected yet (rate limit, network); they are
	// retried on the next run and reported once decided.
	Pending bool `json:"pending,omitempty"`
	// DownloadPending PRs were reported but not all templates were saved.
	DownloadPending bool `json:"download_pending,omitempty"`
}

type PullRequestData struct {
	LastRun time.Time     `json:"last_run"`
	PRs     []PullRequest `json:"prs"`
}

type config struct {
	owner, repo string
	outputFile  string
	downloadDir string
	state       string
	silent      bool
	jsonOut     bool
	download    bool
	newOnly     bool
	lookback    time.Duration
	match       *regexp.Regexp
	exclude     *regexp.Regexp
	severities  map[string]bool
	tags        map[string]bool
}

// inspect reports whether templates have to be read for this run.
func (c config) inspect() bool {
	return c.download || c.newOnly || len(c.severities) > 0 || len(c.tags) > 0
}

type app struct {
	cfg          config
	gh           *github.Client
	apiTransport *tokenTransport
	raw          *http.Client // template downloads (never carries the token)
	stdout       io.Writer
	stderr       io.Writer
	now          func() time.Time
	retryDelay   time.Duration
	maxRetryWait time.Duration // cap on a server's Retry-After
}

func main() {
	os.Exit(realMain())
}

func realMain() int {
	var cfg config
	var repoFlag, matchFlag, excludeFlag, sevFlag, tagsFlag string
	flag.StringVar(&cfg.outputFile, "output", "pull_requests.json", "State file that records seen pull requests")
	flag.BoolVar(&cfg.silent, "silent", false, "Silent mode: only print '[severity] <title> - <url>' lines to stdout (for notify)")
	flag.BoolVar(&cfg.jsonOut, "json", false, "Print one JSON object per new PR to stdout (JSONL)")
	flag.BoolVar(&cfg.download, "download", false, "Download the YAML templates added or modified by each new PR")
	flag.StringVar(&cfg.downloadDir, "dir", ".", "Directory to download YAML files")
	flag.StringVar(&repoFlag, "repo", defaultRepo, "Repository to watch (owner/name)")
	flag.StringVar(&cfg.state, "state", "all", "PR state to watch: all, open or closed (CVE PRs are often merged within hours)")
	flag.StringVar(&matchFlag, "match", defaultTitleMatch, "Regex a PR title must match ('.' for every PR)")
	flag.StringVar(&excludeFlag, "exclude", "", "Regex of PR titles to ignore (e.g. '(?i)^(fix|update)')")
	flag.StringVar(&sevFlag, "severity", "", "Only report PRs with a template of these severities (e.g. critical,high)")
	flag.StringVar(&tagsFlag, "tags", "", "Only report PRs with a template carrying one of these tags (e.g. kev,rce)")
	flag.BoolVar(&cfg.newOnly, "new", false, "Only report PRs that add a new template (skip fixes/updates)")
	flag.DurationVar(&cfg.lookback, "since", 30*24*time.Hour, "How far back to look when there is no state file yet")
	update := flag.Bool("update", false, "Check for updates to ntFetcher")
	continuous := flag.Bool("continuous", false, "Keep running and check every -interval")
	interval := flag.Duration("interval", 24*time.Hour, "Interval for continuous mode")
	token := flag.String("token", "", "GitHub token (default: $GITHUB_TOKEN); raises the API limit from 60 to 5000 requests/hour")
	version := flag.Bool("version", false, "Display version information")
	flag.Parse()

	if *version {
		fmt.Printf("ntFetcher version %s\n", Version)
		return 0
	}

	tok := strings.TrimSpace(*token)
	if tok == "" {
		tok = strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *update {
		a := newApp(cfg, tok, os.Stdout, os.Stderr)
		if err := a.checkForUpdates(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			return 1
		}
		return 0
	}

	if err := cfg.parse(repoFlag, matchFlag, excludeFlag, sevFlag, tagsFlag); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 2
	}
	if *continuous && *interval <= 0 {
		fmt.Fprintln(os.Stderr, "Error: -interval must be greater than 0")
		return 2
	}
	if cfg.download {
		if err := os.MkdirAll(cfg.downloadDir, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "Error creating download directory: %v\n", err)
			return 1
		}
	}

	a := newApp(cfg, tok, os.Stdout, os.Stderr)
	if !*continuous {
		if err := a.runCheck(ctx); err != nil {
			if ctx.Err() != nil {
				return 130
			}
			a.errorf("%v", err)
			return 1
		}
		return 0
	}

	a.logf("Running in continuous mode (interval: %s). Press Ctrl+C to exit.", *interval)
	ticker := time.NewTicker(*interval)
	defer ticker.Stop()
	for {
		if err := a.runCheck(ctx); err != nil && ctx.Err() == nil {
			a.errorf("%v", err)
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
			a.logf("Received interrupt signal. Exiting...")
			return 0
		}
	}
}

// parse validates and stores the string flags.
func (c *config) parse(repo, match, exclude, severities, tags string) error {
	owner, name, ok := strings.Cut(strings.Trim(repo, "/ "), "/")
	if !ok || owner == "" || name == "" || strings.Contains(name, "/") {
		return fmt.Errorf("-repo must be owner/name (got %q)", repo)
	}
	c.owner, c.repo = owner, name

	switch c.state {
	case "all", "open", "closed":
	default:
		return fmt.Errorf("-state must be all, open or closed (got %q)", c.state)
	}
	if c.lookback <= 0 {
		return errors.New("-since must be greater than 0")
	}

	var err error
	if c.match, err = regexp.Compile(match); err != nil {
		return fmt.Errorf("-match: %w", err)
	}
	if exclude != "" {
		if c.exclude, err = regexp.Compile(exclude); err != nil {
			return fmt.Errorf("-exclude: %w", err)
		}
	}
	c.severities = splitSet(severities)
	for s := range c.severities {
		if _, ok := severityLevels[s]; !ok {
			return fmt.Errorf("-severity: unknown severity %q (use info, low, medium, high, critical)", s)
		}
	}
	c.tags = splitSet(tags)
	return nil
}

func splitSet(list string) map[string]bool {
	set := map[string]bool{}
	for _, v := range strings.Split(list, ",") {
		if v = strings.ToLower(strings.TrimSpace(v)); v != "" {
			set[v] = true
		}
	}
	return set
}

func newApp(cfg config, token string, stdout, stderr io.Writer) *app {
	tt := &tokenTransport{token: token, host: "api.github.com", base: http.DefaultTransport}
	gh := github.NewClient(&http.Client{Timeout: httpTimeout, Transport: tt})
	gh.UserAgent = "ntFetcher/" + Version
	return &app{
		cfg:          cfg,
		gh:           gh,
		apiTransport: tt,
		raw:          &http.Client{Timeout: httpTimeout},
		stdout:       stdout,
		stderr:       stderr,
		now:          time.Now,
		retryDelay:   2 * time.Second,
		maxRetryWait: 60 * time.Second,
	}
}

// tokenTransport adds the token only to requests for the GitHub API host, so
// it can never leak to a redirect target or a raw-content host.
type tokenTransport struct {
	token string
	host  string
	base  http.RoundTripper
}

func (t *tokenTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.token == "" || !strings.EqualFold(req.URL.Host, t.host) {
		return t.base.RoundTrip(req)
	}
	r := req.Clone(req.Context())
	r.Header.Set("Authorization", "Bearer "+t.token)
	return t.base.RoundTrip(r)
}

func (a *app) logf(format string, args ...any) {
	if !a.cfg.silent {
		fmt.Fprintf(a.stderr, format+"\n", args...)
	}
}

func (a *app) errorf(format string, args ...any) {
	fmt.Fprintf(a.stderr, "[ERR] "+format+"\n", args...)
}

// runCheck performs a single check for new PRs.
func (a *app) runCheck(ctx context.Context) error {
	data, err := loadState(a.cfg.outputFile, a.now().Add(-a.cfg.lookback))
	if err != nil {
		return fmt.Errorf("loading %s: %w (the file was left untouched; fix or remove it)", a.cfg.outputFile, err)
	}

	seen := make(map[string]bool, len(data.PRs))
	for _, pr := range data.PRs {
		seen[pr.HTMLURL] = true
	}

	newPRs, newest, err := a.fetchNewPRs(ctx, data.LastRun, seen)
	if err != nil {
		return describeGitHubError("listing pull requests", err)
	}

	inspect := a.cfg.inspect()
	for i := range newPRs {
		newPRs[i].Pending = inspect
	}
	if len(newPRs) > 0 || newest.After(data.LastRun) {
		data.PRs = append(newPRs, data.PRs...)
		if newest.After(data.LastRun) {
			data.LastRun = newest
		}
		// Persist before reporting so a crash or Ctrl+C can't report the same
		// PR twice; unfinished work is tracked by the pending flags.
		if err := saveState(a.cfg.outputFile, data); err != nil {
			if !inspect {
				a.report(newPRs)
			}
			return fmt.Errorf("saving %s: %w", a.cfg.outputFile, err)
		}
	}

	if !inspect {
		a.report(newPRs)
		return nil
	}

	// Inspect new PRs and earlier ones that couldn't be finished, oldest
	// first so notifications keep chronological order.
	var decided []PullRequest
	changed := false
	for i := len(data.PRs) - 1; i >= 0; i-- {
		pr := &data.PRs[i]
		if !pr.Pending && !pr.DownloadPending {
			continue
		}
		if ctx.Err() != nil {
			break
		}
		templates, contents, err := a.inspectPR(ctx, pr)
		if err != nil {
			a.errorf("%v", describeGitHubError(fmt.Sprintf("inspecting PR #%d", prNumber(pr)), err))
			if isRateLimited(err) {
				break // everything else would fail the same way
			}
			continue
		}
		changed = true
		pr.Templates = templates
		pr.Severity = highestSeverity(templates)
		if pr.Pending {
			pr.Pending = false
			pr.Filtered = !a.matches(templates)
			if !pr.Filtered {
				decided = append(decided, *pr)
			}
		}
		if a.cfg.download && !pr.Filtered {
			pr.DownloadPending = !a.saveTemplates(pr, templates, contents)
		} else {
			pr.DownloadPending = false
		}
	}
	if changed {
		if err := saveState(a.cfg.outputFile, data); err != nil {
			a.report(decided)
			return fmt.Errorf("saving %s: %w", a.cfg.outputFile, err)
		}
	}
	a.report(decided)
	return ctx.Err()
}

// matches applies -severity, -tags and -new to a PR's templates. A PR
// matches when one template satisfies all of them: with -new -severity
// critical, a PR that adds an info template and modifies an unrelated
// critical one is not reported.
func (a *app) matches(templates []Template) bool {
	if !a.cfg.newOnly && len(a.cfg.severities) == 0 && len(a.cfg.tags) == 0 {
		return true
	}
	for _, t := range templates {
		if a.templateMatches(t) {
			return true
		}
	}
	return false
}

func (a *app) templateMatches(t Template) bool {
	if a.cfg.newOnly && t.Status != "added" {
		return false
	}
	if len(a.cfg.severities) > 0 && !a.cfg.severities[t.Severity] {
		return false
	}
	if len(a.cfg.tags) > 0 {
		for _, tag := range t.Tags {
			if a.cfg.tags[tag] {
				return true
			}
		}
		return false
	}
	return true
}

type jsonPR struct {
	Number    int        `json:"number"`
	Title     string     `json:"title"`
	URL       string     `json:"url"`
	Author    string     `json:"author,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	Severity  string     `json:"severity,omitempty"`
	Templates []Template `json:"templates,omitempty"`
}

// report prints PRs oldest first, so a notification feed reads in order.
func (a *app) report(prs []PullRequest) {
	prs = append([]PullRequest(nil), prs...)
	sort.SliceStable(prs, func(i, j int) bool { return prs[i].CreatedAt.Before(prs[j].CreatedAt) })
	if a.cfg.jsonOut {
		enc := json.NewEncoder(a.stdout)
		for _, pr := range prs {
			enc.Encode(jsonPR{
				Number: prNumber(&pr), Title: pr.Title, URL: pr.HTMLURL, Author: pr.User.Login,
				CreatedAt: pr.CreatedAt, Severity: pr.Severity, Templates: pr.Templates,
			})
		}
		return
	}
	if a.cfg.silent {
		for _, pr := range prs {
			fmt.Fprintf(a.stdout, "%s%s - %s\n", severityPrefix(pr.Severity), pr.Title, pr.HTMLURL)
		}
		return
	}
	ts := a.now().Format("2006-01-02 15:04:05")
	if len(prs) == 0 {
		fmt.Fprintf(a.stdout, "[%s] No new pull requests found.\n", ts)
		return
	}
	fmt.Fprintf(a.stdout, "[%s] Found %d new pull requests:\n", ts, len(prs))
	for _, pr := range prs {
		fmt.Fprintf(a.stdout, "- %s%s (%s)\n", severityPrefix(pr.Severity), pr.Title, pr.HTMLURL)
	}
}

func severityPrefix(sev string) string {
	if sev == "" {
		return ""
	}
	return "[" + sev + "] "
}

// fetchNewPRs lists matching PRs created at or after since that aren't in
// seen. It also returns the creation time of the newest PR it saw (any title),
// which becomes the next cutoff; using GitHub's timestamps avoids local clock
// skew and the race between listing and recording the time.
func (a *app) fetchNewPRs(ctx context.Context, since time.Time, seen map[string]bool) ([]PullRequest, time.Time, error) {
	opts := &github.PullRequestListOptions{
		State:       a.cfg.state,
		Sort:        "created",
		Direction:   "desc",
		ListOptions: github.ListOptions{PerPage: 100},
	}
	newest := since
	var out []PullRequest
	for {
		prs, resp, err := a.gh.PullRequests.List(ctx, a.cfg.owner, a.cfg.repo, opts)
		if err != nil {
			return nil, since, err
		}
		for _, pr := range prs {
			created := pr.GetCreatedAt()
			if created.Before(since) {
				return out, newest, nil
			}
			if created.After(newest) {
				newest = created
			}
			title, link := pr.GetTitle(), pr.GetHTMLURL()
			if link == "" || seen[link] || !a.titleMatches(title) {
				continue
			}
			seen[link] = true
			p := PullRequest{Number: pr.GetNumber(), Title: title, CreatedAt: created, HTMLURL: link}
			p.User.Login = pr.GetUser().GetLogin()
			p.Head.SHA = pr.GetHead().GetSHA()
			out = append(out, p)
		}
		if resp == nil || resp.NextPage == 0 {
			return out, newest, nil
		}
		opts.Page = resp.NextPage
	}
}

func (a *app) titleMatches(title string) bool {
	if a.cfg.match != nil && !a.cfg.match.MatchString(title) {
		return false
	}
	return a.cfg.exclude == nil || !a.cfg.exclude.MatchString(title)
}

func prNumber(pr *PullRequest) int {
	if pr.Number != 0 {
		return pr.Number
	}
	return prNumberFromURL(pr.HTMLURL)
}

// inspectPR lists the templates a PR adds or modifies and reads them.
func (a *app) inspectPR(ctx context.Context, pr *PullRequest) ([]Template, [][]byte, error) {
	num := prNumber(pr)
	if num == 0 {
		return nil, nil, fmt.Errorf("cannot determine the PR number of %s", pr.HTMLURL)
	}
	files, err := a.listTemplateFiles(ctx, num)
	if err != nil {
		return nil, nil, err
	}
	if len(files) > maxTemplatesPerPR {
		a.logf("PR #%d touches %d templates; inspecting the first %d", num, len(files), maxTemplatesPerPR)
		files = files[:maxTemplatesPerPR]
	}
	templates := make([]Template, 0, len(files))
	contents := make([][]byte, 0, len(files))
	for _, f := range files {
		body, err := a.fetchRaw(ctx, f.GetRawURL())
		if err != nil {
			return nil, nil, fmt.Errorf("downloading %s: %w", f.GetFilename(), err)
		}
		t := parseTemplate(body)
		t.Path, t.Status = f.GetFilename(), f.GetStatus()
		templates = append(templates, t)
		contents = append(contents, body)
	}
	return templates, contents, nil
}

// parseTemplate extracts id, severity and tags from a nuclei template. Bad
// YAML just yields an empty result.
func parseTemplate(body []byte) Template {
	var doc struct {
		ID   string `yaml:"id"`
		Info struct {
			Severity string `yaml:"severity"`
			Tags     any    `yaml:"tags"`
		} `yaml:"info"`
	}
	if yaml.Unmarshal(body, &doc) != nil {
		return Template{}
	}
	t := Template{ID: doc.ID, Severity: strings.ToLower(strings.TrimSpace(doc.Info.Severity))}
	var raw []string
	switch v := doc.Info.Tags.(type) {
	case string:
		raw = strings.Split(v, ",")
	case []any:
		for _, x := range v {
			raw = append(raw, fmt.Sprint(x))
		}
	}
	for _, tag := range raw {
		if tag = strings.ToLower(strings.TrimSpace(tag)); tag != "" {
			t.Tags = append(t.Tags, tag)
		}
	}
	return t
}

func highestSeverity(templates []Template) string {
	best, level := "", severityUnknownLevel
	for _, t := range templates {
		if l, ok := severityLevels[t.Severity]; ok && l > level {
			best, level = t.Severity, l
		}
	}
	return best
}

// saveTemplates writes a PR's templates to the download directory and reports
// whether all of them were saved.
func (a *app) saveTemplates(pr *PullRequest, templates []Template, contents [][]byte) bool {
	num := prNumber(pr)
	ok := true
	for i, t := range templates {
		rel := safeRelPath(t.Path)
		if rel == "" {
			a.errorf("PR #%d: refusing to save unsafe path %q", num, t.Path)
			ok = false
			continue
		}
		dst := filepath.Join(a.cfg.downloadDir, rel)
		changed, err := writeIfChanged(dst, contents[i])
		switch {
		case err != nil:
			a.errorf("PR #%d: writing %s: %v", num, dst, err)
			ok = false
		case changed:
			a.logf("Updated: %s (PR #%d, %s)", dst, num, t.Path)
		default:
			a.logf("Unchanged: %s", dst)
		}
	}
	if len(templates) == 0 {
		a.logf("PR #%d: no YAML templates in the diff", num)
	}
	return ok
}

func (a *app) listTemplateFiles(ctx context.Context, num int) ([]*github.CommitFile, error) {
	opts := &github.ListOptions{PerPage: 100}
	var out []*github.CommitFile
	for {
		files, resp, err := a.gh.PullRequests.ListFiles(ctx, a.cfg.owner, a.cfg.repo, num, opts)
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			if isTemplateFile(f.GetFilename(), f.GetStatus()) && f.GetRawURL() != "" {
				out = append(out, f)
			}
		}
		if resp == nil || resp.NextPage == 0 {
			return out, nil
		}
		opts.Page = resp.NextPage
	}
}

// isTemplateFile reports whether a PR file is a template to inspect: a YAML
// file that wasn't removed and doesn't live in (or is) a dot-file, such as
// .github/workflows/*.yml or .pre-commit-config.yaml.
func isTemplateFile(name, status string) bool {
	if status == "removed" {
		return false
	}
	for _, seg := range strings.Split(name, "/") {
		if strings.HasPrefix(seg, ".") {
			return false
		}
	}
	ext := strings.ToLower(path.Ext(name))
	return ext == ".yaml" || ext == ".yml"
}

// safeRelPath turns a repository path into a relative path that stays inside
// the download directory on any OS, keeping the repository layout so
// templates with the same file name in different directories (http/cves and
// dast/cves, say) don't overwrite each other. It returns "" for paths that
// can't be stored safely.
func safeRelPath(p string) string {
	var parts []string
	for _, seg := range strings.Split(strings.ReplaceAll(p, `\`, "/"), "/") {
		switch {
		case seg == "" || seg == ".":
			continue
		case seg == ".." || strings.ContainsAny(seg, ":*?\"<>|") || strings.TrimRight(seg, ". ") != seg:
			// parent references, Windows drive/stream separators, reserved
			// characters and trailing dots/spaces (silently dropped on Windows)
			return ""
		}
		parts = append(parts, seg)
	}
	if len(parts) == 0 {
		return ""
	}
	return filepath.Join(parts...)
}

func prNumberFromURL(link string) int {
	i := strings.LastIndex(link, "/pull/")
	if i < 0 {
		return 0
	}
	n, err := strconv.Atoi(strings.Trim(link[i+len("/pull/"):], "/"))
	if err != nil {
		return 0
	}
	return n
}

// fetchRaw downloads a file, retrying network errors, 429 and 5xx responses.
func (a *app) fetchRaw(ctx context.Context, rawURL string) ([]byte, error) {
	var lastErr error
	var serverWait time.Duration // Retry-After from the previous attempt
	for attempt := 0; attempt < downloadRetries; attempt++ {
		if attempt > 0 {
			// One wait per retry: the server's Retry-After when it gave one,
			// the linear backoff otherwise.
			wait := a.retryDelay * time.Duration(attempt)
			if serverWait > 0 {
				wait = serverWait
			}
			select {
			case <-time.After(wait):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		body, retry, w, err := a.fetchOnce(ctx, rawURL)
		if err == nil {
			return body, nil
		}
		lastErr = err
		serverWait = w
		if !retry || ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

// fetchOnce makes one download attempt. It reports whether the error is worth
// retrying and how long the server asked to wait first (Retry-After, capped).
func (a *app) fetchOnce(ctx context.Context, rawURL string) ([]byte, bool, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, false, 0, err
	}
	req.Header.Set("User-Agent", "ntFetcher/"+Version)
	resp, err := a.raw.Do(req)
	if err != nil {
		return nil, true, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		retry := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
		var wait time.Duration
		if retry {
			wait = retryAfter(resp.Header.Get("Retry-After"), a.now(), a.maxRetryWait)
		}
		return nil, retry, wait, fmt.Errorf("HTTP %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTemplateSize+1))
	if err != nil {
		return nil, true, 0, err
	}
	if len(body) > maxTemplateSize {
		return nil, false, 0, fmt.Errorf("file larger than %d bytes", maxTemplateSize)
	}
	return body, false, 0, nil
}

// retryAfter parses a Retry-After header (seconds or an HTTP date) into a
// wait of at most max. Missing or unparsable values give 0.
func retryAfter(v string, now time.Time, max time.Duration) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	var d time.Duration
	if secs, err := strconv.Atoi(v); err == nil {
		d = time.Duration(secs) * time.Second
	} else if t, err := http.ParseTime(v); err == nil {
		d = t.Sub(now)
	}
	if d < 0 {
		return 0
	}
	if d > max {
		return max
	}
	return d
}

// isRateLimited reports whether err is a primary or secondary GitHub rate
// limit, after which further API calls in this run would fail the same way.
// go-github v39 only recognises a 403 whose documentation_url ends in
// "#abuse-rate-limits"; GitHub now also answers 429, and secondary limits
// point at "...#about-secondary-rate-limits", so those are checked here too.
func isRateLimited(err error) bool {
	var rle *github.RateLimitError
	var abuse *github.AbuseRateLimitError
	if errors.As(err, &rle) || errors.As(err, &abuse) {
		return true
	}
	var er *github.ErrorResponse
	if !errors.As(err, &er) || er.Response == nil {
		return false
	}
	switch er.Response.StatusCode {
	case http.StatusTooManyRequests:
		return true
	case http.StatusForbidden:
		msg := strings.ToLower(er.Message + " " + er.DocumentationURL)
		return er.Response.Header.Get("X-RateLimit-Remaining") == "0" ||
			strings.Contains(msg, "secondary rate limit") || strings.Contains(msg, "secondary-rate-limit") ||
			strings.Contains(msg, "rate limit exceeded")
	}
	return false
}

func writeIfChanged(dst string, content []byte) (bool, error) {
	if old, err := os.ReadFile(dst); err == nil && bytes.Equal(old, content) {
		return false, nil
	}
	return true, writeFileAtomic(dst, content)
}

func loadState(filename string, defaultSince time.Time) (*PullRequestData, error) {
	b, err := os.ReadFile(filename)
	if errors.Is(err, os.ErrNotExist) {
		return &PullRequestData{LastRun: defaultSince, PRs: []PullRequest{}}, nil
	}
	if err != nil {
		return nil, err
	}
	var data PullRequestData
	if err := json.Unmarshal(b, &data); err != nil {
		return nil, err
	}
	if data.LastRun.IsZero() {
		data.LastRun = defaultSince
	}
	if data.PRs == nil {
		data.PRs = []PullRequest{}
	}
	return &data, nil
}

func saveState(filename string, data *PullRequestData) error {
	b, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filename, append(b, '\n'))
}

// writeFileAtomic writes to a temp file in the same directory and renames it
// over dst, so readers never see a truncated file.
func writeFileAtomic(dst string, content []byte) error {
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(dst)+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(content); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Chmod(tmpName, 0o644); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		os.Remove(tmpName)
		return err
	}
	return nil
}

func describeGitHubError(what string, err error) error {
	var rle *github.RateLimitError
	if errors.As(err, &rle) {
		return fmt.Errorf("%s: GitHub API rate limit exceeded (resets at %s); use -token or GITHUB_TOKEN for 5000 requests/hour",
			what, rle.Rate.Reset.Time.Local().Format("15:04:05"))
	}
	var abuse *github.AbuseRateLimitError
	if errors.As(err, &abuse) {
		return fmt.Errorf("%s: GitHub secondary rate limit hit (retry after %s)", what, abuse.GetRetryAfter())
	}
	if isRateLimited(err) {
		return fmt.Errorf("%s: GitHub rate limit hit, try again later; use -token or GITHUB_TOKEN for a higher limit: %w", what, err)
	}
	return fmt.Errorf("%s: %w", what, err)
}

// isNewerVersion compares dotted numeric versions ("0.10.0" > "0.2.2").
func isNewerVersion(remote, current string) bool {
	parse := func(v string) []int {
		v = strings.TrimPrefix(strings.TrimSpace(v), "v")
		if i := strings.IndexAny(v, "-+"); i >= 0 {
			v = v[:i]
		}
		var nums []int
		for _, p := range strings.Split(v, ".") {
			n, _ := strconv.Atoi(p)
			nums = append(nums, n)
		}
		return nums
	}
	r, c := parse(remote), parse(current)
	for i := 0; i < len(r) || i < len(c); i++ {
		var rv, cv int
		if i < len(r) {
			rv = r[i]
		}
		if i < len(c) {
			cv = c[i]
		}
		if rv != cv {
			return rv > cv
		}
	}
	return false
}

// checkForUpdates checks GitHub for a newer release of ntFetcher and installs
// it with `go install` when one exists.
func (a *app) checkForUpdates(ctx context.Context) error {
	fmt.Fprintln(a.stdout, "Checking for updates...")
	rel, resp, err := a.gh.Repositories.GetLatestRelease(ctx, selfOwner, selfRepo)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusNotFound {
			fmt.Fprintln(a.stdout, "No releases published yet.")
			return nil
		}
		return describeGitHubError("checking for updates", err)
	}
	tag := rel.GetTagName()
	if tag == "" {
		return errors.New("latest release has no tag")
	}
	fmt.Fprintf(a.stdout, "Latest release on GitHub: %s\n", tag)
	if !isNewerVersion(tag, Version) {
		fmt.Fprintf(a.stdout, "You are already running the latest version (%s)\n", Version)
		return nil
	}

	pkg := fmt.Sprintf("github.com/%s/%s@%s", selfOwner, selfRepo, url.PathEscape(tag))
	fmt.Fprintf(a.stdout, "A new version is available: %s (current: %s)\n", strings.TrimPrefix(tag, "v"), Version)
	goBin, err := exec.LookPath("go")
	if err != nil {
		fmt.Fprintf(a.stdout, "Go toolchain not found in PATH. Update manually: go install %s\n", pkg)
		return nil
	}
	fmt.Fprintln(a.stdout, "Installing update...")
	out, err := exec.CommandContext(ctx, goBin, "install", pkg).CombinedOutput()
	if err != nil {
		return fmt.Errorf("go install failed: %v\n%s\nYou can update manually: go install %s", err, out, pkg)
	}
	fmt.Fprintln(a.stdout, "Update successful! Please restart ntFetcher to use the new version.")
	return nil
}
