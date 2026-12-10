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
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/google/go-github/v39/github"
)

const (
	Version = "0.3.0"

	owner = "projectdiscovery"
	repo  = "nuclei-templates"

	selfOwner = "admiralhr99"
	selfRepo  = "ntFetcher"

	httpTimeout     = 30 * time.Second
	maxTemplateSize = 5 << 20 // refuse to save anything larger than 5 MB
	downloadRetries = 3
)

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
	// DownloadPending is set when -download was requested but the templates
	// haven't been saved yet; such PRs are retried on the next run.
	DownloadPending bool `json:"download_pending,omitempty"`
}

type PullRequestData struct {
	LastRun time.Time     `json:"last_run"`
	PRs     []PullRequest `json:"prs"`
}

type config struct {
	outputFile  string
	downloadDir string
	state       string
	silent      bool
	download    bool
	lookback    time.Duration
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
}

func main() {
	os.Exit(realMain())
}

func realMain() int {
	var cfg config
	flag.StringVar(&cfg.outputFile, "output", "pull_requests.json", "State file that records seen pull requests")
	flag.BoolVar(&cfg.silent, "silent", false, "Silent mode: only print '<title> - <url>' lines to stdout (for notify)")
	flag.BoolVar(&cfg.download, "download", false, "Download the YAML templates added or modified by each new PR")
	flag.StringVar(&cfg.downloadDir, "dir", ".", "Directory to download YAML files")
	flag.StringVar(&cfg.state, "state", "all", "PR state to watch: all, open or closed (CVE PRs are often merged within hours)")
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

	a := newApp(cfg, tok, os.Stdout, os.Stderr)

	if *update {
		if err := a.checkForUpdates(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			return 1
		}
		return 0
	}

	switch cfg.state {
	case "all", "open", "closed":
	default:
		fmt.Fprintf(os.Stderr, "Error: -state must be all, open or closed (got %q)\n", cfg.state)
		return 2
	}
	if *continuous && *interval <= 0 {
		fmt.Fprintln(os.Stderr, "Error: -interval must be greater than 0")
		return 2
	}
	if cfg.lookback <= 0 {
		fmt.Fprintln(os.Stderr, "Error: -since must be greater than 0")
		return 2
	}
	if cfg.download {
		if err := os.MkdirAll(cfg.downloadDir, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "Error creating download directory: %v\n", err)
			return 1
		}
	}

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

func newApp(cfg config, token string, stdout, stderr io.Writer) *app {
	tt := &tokenTransport{token: token, host: "api.github.com", base: http.DefaultTransport}
	api := &http.Client{Timeout: httpTimeout, Transport: tt}
	gh := github.NewClient(api)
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

	for i := range newPRs {
		newPRs[i].DownloadPending = a.cfg.download
	}
	if len(newPRs) > 0 || newest.After(data.LastRun) {
		data.PRs = append(newPRs, data.PRs...)
		if newest.After(data.LastRun) {
			data.LastRun = newest
		}
		// Persist before printing so a crash or Ctrl+C can't cause the same
		// PRs to be reported twice; downloads are tracked via DownloadPending.
		if err := saveState(a.cfg.outputFile, data); err != nil {
			a.report(newPRs)
			return fmt.Errorf("saving %s: %w", a.cfg.outputFile, err)
		}
	}
	a.report(newPRs)

	if !a.cfg.download {
		return nil
	}
	changed := false
	for i := range data.PRs {
		pr := &data.PRs[i]
		if !pr.DownloadPending {
			continue
		}
		if ctx.Err() != nil {
			break
		}
		if a.downloadPR(ctx, pr) {
			pr.DownloadPending = false
			changed = true
		}
	}
	if changed {
		if err := saveState(a.cfg.outputFile, data); err != nil {
			return fmt.Errorf("saving %s: %w", a.cfg.outputFile, err)
		}
	}
	return ctx.Err()
}

func (a *app) report(prs []PullRequest) {
	if a.cfg.silent {
		for _, pr := range prs {
			fmt.Fprintf(a.stdout, "%s - %s\n", pr.Title, pr.HTMLURL)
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
		fmt.Fprintf(a.stdout, "- %s (%s)\n", pr.Title, pr.HTMLURL)
	}
}

// fetchNewPRs lists CVE PRs created at or after since that aren't in seen.
// It also returns the creation time of the newest PR it saw (any title), which
// becomes the next cutoff; using GitHub's timestamps avoids local clock skew
// and the race between listing and recording the time.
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
		prs, resp, err := a.gh.PullRequests.List(ctx, owner, repo, opts)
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
			if link == "" || seen[link] || !isCVETitle(title) {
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

func isCVETitle(title string) bool {
	return strings.Contains(strings.ToLower(title), "cve")
}

// downloadPR saves every template the PR adds or modifies. It returns true when
// there is nothing left to retry.
func (a *app) downloadPR(ctx context.Context, pr *PullRequest) bool {
	num := pr.Number
	if num == 0 {
		num = prNumberFromURL(pr.HTMLURL)
	}
	if num == 0 {
		a.errorf("cannot determine the PR number of %s, skipping download", pr.HTMLURL)
		return true
	}

	files, err := a.listTemplateFiles(ctx, num)
	if err != nil {
		a.errorf("%v", describeGitHubError(fmt.Sprintf("listing files of PR #%d", num), err))
		return false
	}
	if len(files) == 0 {
		a.logf("PR #%d: no YAML templates in the diff", num)
		return true
	}

	ok := true
	for _, f := range files {
		name := safeFileName(f.GetFilename())
		if name == "" || f.GetRawURL() == "" {
			continue
		}
		content, err := a.fetchRaw(ctx, f.GetRawURL())
		if err != nil {
			a.errorf("PR #%d: downloading %s: %v", num, f.GetFilename(), err)
			ok = false
			continue
		}
		dst := filepath.Join(a.cfg.downloadDir, name)
		changed, err := writeIfChanged(dst, content)
		switch {
		case err != nil:
			a.errorf("PR #%d: writing %s: %v", num, dst, err)
			ok = false
		case changed:
			a.logf("Updated: %s (PR #%d, %s)", dst, num, f.GetFilename())
		default:
			a.logf("Unchanged: %s", dst)
		}
	}
	return ok
}

func (a *app) listTemplateFiles(ctx context.Context, num int) ([]*github.CommitFile, error) {
	opts := &github.ListOptions{PerPage: 100}
	var out []*github.CommitFile
	for {
		files, resp, err := a.gh.PullRequests.ListFiles(ctx, owner, repo, num, opts)
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			if isTemplateFile(f.GetFilename(), f.GetStatus()) {
				out = append(out, f)
			}
		}
		if resp == nil || resp.NextPage == 0 {
			return out, nil
		}
		opts.Page = resp.NextPage
	}
}

func isTemplateFile(name, status string) bool {
	if status == "removed" || strings.HasPrefix(name, ".github/") {
		return false
	}
	ext := strings.ToLower(path.Ext(name))
	return ext == ".yaml" || ext == ".yml"
}

// safeFileName reduces a repository path to a plain file name that can't
// escape the download directory on any OS.
func safeFileName(p string) string {
	name := filepath.Base(path.Base(strings.ReplaceAll(p, `\`, "/")))
	if name == "." || name == ".." || name == "/" || name == "" {
		return ""
	}
	return name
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
	for attempt := 0; attempt < downloadRetries; attempt++ {
		if attempt > 0 {
			select {
			case <-time.After(a.retryDelay * time.Duration(attempt)):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		body, retry, err := a.fetchOnce(ctx, rawURL)
		if err == nil {
			return body, nil
		}
		lastErr = err
		if !retry || ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

func (a *app) fetchOnce(ctx context.Context, rawURL string) ([]byte, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", "ntFetcher/"+Version)
	resp, err := a.raw.Do(req)
	if err != nil {
		return nil, true, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		retry := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
		return nil, retry, fmt.Errorf("HTTP %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTemplateSize+1))
	if err != nil {
		return nil, true, err
	}
	if len(body) > maxTemplateSize {
		return nil, false, fmt.Errorf("file larger than %d bytes", maxTemplateSize)
	}
	return body, false, nil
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
