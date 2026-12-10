# ntFetcher: Nuclei Templates Pull Request Fetcher

ntFetcher is a Go application designed to fetch and track new CVE-related pull requests from the [projectdiscovery/nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) repository. It helps security researchers and developers stay up-to-date with the latest CVE templates.

## Features

- Fetches new CVE-related pull requests (open, merged and closed by default: most CVE PRs are merged within hours)
- Downloads the exact YAML templates each PR adds or modifies (works for PRs from forks and any directory layout)
- Failed downloads are retried on the next run instead of being lost
- Continuous monitoring mode for automated checking
- GitHub token support (`-token` / `GITHUB_TOKEN`) for 5000 API requests/hour instead of 60
- Self-update capability
- Custom download directory support
- Clean `-silent` output for notify; status logs go to stderr

## Installation

### Using Go Install

```bash
go install github.com/admiralhr99/ntFetcher@latest
```

### From Source

1. Ensure you have Go installed on your system. If not, download and install it from [golang.org](https://golang.org/).

2. Clone this repository

3. Build the application:
```bash
cd ntFetcher
go build
```

## Usage

### Basic Usage

```bash
# Display current version
ntFetcher -version

# Check for updates to ntFetcher
ntFetcher -update

# Fetch new pull requests and display them
ntFetcher

# Fetch new pull requests and download associated YAML files
ntFetcher -download

# Specify a custom output file
ntFetcher -output custom_output.json

# Run in silent mode
ntFetcher -silent

# Specify a custom download directory
ntFetcher -download -dir ./templates

# Run in continuous mode (checks every 24 hours)
ntFetcher -continuous

# Run in continuous mode with custom interval (e.g., 12 hours)
ntFetcher -continuous -interval 12h

# Use a GitHub token (recommended with -download or a long -since)
export GITHUB_TOKEN=ghp_xxx
ntFetcher -download -dir ./templates

# Only watch PRs that are still open
ntFetcher -state open

# Look back 7 days on the first run (default: 30 days)
ntFetcher -since 168h
```

### Flags

```
  -continuous        Keep running and check every -interval
  -dir string        Directory to download YAML files (default ".")
  -download          Download the YAML templates added or modified by each new PR
  -interval duration Interval for continuous mode (default 24h0m0s)
  -output string     State file that records seen pull requests (default "pull_requests.json")
  -silent            Silent mode: only print '<title> - <url>' lines to stdout (for notify)
  -since duration    How far back to look when there is no state file yet (default 720h0m0s)
  -state string      PR state to watch: all, open or closed (default "all")
  -token string      GitHub token (default: $GITHUB_TOKEN)
  -update            Check for updates to ntFetcher
  -version           Display version information
```

## Examples

1. Set up a continuous monitor that downloads new CVE templates:
```bash
ntFetcher -continuous -download -dir ./cve-templates
```

2. Run in silent mode and save output to a custom file:
```bash
ntFetcher -silent -output custom_output.json -download
```

3. Run as a daily job to check for new templates:
```bash
ntFetcher -download -dir ./templates
```

## Integration with Notify

You can easily integrate ntFetcher with ProjectDiscovery's notify tool:

```bash
ntFetcher -silent | notify
ntFetcher -silent -continuous -interval 1h -download -dir ./cve-templates | notify -bulk
```

Each new PR is printed as `<title> - <url>`; download and status messages go to stderr, so only PR lines reach notify.

## Version History

- v0.3.0: watch merged/closed PRs too (`-state`), fix empty output in `-silent` mode, download templates via the PR file list (fork PRs, any path), retry failed downloads, GitHub token support, atomic state writes, never overwrite an unreadable state file, numeric version comparison in `-update`, `-since` flag
- v0.2.2: fix -update bug
- v0.2.1: edit update message
- v0.2.0: Added continuous mode, custom download directory, self-update functionality
- v0.1.0: Initial release