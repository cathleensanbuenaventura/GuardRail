# Architecture

GuardRail is one scanning engine with three front ends. The engine lives in
[`guardrail/scanner/`](../guardrail/scanner/); the CLI, the pre-commit hook and the web backend
are thin layers that feed files into it and present what comes back.

```
                   ┌─────────────────────────────┐
  guardrail CLI ──▶ │                             │
  pre-commit hook ─▶│    guardrail.scanner        │──▶ ScanResult
  FastAPI backend ─▶│                             │
                   └─────────────────────────────┘
```

Because all three share the engine, a rule added through the dashboard changes what the
CLI and the hook detect — they all read the same `config/rules.json`.

## The scan pipeline

A scan is a straight line through five modules.

| # | Module | Responsibility |
| --- | --- | --- |
| 1 | `config_loader` | Parse `config/rules.json` into a single `AppConfig` object. |
| 2 | `file_loader` | Decide what is scannable, read it, and hand back `FileContent` (path + lines). |
| 3 | `pattern_engine` | Match every regex rule against every line, producing `Finding` objects. |
| 4 | `entropy` | Tokenize each line and flag high-entropy strings the regexes missed. |
| 5 | `risk_engine` | Deduplicate findings, score them, and assign a severity. |
| 6 | `report` | Render the Rich table, the summary, the JSON report, and the audit log. |

`scanner.py` is the orchestrator and the only entry point the front ends use:
`scan_single_file`, `scan_directory` and `scan_files` (the last one takes an explicit
file list, which is how the pre-commit hook scans exactly what is staged).

### 1. Configuration

`load_config()` returns an `AppConfig` holding four sub-configs — `rules`, `entropy`,
`loader`, `risk` — built from the four blocks of `rules.json`. Every other module takes
its slice of that object rather than reading the file itself, so there is exactly one
place where configuration is parsed and validated.

The default path is the repo's own `config/rules.json`, resolved relative to the package
rather than the working directory, so a scan behaves the same from anywhere on disk.
`--config/-c` overrides it.

### 2. Loading files

`file_loader` filters before it reads, which is what keeps directory scans quick:

- paths matching the ignore file are skipped (see [Excluding paths](#excluding-paths))
- extensions in `scan.skip_extensions` are skipped outright (images, archives, binaries, bytecode)
- files over `scan.max_file_size_bytes` (default 5 MB) are skipped
- when `scan.binary_detection` is on, a null-byte probe rejects binary content
- the rest are decoded as UTF-8 and split into lines

### 3. Pattern matching

Each entry in `patterns` becomes a `PatternRule` with a compiled regex, a `base_score`
and a `severity`. `build_rules` raises `RuleConfigError` — naming the rule and the fields
— when an entry is missing any of `id`, `name`, `regex`, `base_score` or `severity`, and
warns past an entry whose regex will not compile so one bad edit cannot disable the rest. `scan_file` walks the lines and emits a `Finding` per match, carrying
the rule, the line number, the truncated line, and the matched value **redacted** to its
first four characters — findings are safe to print, store and ship in a JSON report.

Fifteen rules ship by default, covering AWS access and secret keys, GitHub, Slack,
Stripe, Google and SendGrid tokens, JWTs, PEM private-key headers, database connection
strings, generic API-key and secret assignments, base64 blobs, private IPs and
email addresses.

### 4. Entropy analysis

Regexes only catch secrets shaped like something known. The entropy pass catches the
rest: it splits each line on `entropy.token_separators`, then scores every token of
`min_length`–`max_length` characters with Shannon entropy, flagging anything above
`entropy.threshold` (default 4.5 bits per character).

Two guards keep the noise down — tokens that look like paths or URLs are discarded, and
a token already reported by a pattern rule on the same line is not reported twice.

### 5. Risk scoring

`compute_risk` deduplicates findings by `(rule_id, line_number)`, then aggregates with
the `additive_capped` strategy: base scores sum, capped at `risk.max_score` (100). The
total maps to a severity through `risk.thresholds` — `low` 1, `medium` 40, `high` 70,
`critical` 90.

A file's severity is the severity of its total score, not of its worst single finding, so
several medium findings in one file escalate the way a reviewer would expect.

### Suppression

Appending `# guardrail:ignore` to a line excludes it from both the pattern pass and the
entropy pass. The marker is matched as a substring, so any comment syntax works.

### Excluding paths

A whole file or directory is excluded by listing it in `.secretignore` at the scan root —
one `fnmatch` glob per line, `#` for comments. Rename the file with `scan.ignore_file` in
`rules.json`.

```
tests/fixtures/*
docs/EXAMPLES.md
```

`*` is not stopped by a directory separator, so `tests/*` covers nested files; a pattern
ending in `/` excludes a directory outright; a bare name like `secrets.json` matches that
filename anywhere in the tree.

Two deliberate asymmetries:

- **The pre-commit hook honours it.** `scan_files` consults the ignore file because Git,
  not the user, chooses which files the hook sees. Without this, a repository could not
  stop its own test fixtures from blocking every commit.
- **An explicitly named file is still scanned.** `guardrail scan docs/EXAMPLES.md` reports
  findings even for an excluded path, the same way `git add -f` overrides `.gitignore`.
  Directory scans and the hook filter; a direct request does not.

This repository ships a [`.secretignore`](../.secretignore) covering its own fixtures and
verification guide, which contain deliberately fake credentials that are nonetheless real
pattern matches. Excluding a path means secrets there go unreported, so the list is kept
to named files rather than whole directories.

## Front ends

### CLI — `guardrail/cli.py`

A Click group with three commands (`scan`, `scan-directory`, `install-hook`). It resolves
the config, calls the engine, prints through `report`, and exits non-zero when the overall
severity reaches `--block` (default `high`) — which is what makes it usable as a CI gate.

### Pre-commit hook — `guardrail/hooks/pre_commit.py`

`git diff --cached --name-only --diff-filter=ACM` gives the staged files; deleted paths
are dropped, the rest go to `scan_files`. Exit code 1 blocks the commit.

`guardrail install-hook` writes `.git/hooks/pre-commit` into the target repo, backing up
any existing hook to `pre-commit.bak`. The generated hook imports `guardrail` normally and
falls back to the GuardRail checkout path baked in at install time, so it works whether or
not the committing environment has GuardRail installed.

### Web backend — `web/backend/`

FastAPI with three routers. `app.py` registers them, initializes the database on startup,
and mounts the built React bundle at `/` when `web/frontend/dist` exists — so one process
serves both the API and the dashboard in production.

| Router | Prefix | Role |
| --- | --- | --- |
| `api/scans.py` | `/api/scans` | Upload or path scans, history, scan detail, delete |
| `api/dashboard.py` | `/api/dashboard` | Aggregate counts, severity breakdown, trend, top rules |
| `api/rules.py` | `/api/rules` | Read and edit `config/rules.json` |

Uploads are written to a temp file, scanned, persisted, and deleted in a `finally` block —
nothing uploaded is retained on disk.

Two SQLAlchemy tables back it: `scans` (one row per scan, with the rolled-up score,
severity and counts) and `findings` (one row per finding, with a `scan_id` foreign key).
`source` on a finding records whether it came from the pattern pass or the entropy pass.

## `rules.json`

```jsonc
{
  "version": "1.0.0",
  "patterns": [
    {
      "id": "aws_access_key",          // unique; used by the delete endpoint
      "name": "AWS Access Key ID",     // shown in reports
      "regex": "(?<![A-Z0-9])(AKIA[0-9A-Z]{16})(?![A-Z0-9])",
      "base_score": 90,                // contributes to the file total
      "severity": "critical",
      "description": "AWS Access Key ID"
    }
  ],
  "entropy": {
    "enabled": true,
    "threshold": 4.5,                  // bits per character
    "min_length": 20,
    "max_length": 200,
    "base_score": 50,
    "token_separators": "[\\s=:'\",\\[\\]{}()\\\\]"
  },
  "risk": {
    "thresholds": { "low": 1, "medium": 40, "high": 70, "critical": 90 },
    "score_aggregation": "additive_capped",
    "max_score": 100
  },
  "scan": {
    "max_file_size_bytes": 5242880,
    "binary_detection": true,
    "ignore_file": ".secretignore",     // path-exclusion list, at the scan root
    "skip_extensions": [".png", ".zip", ".pyc", "…"]
  }
}
```

Tuning notes: lower `entropy.threshold` to catch more encoded secrets at the cost of false
positives; raise `risk.thresholds.high` to make the pre-commit hook and CI gate less eager.

## Tests

[`tests/`](../tests/) covers the three modules where the logic actually lives — the
pattern engine, the entropy scorer, and risk aggregation. The front ends are deliberately
thin enough to leave untested.

```bash
pytest
```
