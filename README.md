<h1 align="center">GuardRail</h1>

<p align="center">
  Secret detection and risk analysis for DevSecOps teams, as a CLI, a pre-commit hook, and a web dashboard.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.8+-3776AB?logo=python&logoColor=white" alt="Python 3.8+">
  <img src="https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white" alt="FastAPI">
  <img src="https://img.shields.io/badge/React-18-61DAFB?logo=react&logoColor=black" alt="React 18">
  <img src="https://img.shields.io/badge/Docker-2496ED?logo=docker&logoColor=white" alt="Docker">

</p>

**GuardRail** finds API keys, database credentials and tokens before they reach your Git
history. It matches known secret formats with regex rules, catches the rest by measuring
Shannon entropy, scores each file, and blocks the commit when the risk is high enough.

```
files  →  regex patterns + Shannon entropy  →  risk scoring  →  report / blocked commit
```

The CLI, the pre-commit hook and the dashboard all run the same engine against the same
rules file, so a rule you add in the browser changes what your commits are checked against.

## How it works

| Stage | What happens |
| --- | --- |
| **Pattern detection** | 15 built-in rules cover AWS, GitHub, Slack, Stripe, Google and SendGrid tokens, JWTs, PEM private keys, database URLs and generic key assignments. |
| **Entropy analysis** | Every token of 20–200 characters is scored with Shannon entropy, catching encoded secrets no regex knows about. Paths and URLs are filtered out. |
| **Risk scoring** | Findings are deduplicated, summed to a capped score, and mapped to `low` / `medium` / `high` / `critical`. |
| **Acting on it** | Non-zero exit above a severity threshold, so the same command gates a commit and a CI job. Findings export as JSON or append to an audit log. |

Matched values are redacted to their first four characters everywhere — reports, the API
and the database never hold a usable secret. Append `# guardrail:ignore` to a line to
exempt it, or list a path in `.secretignore` to exclude a whole file.

## Quick start

### Option 1: CLI

```bash
git clone https://github.com/<your-username>/GuardRail.git
cd GuardRail
pip install -e .
guardrail scan path/to/file.py
```

### Option 2: Web dashboard, Docker

```bash
docker compose -f docker/docker-compose.yml up --build
```

Open **http://localhost:8000**.

### Option 3: Web dashboard, local dev

```bash
# Terminal 1 — backend
pip install -e ".[web,dev]"
uvicorn web.backend.app:app --reload

# Terminal 2 — frontend
cd web/frontend
npm install
npm run dev
```

Open **http://localhost:3000** — the Vite dev server proxies API calls to `:8000`.

## CLI usage

```bash
guardrail scan config.py                              # one file
guardrail scan-directory .                            # recursive
guardrail scan-directory . --json-out report.json     # export findings
guardrail install-hook                                # add the pre-commit hook here
```

`python main.py scan config.py` does the same thing without installing the package.

| Flag | Description |
| --- | --- |
| `--config, -c` | Path to a custom `rules.json` |
| `--json-out, -j` | Export findings as JSON |
| `--audit-log, -a` | Append results to an audit log |
| `--block, -b` | Severity that triggers a non-zero exit (default: `high`) |
| `--no-recursive` | Scan the directory's top level only |

### Pre-commit hook

```bash
guardrail install-hook [repo_path]
```

Installs `.git/hooks/pre-commit` into the target repo, backing up any existing hook. From
then on, every commit scans its staged files and is blocked if the overall severity reaches
`high`. The hook works whether or not the committing environment has GuardRail installed.

## Web dashboard

| Page | Description |
| --- | --- |
| **Dashboard** | Scan statistics, severity breakdown, top triggered rules, trend graph |
| **Scan** | Upload a file or scan a server-side path |
| **History** | Every past scan with its severity and finding counts |
| **Scan detail** | Full findings view with matched values, line content and severity |
| **Rules** | View, add and delete detection patterns; inspect entropy settings |

The endpoints behind it are in the [API reference](docs/API.md).

## Project layout

```
guardrail/
├── scanner/     engine: file loading, patterns, entropy, risk scoring, reporting
├── hooks/       Git pre-commit hook
└── cli.py       Click commands: scan, scan-directory, install-hook
web/
├── backend/     FastAPI app, routers, SQLAlchemy models
└── frontend/    React + Tailwind dashboard
config/
└── rules.json   detection patterns, entropy and risk thresholds
docker/          Dockerfile and Compose file
docs/            architecture, API, deployment and verification guides
tests/           pytest suite for the engine
main.py          CLI entry point that needs no install
```

## Tech stack

| Layer | Technology |
| --- | --- |
| Scanner engine | Python (regex, Shannon entropy, risk scoring) |
| CLI | Click + Rich |
| Backend API | FastAPI + SQLAlchemy + SQLite |
| Frontend | React 18 + Tailwind CSS + Recharts |
| Deployment | Docker, Docker Compose |

## Config

Detection rules, entropy settings and risk thresholds live in
[`config/rules.json`](config/rules.json). Edit it directly, through the dashboard's Rules
page, or point a single run at your own copy with `--config`. The schema is documented in
the [architecture guide](docs/ARCHITECTURE.md#rulesjson).

Paths to leave unscanned go in [`.secretignore`](.secretignore) at the scan root, one glob
per line. Directory scans and the pre-commit hook skip them; a file you name explicitly is
still scanned.

## Requirements

- Python 3.8+
- Node.js 18+ (only to build the frontend)
- Docker (only for containerized deployment)

## Tests

```bash
pip install -e ".[dev]"
pytest
```

## Docs

- [Architecture guide](docs/ARCHITECTURE.md): the scan pipeline, module by module, and the `rules.json` schema.
- [API reference](docs/API.md): every endpoint, with request and response shapes.
- [Deployment guide](docs/DEPLOYMENT.md): Docker Compose, Render, Railway, Fly.io, and what to lock down first.
- [Verification guide](docs/TESTING.md): check each piece by hand, with the output to expect.

