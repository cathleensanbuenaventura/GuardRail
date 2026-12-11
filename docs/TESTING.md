# Verifying GuardRail by hand

Written for someone who wants to confirm GuardRail works on their own machine, not
just that the test suite is green. Every step says what you should see.

> **Create test fixtures outside the repo.** A file containing `AKIAIOSFODNN7EXAMPLE`
> is a real detection — put one inside this repo with the pre-commit hook installed
> and GuardRail will correctly block your own commits. The commands below use a temp
> directory for that reason. If you do need a fixture in-repo, append
> `# guardrail:ignore` to the line or add the path to [`.secretignore`](../.secretignore),
> which already covers this project's existing fixtures and this guide.

## 0. Setup

```bash
pip install -e ".[web,dev]"
```

Only the dashboard needs Node (step 5). Steps 1–4 are pure Python.

```bash
guardrail --version
```

**Expect:** `guardrail, version 1.0.0`.

## 1. Automated tests

```bash
pytest
```

**Expect:** `45 passed`. These cover the pattern engine, the entropy scorer, and risk
aggregation — the three modules where the detection logic lives.

## 2. The CLI

Make a throwaway file with fake credentials:

```bash
mkdir -p /tmp/gr-test && cat > /tmp/gr-test/settings.py <<'EOF'
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
DATABASE_URL = "postgres://admin:hunter2@db.internal:5432/payments"
GITHUB_TOKEN = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"
HARMLESS = "just a normal string"
EOF
guardrail scan /tmp/gr-test/settings.py
echo "exit code: $?"
```

**Expect:** a table with 6 findings, `severity=CRITICAL`, and **exit code 1**. The
non-zero exit is what makes the same command work as a CI gate.

Note the `Match` column shows `AKIA****************` — matched values are redacted to
four characters everywhere, so reports and the API never carry a usable secret.

Three more things worth checking:

```bash
# Suppression: this line should NOT be reported
echo 'KEY = "AKIAIOSFODNN7EXAMPLE"  # guardrail:ignore' > /tmp/gr-test/ignored.py
guardrail scan /tmp/gr-test/ignored.py

# JSON export for CI
guardrail scan-directory /tmp/gr-test --json-out /tmp/gr-test/report.json

# Runs from anywhere — the default rules path resolves off the package, not the cwd
cd / && guardrail scan /tmp/gr-test/settings.py | tail -3
```

**Expect:** `CLEAN` for the suppressed file, a valid `report.json`, and identical results
from outside the repo.

## 3. The pre-commit hook

```bash
mkdir -p /tmp/gr-hook && cd /tmp/gr-hook && git init
guardrail install-hook /tmp/gr-hook
```

**Expect:** `✓ GuardRail pre-commit hook installed at …/.git/hooks/pre-commit` — or
`OK …` if your console can't render a checkmark (see step 4).

Now try to commit a secret:

```bash
echo 'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"' > leaky.py
git add leaky.py && git commit -m "should be blocked"
git rev-list --count HEAD
```

**Expect:** the findings table, then `[guardrail] COMMIT BLOCKED — severity 'critical'
meets block threshold 'high'`, and **no commit created** (`git rev-list` errors or
reports 0).

Then confirm clean code still gets through:

```bash
git rm --cached leaky.py && rm leaky.py
printf 'def add(a, b):\n    return a + b\n' > clean.py
git add clean.py && git commit -m "clean file"
```

**Expect:** `Overall risk : [+] CLEAN` and a commit that succeeds.

### Why the hook is a shell script

```bash
head -1 /tmp/gr-hook/.git/hooks/pre-commit    # #!/bin/sh
file /tmp/gr-hook/.git/hooks/pre-commit       # POSIX shell script, ASCII text executable
```

It used to be a Python file with `#!/usr/bin/env python3`, which fails on Windows —
`python3` there is usually a Microsoft Store stub that prints an error instead of
running, so the hook failed rather than scanning. Git ships `sh` on every platform it
supports, so the hook is now an `sh` wrapper that execs the interpreter which installed
it. It must have LF line endings; `install-hook` writes them explicitly.

## 4. Console encoding (Windows)

`guardrail install-hook` used to crash with `UnicodeEncodeError` on a Windows console
running a legacy code page, because `✓` (U+2713) has no cp1252 or cp437 encoding. Check
the fix by forcing each encoding:

```bash
for enc in ascii cp437 cp1252 utf-8; do
  PYTHONIOENCODING=$enc guardrail install-hook /tmp/gr-hook 2>&1 | grep "hook installed"
done
```

**Expect:** `OK GuardRail pre-commit hook installed at …` for the first three and
`✓ GuardRail …` for `utf-8` — every one exiting `0`. Decoration degrades to ASCII
instead of taking the command down.

## 5. The web dashboard

This part needs **Node.js 18+** (`node --version`). Nothing else so far has.

### Build and serve it as one process

```bash
cd web/frontend && npm install && npm run build && cd ../..
uvicorn web.backend.app:app --port 8000
```

Open **http://localhost:8000**.

`app.py` mounts `web/frontend/dist` at `/` only if that directory exists — if you skip
the `npm run build`, the API works and `/` returns 404. For live reload while editing
the frontend, run `npm run dev` in `web/frontend` instead and use port 3000; Vite
proxies `/api` to 8000.

Docker does both steps for you:

```bash
docker compose -f docker/docker-compose.yml up --build
```

### What to click

| Page | Expect |
| --- | --- |
| **Scan** | Upload the `settings.py` fixture → 6 findings, `CRITICAL` badge. Or paste a server-side path into the second card and scan it. |
| **Dashboard** | Scan counts, a severity pie, a top-rules bar chart, and a trend chart. Empty until you have run a scan. |
| **History** | One row per scan; click the filename for the full findings view. |
| **Scan detail** | Every finding with its line content, redacted match, rule id and score. |
| **Rules** | All 15 built-in rules, each showing its regex in the **Pattern** column. |

### The Rules page specifically

Two bugs lived here, so it is worth a careful look:

1. **The Pattern column must not be empty.** It used to read a field named `pattern`
   while rules are stored under `regex`, so it was blank for every built-in rule.
2. **Adding a rule must not break scanning.** Click **Add Rule**, fill in
   `id=my_rule`, `name=My Rule`, `regex=svc_[a-f0-9]{32}`, save — then go back to a
   terminal and run `guardrail scan /tmp/gr-test/settings.py`.

**Expect:** the scan still works. Previously, adding a rule through this page wrote it
without a `regex` key, and every later scan — CLI, hook and dashboard alike — died with
`KeyError: 'regex'`, recoverable only by hand-editing `config/rules.json`.

Then check the new rule is actually enforced:

```bash
echo 'TOKEN = "svc_0123456789abcdef0123456789abcdef"' > /tmp/gr-test/svc.txt
guardrail scan /tmp/gr-test/svc.txt
```

**Expect:** a finding named `My Rule`. All three front ends read the same
`config/rules.json`, so a rule added in the browser changes what your commits are
checked against.

### Without Node: the same check over HTTP

```bash
uvicorn web.backend.app:app --port 8000     # in another terminal

curl -s localhost:8000/api/health
curl -s -X POST localhost:8000/api/rules/patterns -H "Content-Type: application/json" \
     -d '{"id":"my_rule","name":"My Rule","regex":"svc_[a-f0-9]{32}","base_score":50,"severity":"medium"}'
guardrail scan /tmp/gr-test/settings.py      # must still work
curl -s -X DELETE localhost:8000/api/rules/patterns/my_rule
```

**Expect:** `{"status":"ok",…}`, then `{"ok":true,…}`, then a working scan, then
`{"ok":true,…}`. Sending the expression as `pattern` instead of `regex` also works — it
is normalized to `regex` on the way in — and a duplicate id returns `409`.

See the [API reference](API.md) for every endpoint.

## 6. Error handling

A broken ruleset should produce a readable message, never a traceback:

```bash
echo '{"patterns":[{"id":"oops","name":"Oops","base_score":10,"severity":"low"}],"entropy":{},"risk":{},"scan":{}}' > /tmp/gr-test/broken.json
guardrail scan-directory /tmp/gr-test -c /tmp/gr-test/broken.json
echo "exit code: $?"
```

**Expect:** `Config error: Rule 'oops' is missing required field(s): regex.` and **exit
code 2**.

If `config/rules.json` itself is broken, the pre-commit hook **fails closed** — it
prints the same message and blocks the commit, rather than letting one through
unscanned.

## 7. The repo passes its own scan

```bash
guardrail scan-directory .
echo "exit code: $?"
```

**Expect:** `Flagged files : 0`, `Overall risk : [+] CLEAN`, **exit code 0** — so you can
safely run `guardrail install-hook` on GuardRail itself.

That is [`.secretignore`](../.secretignore) at work. Three files here hold deliberately
fake credentials that are nonetheless genuine pattern matches: this guide and two test
fixtures. Confirm the exclusion is doing it, rather than the rules having gone quiet:

```bash
guardrail scan docs/TESTING.md        # explicit request: still CRITICAL
mv .secretignore /tmp/si && guardrail scan-directory . | tail -4
mv /tmp/si .secretignore              # put it back
```

**Expect:** `CRITICAL` both times — an explicitly named file is scanned even when
excluded, and without the ignore file the directory scan flags all three again.

The exclusion also applies to the pre-commit hook, which is the point: Git chooses what
the hook sees, so without it every commit touching those files would be blocked.

## Cleanup

```bash
rm -rf /tmp/gr-test /tmp/gr-hook
```

Scanning through the API writes `guardrail.db` in the repo root; it is gitignored, and
deleting it just clears scan history.
