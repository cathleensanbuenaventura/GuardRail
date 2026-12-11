# API reference

The backend serves JSON under `/api`. Everything else is the React bundle, mounted at `/`.

Base URL: `http://localhost:8000` with Docker, or `http://localhost:8000` for `uvicorn`
(the Vite dev server on `:3000` proxies `/api` there).

There is no authentication. GuardRail is built to run on a trusted network or behind your
own gateway — do not expose it to the internet as-is, since `/api/scans/scan-path` reads
server-side paths and `/api/rules/` writes the rules file.

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/health` | Health check (used by the Render health probe) |
| `GET` | `/api/dashboard/stats` | Aggregate statistics for the dashboard |
| `POST` | `/api/scans/upload` | Upload a file and scan it |
| `POST` | `/api/scans/scan-path` | Scan a file or directory on the server |
| `GET` | `/api/scans/` | List recent scans |
| `GET` | `/api/scans/{id}` | One scan, with all findings |
| `DELETE` | `/api/scans/{id}` | Delete a scan |
| `GET` | `/api/rules/` | The full rules configuration |
| `PUT` | `/api/rules/` | Replace the rules configuration |
| `POST` | `/api/rules/patterns` | Add one pattern rule |
| `DELETE` | `/api/rules/patterns/{pattern_id}` | Delete one pattern rule |

## Scans

### `POST /api/scans/upload`

`multipart/form-data` with one `file` field. The file is written to a temp path, scanned,
recorded, and deleted — nothing uploaded is kept.

```bash
curl -F "file=@settings.py" http://localhost:8000/api/scans/upload
```

### `POST /api/scans/scan-path`

Scans a path the **server** can see. A directory is walked recursively.

```bash
curl -X POST http://localhost:8000/api/scans/scan-path \
     -H "Content-Type: application/json" \
     -d '{"path": "/app/src"}'
```

| Field | Type | Notes |
| --- | --- | --- |
| `path` | string | Required. `400` if missing, `404` if it does not exist. |

### Scan response

Both scan endpoints — and `GET /api/scans/{id}` — return the scan with its findings:

```json
{
  "id": 1,
  "filename": "settings.py",
  "scan_type": "upload",
  "severity": "critical",
  "total_score": 100.0,
  "files_scanned": 1,
  "finding_count": 3,
  "created_at": "2026-12-11T18:56:26.911860",
  "findings": [
    {
      "id": 1,
      "rule_id": "aws_access_key",
      "rule_name": "AWS Access Key ID",
      "file_path": "/app/src/settings.py",
      "line_number": 2,
      "line_content": "AWS_ACCESS_KEY_ID = \"AKIA...\"",
      "matched_value": "AKIA****************",
      "base_score": 90.0,
      "severity": "critical",
      "source": "pattern"
    }
  ]
}
```

`scan_type` is `upload` or `directory`. `severity` is `clean`, `low`, `medium`, `high` or
`critical`. `source` is `pattern` or `entropy`. `matched_value` is always redacted to its
first four characters — the API never returns a usable secret.

### `GET /api/scans/`

Returns the same objects **without** `findings`, newest first.

| Query | Default | Notes |
| --- | --- | --- |
| `limit` | `50` | Maximum number of scans returned |

## Dashboard

### `GET /api/dashboard/stats`

```json
{
  "total_scans": 12,
  "total_findings": 48,
  "total_files_scanned": 310,
  "severity_breakdown": { "clean": 4, "high": 3, "critical": 5 },
  "top_rules": [{ "name": "AWS Access Key ID", "count": 9 }],
  "trend": [{ "date": "2026-12-11T18:56:26.911860", "findings": 6, "severity": "critical" }]
}
```

`severity_breakdown` counts **scans** by severity. `top_rules` is the ten most frequently
triggered rules across all findings. `trend` is the last 30 scans in chronological order.

## Rules

`GET /api/rules/` returns `config/rules.json` as-is — see
[the architecture guide](ARCHITECTURE.md#rulesjson) for the schema.

### `POST /api/rules/patterns`

```bash
curl -X POST http://localhost:8000/api/rules/patterns \
     -H "Content-Type: application/json" \
     -d '{
           "id": "internal_token",
           "name": "Internal Service Token",
           "regex": "svc_[a-f0-9]{32}",
           "base_score": 80,
           "severity": "high"
         }'
```

All five of `id`, `name`, `regex`, `base_score` and `severity` are required; anything
missing returns `400`, and a duplicate `id` returns `409`. `description` is optional and
defaults to `""`.

The expression may also be sent as `pattern`, which older clients used, but it is stored
as `regex` either way — that is the field the scanner reads, so a rule saved under any
other name would break every later scan.

### `DELETE /api/rules/patterns/{pattern_id}`

Removes the rule with that `id`, or `404` if no rule has it.

### `PUT /api/rules/`

Replaces the whole file. The body must contain a `patterns` list or you get `400`, and
each entry is validated and normalized exactly as `POST /api/rules/patterns` does. The
`entropy`, `risk` and `scan` blocks are written through unvalidated, so a malformed body
can still break scanning until the file is fixed. Prefer the pattern-level endpoints.

Writes land in `config/rules.json`, which the CLI and the pre-commit hook read too — a
change here changes what every front end detects.
