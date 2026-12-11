# Deployment

One container serves everything: the Dockerfile builds the React bundle in a Node stage,
then copies it into the Python image, where FastAPI serves the API under `/api` and the
bundle at `/`. Any host that can build a Dockerfile can run GuardRail.

## Docker Compose (local or a single server)

From the repo root:

```bash
docker compose -f docker/docker-compose.yml up --build
```

The dashboard is at **http://localhost:8000**.

The Compose file sets `context: ..` so the build context is the repo root even though the
Dockerfile lives in `docker/`. It mounts two things:

| Mount | Purpose |
| --- | --- |
| `db-data` → `/app/data` | Named volume holding the SQLite database, so scan history survives a rebuild |
| `../config` → `/app/config` | Your rules file, so rules edited in the dashboard persist on the host |

| Variable | Default | Purpose |
| --- | --- | --- |
| `DATABASE_URL` | `sqlite:///./data/guardrail.db` | Any SQLAlchemy URL; point it at Postgres to share history across instances |

Stop with `docker compose -f docker/docker-compose.yml down`, and add `-v` to that if you
also want to discard the scan history.

## Render (free tier)

[`render.yaml`](../render.yaml) is checked in, so Render configures itself:

1. Push the repo to GitHub.
2. On [render.com](https://render.com), choose **New** → **Blueprint** and connect the repo.
3. Render reads `render.yaml` — Docker runtime, free plan, health check on `/api/health`,
   building from `docker/Dockerfile` with the repo root as context.
4. **Apply**. The service comes up at `https://guardrail-xxxx.onrender.com`.

Two things to know about the free tier: the instance sleeps after inactivity, so the first
request after a pause is slow; and its disk is ephemeral, so scan history resets on
redeploy. Attach a persistent disk at `/app/data`, or set `DATABASE_URL` to a hosted
Postgres instance, if history matters.

## Railway

1. Push to GitHub.
2. On [railway.app](https://railway.app), choose **New Project** → **Deploy from GitHub**.
3. Railway detects the Dockerfile. Because it is not at the repo root, set the Dockerfile
   path to `docker/Dockerfile` in the service's build settings.
4. The service goes live at a `*.up.railway.app` URL.

Add a volume mounted at `/app/data` to keep the database between deploys.

## Fly.io

```bash
fly launch --dockerfile docker/Dockerfile
fly deploy
```

`fly launch` writes a `fly.toml`; set `internal_port = 8000` in it to match the container's
`EXPOSE`. For persistence, `fly volumes create guardrail_data --size 1` and mount it at
`/app/data`.

## Running it yourself

Without Docker, the backend is a normal ASGI app:

```bash
pip install -e ".[web]"
cd web/frontend && npm install && npm run build && cd ../..
uvicorn web.backend.app:app --host 0.0.0.0 --port 8000
```

`app.py` mounts `web/frontend/dist` at `/` only if that directory exists, so build the
frontend first — otherwise the API works and `/` returns 404. Run `uvicorn` from the repo
root so the `config/` and `web/frontend/dist` paths resolve, and put it behind nginx or
Caddy for TLS.

## Before you expose it

The API has no authentication, and two endpoints are sensitive by design:
`POST /api/scans/scan-path` reads any path the container can see, and the `/api/rules/`
writes change what every front end detects. Keep GuardRail on a private network, behind
your own authenticating proxy, or restricted to your VPN. Giving the container a read-only
mount of just the code you intend to scan is a good extra precaution.
