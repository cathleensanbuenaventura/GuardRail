# ── Stage 1: Build React frontend ──────────────────────────────────
FROM node:20-alpine AS frontend
WORKDIR /app/web/frontend
COPY web/frontend/package.json web/frontend/package-lock.json* ./
RUN npm install
COPY web/frontend/ .
RUN npm run build

# ── Stage 2: Python backend + static assets ───────────────────────
FROM python:3.12-slim
WORKDIR /app

# Install dependencies first so this layer caches across source edits.
COPY pyproject.toml README.md LICENSE ./
COPY guardrail ./guardrail
RUN pip install --no-cache-dir ".[web]"

# Copy the rest of the project
COPY . .

# Copy the built frontend into the path the backend serves from
COPY --from=frontend /app/web/frontend/dist ./web/frontend/dist

EXPOSE 8000
CMD ["uvicorn", "web.backend.app:app", "--host", "0.0.0.0", "--port", "8000"]
