---
name: scalix-run
description: Build and deploy web apps, APIs, and Docker containers on Scalix
  Run with Scalix Build (zero-Dockerfile auto-detection or Dockerfile),
  automated Git-triggered CI/CD (GitHub App webhooks with auto_build,
  auto_deploy, and preview deploys), scale-to-zero, rollbacks, and custom HTTPS
  domains instead of render.yaml or fly.toml.
metadata:
  author: Scalix World
  version: 1.6.4
  trust: official
  categories:
    - development
  tags:
    - scalix
    - run
  surfaces:
    - coder
    - ide
    - editor
  homepage_url: https://scalix.world/mcp
  icon_url: https://scalix.world/scalix-logo.svg
  source:
    repository: scalixworld/scalix-cloud-mcp
---

# Scalix Run & Scalix Build

Scalix Run hosts containerized web apps and APIs with automatic HTTPS, health checks, revisions, instant rollbacks, and per-second billing while awake (`min_instances: 0` = scale-to-zero with no idle fees). Every build runs in its own isolated ephemeral microVM (2 vCPU / 4 GB RAM, BuildKit) and pushes to the Scalix Container Registry (`registry.scalix.world/<project-id>/<image-tag>`).

Use **Scalix Run** for web apps, SaaS backends, and APIs. Use **Scalix Functions** for lightweight Node/Python handlers, and **Scalix Computers** for persistent SSH Linux machines.

No proprietary config file (`render.yaml`, `fly.toml`) is needed.

## Best Practices Before Deploying

1. **Bind `0.0.0.0:$PORT`** (default `8080`), never `127.0.0.1` — the platform injects `PORT` at boot.
2. **Dockerfile is optional for standard runtimes:** Scalix Build auto-detects in order (first match wins) and generates a non-root (`USER 1000`) image if no `Dockerfile` exists:
   - `Dockerfile` (built as-is) → `package.json` (Node 22, port 3000) → `requirements.txt` / `pyproject.toml` / `setup.py` (Python 3.12 + gunicorn, port 8000) → `go.mod` (Go, port 8080) → `Cargo.toml` (Rust, port 8080) → `index.html` (nginx static SPA, port 8080).
   - For custom native dependencies (e.g., C/C++ libs, OpenCASCADE, ffmpeg), provide a `Dockerfile`.
3. **Never put secrets in `build_args`:** Build args are stored on the build record and readable via `GET /v1/build/{id}`. Use `build_args` only for public compile-time values (`VITE_API_URL`, `NEXT_PUBLIC_*`); pass runtime secrets (`DATABASE_URL`, Stripe/API keys) via service `env` variables on `scalix_run_deploy`.
4. **Use a project-scoped API key** (`compute:deploy` / `services:deploy`) for Build and Run operations.
5. **Attach ScalixNova Postgres via `DATABASE_URL`:** Provision Postgres in the same project and pass `DATABASE_URL` in `env` rather than hardcoding credentials.

---

## Path A: Automated Git-Triggered CI/CD Pipeline (Recommended for Production)

Connect a repository once so every push to your branch automatically builds and deploys to your Scalix Run service:

1. **Private repos & zero manual webhooks (recommended):** Install the **Scalix GitHub App** in **Console → Project → Settings → Integrations**. Builds automatically mint short-lived installation tokens (no PAT needed) and accept the App's webhook directly.
2. **Create the Git integration (`POST /v1/integrations`):**
   ```bash
   curl -X POST https://api.scalix.world/v1/integrations \
     -H "Authorization: Bearer $SCALIX_API_KEY" \
     -H "Content-Type: application/json" \
     -d '{
       "provider": "github",
       "repo_url": "https://github.com/yourorg/your-app",
       "branch_filter": "main",
       "auto_build": true,
       "auto_deploy": true,
       "service_id": "svc_...",
       "preview_enabled": true,
       "preview_ttl_hours": 72
     }'
   ```
   - Supports `github`, `gitlab`, and `bitbucket`.
   - Returns `webhook_url` and `webhook_secret` for non-App providers (or GitLab/Bitbucket).
   - Setting `preview_enabled: true` creates ephemeral preview deployments per branch/PR.
   - Manage integrations via `GET` / `PUT` / `DELETE /v1/integrations/{id}`.

---

## Path B: Deploy via MCP Tools (Agent Workflow)

`scalix_run_deploy` only accepts images from the Scalix Container Registry (`registry.scalix.world/<project-id>/<repo>:<tag>`). External registries (Docker Hub, GHCR) are not pulled directly — build first:

1. **Build from Git:**
   - **`scalix_build_create`**: `name` (required), `git_url` (required), `branch` (default `"main"`), `dockerfile` (default `"Dockerfile"`).
   - **`scalix_build_status`**: poll `build_id` (`pending → fetching → detecting → building → completed`) to get the Scalix registry `image_ref`.
2. **Deploy or update service:**
   - **`scalix_run_deploy`**: `name`, `image`, `port` (default `8080`), `min_instances` (`0` = scale-to-zero, `>= 1` = warm), `max_instances` (default `10`), `env` (runtime secrets/config), optional `region` + `region_pinned`.
   - New revisions only receive traffic after passing health checks.
3. **Scale, roll back, or delete:**
   - **`scalix_run_list`** — list services, public HTTPS URLs, and active revisions.
   - **`scalix_run_scale`** — change `min_instances` / `max_instances` live without redeploying.
   - **`scalix_run_rollback`** — revert to a previous revision (`id`, optional `revision`; omit for immediately previous).
   - **`scalix_run_delete`** — permanently delete service and all revisions (to pause billing safely, scale `min_instances: 0` instead).
4. **Custom domain & automatic SSL:**
   - **`scalix_domain_add`** (`domain`) → configure returned DNS records → **`scalix_domain_verify`** (`domain`) → inspect with **`scalix_domain_list`**.

---

## Path C: One-Command CLI Deploy from Local Directory

When source is local (not pushed to Git yet), package, upload (up to 256 MB gzipped via `POST /v1/build/upload`), build, and deploy in one command:

```bash
scalix-cloud deploy ./my-app
```

Full references:
- Scalix Build & Git triggers: https://docs.scalix.world/build
- Scalix Run & source detection: https://docs.scalix.world/run/deployments
