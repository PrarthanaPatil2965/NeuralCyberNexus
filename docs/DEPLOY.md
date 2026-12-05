# Deploy: AgentShield (gateway + web console)

AgentShield runs as **two services**:

| Service | What | Built from |
|---|---|---|
| `gateway` | FastAPI policy enforcement point. Private: only the web service and your agents call it. | [Dockerfile](../Dockerfile) |
| `web` | Next.js site + operator console. Public; its server-side `/api` proxy is the only thing the browser talks to. | [web/Dockerfile](../web/Dockerfile) |

**Status:** a live demo runs on Railway at
<https://web-production-c579bffb.up.railway.app> (project
`neuralnexus-hackathon`, services `gateway` and `web`). It is deployed by
uploading the `hackathon` branch with the Railway CLI, not by a GitHub
integration, so **the repository cannot prove which commit is live**: the
deployed build may lag the latest commit. To see exactly the current source,
run it locally (README, "Run it locally").

## Public analyzer (`/analyze`)

`/` redirects to `/analyze`, a no-login page that checks a pasted message or
link. The browser calls the web service's `/api/public/analyze`. That route
forwards to the gateway's `/v1/phishing/analyze` with the server-held key and
applies these limits:

- same-origin requests only;
- JSON only, 12,000-character message / 2,048-character URL cap;
- per-client sliding window, `ASG_PUBLIC_ANALYZE_PER_MIN` (default 20). A
  live link check costs 3. The window is held in the web process's memory,
  so it applies **per web instance**. Every config here (Railway, Render,
  compose) runs one web instance; with several, use a shared store or an
  edge rate limiter instead.

**Set `ASG_TRUST_PROXY_HEADERS=1` behind a proxy that appends the client
address to `X-Forwarded-For`** (Render, Railway, Fly). The client address is
then read from the right-hand end of the list, skipping
`ASG_TRUSTED_PROXY_HOPS` entries (default 1), so addresses a client adds
itself are ignored; malformed values fall back to one shared bucket. Without
the flag, every visitor shares one rate-limit bucket.

The live link check (redirects and RDAP domain age via `rdap.org`) only
contacts public addresses on ports 80 and 443. The optional LLM second
opinion stays off unless `AGENTSHIELD_PHISHING_LLM=1` and a provider key are
set on the gateway. With `AGENTSHIELD_LLM_TIER` unset (unpaid) it sends only
fictional demo samples; user text needs `AGENTSHIELD_LLM_TIER=paid` and the
user's opt-in. Set `paid` only if the provider account really is on paid
terms. It is not enabled on the live demo.

Image uploads in Document Lab need Tesseract, which the gateway
[Dockerfile](../Dockerfile) installs (`tesseract-ocr`, English and Hindi).

After a deploy, run:

```bash
WEB_URL=https://<web-service> scripts/smoke.sh
# with direct gateway checks too:
WEB_URL=... GATEWAY_URL=... AGENTSHIELD_API_KEY=... scripts/smoke.sh
```

## State and secrets (all platforms)

The gateway keeps its state in `/var/agentshield` (audit chain, approvals,
provenance-nonce + rate-limit store, enforcement switch). Mount a volume
there or the audit trail is lost on restart. The container starts as root
only to make a freshly mounted volume writable, then drops to `appuser`,
so no platform-specific UID setting is needed.

Every replica and every worker must share ONE value of each secret:

| Variable | Service | Notes |
|---|---|---|
| `AGENTSHIELD_HARNESS_SECRET` | gateway | signs provenance tokens; replicas with different values reject each other's tokens |
| `AGENTSHIELD_API_KEY` | gateway + web | same value in both |
| `AGENTSHIELD_ADMIN_KEY` | gateway + web | same value in both; also satisfies API-key routes |
| `AGENTSHIELD_AUDIT_HMAC_KEY` | gateway | keys the audit hash chain |
| `ADMIN_PASSWORD`, `OPERATOR_PASSWORD` | web | 16+ characters each, different; the web server refuses to start otherwise |
| `AGENTSHIELD_API_URL` | web | gateway URL or private `host:port`; required in production |
| `PUBLIC_ORIGIN` | web | the public URL of the web service; browser POSTs from any other origin are rejected |

Generate values with `python -c "import secrets; print(secrets.token_urlsafe(32))"`.
Never commit them. `AGENTSHIELD_WORKERS` (default 2) sets uvicorn workers.

## Docker Compose (local or a single host)

```bash
scripts/compose_env.sh          # writes a git-ignored .env (mode 600) with generated secrets
docker compose up --build       # console: http://localhost:3000/login
```

Two gateway replicas share one volume; the web console is the only public
port. Gateways are bound to `127.0.0.1:8000-8009` for local API use.
Compose refuses to start if any required secret is missing. Postgres and
Redis are not started unless you ask for them
(`docker compose --profile backends up --build` plus
`INSTALL_BACKENDS=1` and the backend variables commented in
[docker-compose.yml](../docker-compose.yml)).

## Render (Blueprint)

[render.yaml](../render.yaml) creates both services: New + → Blueprint →
connect the repo.

- `agentshield-gateway` is a **private service** (`pserv`) on the `starter`
  plan with a 1 GB disk at `/var/agentshield`. Disks need a paid plan, so
  there is no free option that keeps the audit trail.
- `agentshield-web` is a public Node web service with its own disk for
  sign-in sessions.
- Render generates the gateway secrets once; the web service reads the same
  keys from the gateway (`fromService`).
- After creation, set `ADMIN_PASSWORD`, `OPERATOR_PASSWORD` and
  `PUBLIC_ORIGIN` (the web service's URL) in the dashboard.

`render.yaml` was checked to parse as YAML. It could not be validated
against Render's Blueprint schema from the build environment (the schema
host was unreachable); check the Blueprint preview before applying.

### Free plan (demo)

[render.free.yaml](../render.free.yaml) runs both services on Render's free
plan: New + → Blueprint → Blueprint Path `render.free.yaml`. There are no
disks, so the audit trail and sign-in sessions reset on every restart; the
gateway is a public web service (its `/v1` routes still need the API key);
services sleep after ~15 minutes idle. Set `AGENTSHIELD_API_URL` to the
gateway's `https://…onrender.com` URL and `PUBLIC_ORIGIN` to the web URL.

## Railway

`railway.json` (gateway) and `web/railway.json` (web) set the builder,
start and healthcheck. Railway's config file cannot declare variables or
volumes, so these are dashboard steps:

- gateway: a volume mounted at `/var/agentshield`; `PORT=8000`; the gateway
  secrets from the table above.
- web: `AGENTSHIELD_API_URL=http://${{gateway.RAILWAY_PRIVATE_DOMAIN}}:8000`,
  the same API/admin keys, the passwords, and
  `PUBLIC_ORIGIN=https://${{RAILWAY_PUBLIC_DOMAIN}}`.

If a web variable is missing, the web service fails at startup with a message
naming it. It never falls back to a loopback gateway. A missing gateway key
makes every `/v1` route answer 401, and an unwritable volume makes `/ready`
answer 503.

The Railway CLI warns that `railway.json` is a legacy config format (it
"keeps working until 2027-01-01"; migrate with `railway config migrate`).

Redeploy from the repository root (Git Bash needs `MSYS_NO_PATHCONV=1` for
commands that take `/var/...` paths):

```bash
railway up --service gateway --detach
railway up web --path-as-root --service web --detach
```

## Smoke test (any host)

```bash
WEB=https://<web-url>
curl -s $WEB/api/health                       # {"status":"ok",...,"auth_required":true}
curl -s -o /dev/null -w '%{http_code}\n' $WEB/api/v1/audit   # 401 until signed in
```

Then sign in at `$WEB/login`. To fill a fresh audit trail with real
decisions (every call goes through `/v1/check`, tagged `demo: true`):

```bash
AGENTSHIELD_HARNESS_SECRET=<gateway value> python scripts/seed_demo_traffic.py --web $WEB
```

## What was verified (recorded earlier, not re-run in the latest review)

Recorded in an earlier build environment (4 vCPU Linux, Docker 29.9.3). The
latest review ran on Windows without a Docker daemon, so these Docker and
compose results were **not re-verified** there:

- Both images build. A root-owned volume becomes writable, and uvicorn runs
  as uid 1000 with 2 workers.
- `docker compose up` with prebuilt images: `/` 200, `/workspace` 307 → 200
  after sign-in, live data through the proxy.
- Across the two replicas:
  - a hold created on replica 1 is approved on replica 2 and consumed once;
  - a token used on replica 1 is refused as a replay on replica 2, and after
    a container restart;
  - the enforcement switch and policy publish reach both replicas;
  - the audit chain stays intact.
- The web container exits 1 when `ADMIN_PASSWORD` is shorter than 16
  characters or `AGENTSHIELD_API_URL` is unset.
- Gateway throughput, 20 concurrent clients, 10 s: 294 req/s with 1 worker,
  562 with 2, 467 with 4. The load generator ran on the same 4 vCPUs, so
  your numbers will differ.
