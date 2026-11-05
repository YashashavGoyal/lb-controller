# Enterprise L7 Load Balancer & Coraza WAF Control Plane (`lb-controller`)

An industrial-grade, production-ready Control Plane for orchestrating Layer 7 Load Balancing, Upstream Pools, and Real-Time **Coraza WAF (OWASP Core Rule Set + SecLang)** on a bare-metal Rocky Linux 10 VM running Caddy on K3s.

---

## 1. System Architecture

```text
[ Web console / API client ]
            │  REST JSON
            ▼
┌────────────────────────────────────────────────────────┐
│             GO CONTROL PLANE (lb-controller)           │
│  [Middlewares: RateLimit, CORS, RequestID, Recovery]   │
│  [REST Handlers & RFC 7807 Problem Details]            │
│  [Compile → validate with built-in Caddy + Coraza]     │
│  [Save as numbered revision in one DB transaction]     │
└──────────────────────────┬─────────────────────────────┘
                           ▲  GET /api/v1/dataplane/config  (every 5s, data-plane token)
              ┌────────────┴─────────────┐
              │  VM (K3s)                │
              │  caddy-0   caddy-1       │  Caddy + Coraza WAF, admin API on localhost only
              │  80 / 443 via K3s LB     │  last good config saved on disk (--resume)
              └────────────┬─────────────┘
             ┌─────────────┴─────────────┐
             ▼                           ▼
      Backend Pod / VM            Backend Pod / VM
```

### Production Guarantees
- **Validated Before Publishing**: Every change is compiled and checked with the same Caddy + Coraza code the pods run. An invalid SecLang rule returns 422 and nothing is saved.
- **Atomic Revisions**: The change and its new config revision are saved in one database transaction. Pods only ever fetch committed, valid revisions.
- **Pull-Based Rollout**: Pods fetch the newest revision every `DATAPLANE_POLL_INTERVAL` (default 5s). New and restarted pods configure themselves; Caddy reloads in memory without dropping connections, and skips the reload when nothing changed.
- **Survives Controller Outages**: Each pod saves its last good config and starts from it (`caddy run --resume`), so traffic keeps flowing while the controller or database is down.
- **Rollout Visibility**: `GET /api/v1/dataplane/pods` shows which revision each pod runs and flags pods that stopped fetching.
- **Neon Cloud Persistence**: Versioned SQL migrations are applied by a separate `migrate` command; the server refuses to start on an outdated schema.
- **Interactive Documentation**: Swagger UI at `/docs`, with raw OpenAPI 3.0 specification at `/openapi.yaml`.

---

## 2. API Endpoints Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/api/v1/routes` | Create or update route + upstream pool + Coraza WAF policy |
| `GET` | `/api/v1/routes` | List all active routes and their configurations |
| `GET` | `/api/v1/routes/{id}` | Get specific route by ID |
| `PUT` | `/api/v1/routes/{id}` | Replace a route |
| `PATCH` | `/api/v1/routes/{id}` | Change only the fields sent (e.g. just `waf.engine_mode`) |
| `DELETE`| `/api/v1/routes/{id}` | Delete route and publish a new revision |
| `GET` | `/api/v1/routes/preview` | The config pods should be running (newest revision) |
| `GET` | `/api/v1/revisions` | Recent published config revisions |
| `GET` | `/api/v1/dataplane/config` | Caddy pods fetch their config here (data-plane token) |
| `GET` | `/api/v1/dataplane/pods` | Which revision each pod runs, and stale pods |
| `GET` | `/healthz` | Kubernetes Liveness Probe |
| `GET` | `/readyz` | Kubernetes Readiness Probe (503 unless the DB is reachable) |
| `GET` | `/metrics` | Prometheus metrics target |
| `GET` | `/docs` | Interactive Swagger UI |
| `GET` | `/openapi.yaml` | Raw OpenAPI 3.0 specification |

---

## 3. Example Request

### Deploy a Route with Load Balancing & Coraza WAF
```bash
curl -X POST http://localhost:8080/api/v1/routes \
  -H "Content-Type: application/json" \
  -d '{
    "name": "customer-portal",
    "domains": ["app.mycompany.internal"],
    "listen_ports": [":80", ":443"],
    "selection_policy": "least_conn",
    "targets": [
      { "dial": "10.0.0.15:8080", "weight": 100 },
      { "dial": "10.0.0.16:8080", "weight": 100 }
    ],
    "waf": {
      "engine_mode": "On",
      "enable_crs": true,
      "custom_directives": "SecRule ARGS:test \"@streq evil\" \"id:1001,phase:2,deny,status:403\""
    }
  }'
```

---

## 4. Quick Start

### 1. Configure Environment
Copy `.env.example` to `.env` and fill in your values:
```bash
cp .env.example .env
```

### 2. Migrate the Database
```bash
make migrate                    # apply pending migrations (go run ./cmd/migrate up)
make migrate ARGS=version       # show the schema version
make migrate ARGS="down 1"      # roll back the last migration
```

The server does not migrate by itself; it checks the schema version at startup and exits if it is behind. Run migrations once per release, before the server rolls out (in Kubernetes, a Job running `/lb-migrate up` from the same image). On Neon, point `DATABASE_URL` at the direct host (without `-pooler`) when migrating: the command holds a session lock so two runs cannot overlap, and the pooler cannot keep one.

### 3. Run Locally
```bash
go run ./cmd/server
```

Open `http://localhost:8080/docs` to interact with the API via Swagger UI.

### 4. Run Tests
```bash
go test ./...
```

The Postgres integration test writes rows, so it only runs when `TEST_DATABASE_URL` points at a throwaway database. It never reads `DATABASE_URL`.

### 5. Data-Plane Token
Caddy pods authenticate with `DATAPLANE_TOKEN` when fetching config. Set the same value in the controller and in the pods' Secret. The Caddy admin API (2019) only listens on localhost inside each pod, so it never needs a firewall opening.
