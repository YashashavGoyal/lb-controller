# Enterprise L7 Load Balancer & Coraza WAF Control Plane (`lb-controller`)

An industrial-grade, production-ready Control Plane for orchestrating Layer 7 Load Balancing, Upstream Pools, and Real-Time **Coraza WAF (OWASP Core Rule Set + SecLang)** on a bare-metal Rocky Linux 10 VM running Caddy on K3s.

---

## 1. System Architecture

![Host360 Load Balancer architecture](docs/architecture.svg)

Each tenant gets its own LB VM (Rocky 10, K3s, 2 Caddy + Coraza pods) that pulls its config from `lb-controller` every 5 seconds. `lb-controller` runs on a Kubernetes cluster of 3 VMs and watches the LB VMs. The full design is in [docs/architecture.md](docs/architecture.md), the feature list in [docs/features.md](docs/features.md) and the build order in [docs/roadmap.md](docs/roadmap.md).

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

### Response format

Every JSON endpoint uses one envelope:

```json
{ "success": true, "message": "Routes fetched", "data": [ ... ], "meta": { "count": 2 } }
```

Errors:

```json
{ "message": "Route not found", "code": "NOT_FOUND", "details": {} }
```

Codes: `MALFORMED_JSON` (400), `UNAUTHORIZED` (401), `NOT_FOUND` / `NO_CONFIG_PUBLISHED` (404), `CONFLICT` (409), `PAYLOAD_TOO_LARGE` (413), `VALIDATION_ERROR` / `CONFIG_REJECTED` (422), `RATE_LIMITED` (429), `SERVICE_UNAVAILABLE` (503), `INTERNAL_ERROR` (500).

Exceptions, because machines read them as-is: `/api/v1/dataplane/config` returns the raw Caddy JSON on success, `/metrics` returns Prometheus text.

### Project layout

```
cmd/api/              → HTTP process (thin main; wiring is in internal/app)
cmd/migrate/          → SQL migrations
internal/app/         → composition root: repositories → services → handlers → router
internal/router/      → Core middleware chain + each module's MountRoutes under /api/v1
internal/middleware/  → recovery, request ID, logging, CORS, rate limit, bearer token
internal/http/response, internal/apperror → envelopes and typed errors
internal/database/    → Postgres pool, transactions, change lock
internal/config/      → typed env config
internal/caddy/       → Caddy config compiler + validator (data-plane gateway)
internal/handlers/    → health probes, API docs
pkg/logger/           → JSON logging
src/modules/routes/   → routes + config revisions (models, repository, service, handler, routes)
src/modules/dataplane → config delivery to pods + rollout tracking
```

Handlers only decode → call the service → write the response. Services return `*apperror.AppError` for anything the client should see.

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
go run ./cmd/api
```

Open `http://localhost:8080/docs` to interact with the API via Swagger UI.

### 4. Run Tests
```bash
go test ./...
```

The Postgres integration test writes rows, so it only runs when `TEST_DATABASE_URL` points at a throwaway database. It never reads `DATABASE_URL`.

### 5. Data-Plane Token
Caddy pods authenticate with `DATAPLANE_TOKEN` when fetching config. Set the same value in the controller and in the pods' Secret. The Caddy admin API (2019) only listens on localhost inside each pod, so it never needs a firewall opening.
