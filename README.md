# Enterprise L7 Load Balancer & Coraza WAF Control Plane (`lb-controller`)

An industrial-grade, production-ready Control Plane for orchestrating Layer 7 Load Balancing, Upstream Pools, and Real-Time **Coraza WAF (OWASP Core Rule Set + SecLang)** on a bare-metal Rocky Linux 10 VM running Caddy on K3s.

---

## 1. System Architecture

```text
[ Frontend / API Client ]
            │
            ▼  HTTPS / REST JSON
┌────────────────────────────────────────────────────────┐
│             GO CONTROL PLANE SERVER                    │
│                                                        │
│  [Middlewares: RateLimit, CORS, RequestID, Recovery]   │
│                          │                             │
│  [REST Handlers & RFC 7807 Problem Details]            │
│                          │                             │
│  [Neon PostgreSQL ACID Transaction (State Storage)]    │
│                          │                             │
│  [In-Memory Caddy & Coraza WAF JSON Compiler]          │
│                          │                             │
│  [Atomic Push & Rollback Client]                       │
└──────────────────────────┬─────────────────────────────┘
                           │
                           ▼  POST http://<ROCKY_VM_IP>:2019/load
              ┌──────────────────────────┐
              │  ROCKY LINUX 10 VM (K3s) │
              │                          │
              │   Caddy + Coraza WAF     │
              │  (`http.handlers.waf`)   │
              │   hostNetwork: true      │
              │   Ports: 80, 443, 2019   │
              └────────────┬─────────────┘
                           │
             ┌─────────────┴─────────────┐
             ▼                           ▼
      Backend Pod / VM            Backend Pod / VM
      (10.0.0.15:8080)            (10.0.0.16:8080)
```

### Production Guarantees
- **Atomic 0-Downtime Reloads**: Caddy applies routing and WAF changes in memory via port `2019` without process restarts or dropping active TCP connections.
- **Transactional Rollback**: Each change, the config compile and the push to Caddy run inside one database transaction. If Caddy rejects the payload (e.g. an invalid SecLang rule) or is unreachable, the transaction rolls back and nothing changes.
- **Drift Recovery**: At startup and every `CADDY_RESYNC_INTERVAL` (default 30s) the controller compares Caddy's running config with the stored one and re-pushes on any difference, e.g. after the Caddy pod restarts on its bootstrap config.
- **Real-Time WAF**: Every inbound request is evaluated by Coraza WAF against OWASP Top 10 exploits (SQLi, XSS, RCE, LFI) before being proxied to backend targets.
- **Neon Cloud Persistence**: Database schema auto-migrates via versioned SQL files on startup.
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
| `DELETE`| `/api/v1/routes/{id}` | Delete route and trigger atomic Caddy reload |
| `GET` | `/api/v1/routes/preview` | Preview compiled Caddy JSON configuration |
| `POST` | `/api/v1/routes/sync` | Force full re-sync of all routes to Caddy VM |
| `GET` | `/api/v1/revisions` | Recent config pushes and whether Caddy accepted them |
| `GET` | `/healthz` | Kubernetes Liveness Probe |
| `GET` | `/readyz` | Kubernetes Readiness Probe (503 unless the DB and Caddy are reachable) |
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

### 2. Run Locally
```bash
go run ./cmd/server
```

Open `http://localhost:8080/docs` to interact with the API via Swagger UI.

### 3. Run Tests
```bash
go test ./...
```

The Postgres integration test writes rows, so it only runs when `TEST_DATABASE_URL` points at a throwaway database. It never reads `DATABASE_URL`.

### 4. Lock Down the Caddy Admin API
Anyone who can reach port `2019` can rewrite every route and turn the WAF off. `setup.sh` only opens it to `ADMIN_ALLOWED_CIDR`, which must be set to the controller's address:
```bash
sudo ADMIN_ALLOWED_CIDR=203.0.113.10/32 ./setup.sh
```
