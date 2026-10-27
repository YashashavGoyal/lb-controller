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
- **Transactional Rollback**: If a user submits an invalid SecLang rule or malformed upstream, Caddy rejects the payload with HTTP 400. The Go control plane catches the error and immediately **rolls back the database transaction**.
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
| `DELETE`| `/api/v1/routes/{id}` | Delete route and trigger atomic Caddy reload |
| `GET` | `/api/v1/routes/preview` | Preview compiled Caddy JSON configuration |
| `POST` | `/api/v1/routes/sync` | Force full re-sync of all routes to Caddy VM |
| `GET` | `/healthz` | Kubernetes Liveness Probe |
| `GET` | `/readyz` | Kubernetes Readiness Probe |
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
