# Enterprise Load Balancer Control Plane (`lb-controller`)

An industrial-grade, multi-tenant Load Balancer Control Plane service written in Go. Designed to sit between user-facing frontends/consoles and underlying data-plane infrastructure, orchestrating Layer 4 (TCP/UDP) and Layer 7 (HTTP/HTTPS) load balancers on **Kubernetes Clusters** (MetalLB, Gateway API, Ingress) and **VM Clusters** (HAProxy Dataplane API, Keepalived VRRP).

---

## 1. System Architecture

```text
Frontend (React/Vue/Next.js) / CLI
            │
            ▼  HTTPS / REST JSON
┌────────────────────────────────────────────────────────┐
│             LB CONTROL PLANE (Go Server)               │
│                                                        │
│  [Middlewares: CORS, RateLimit, RequestID, Recovery]   │
│                          │                             │
│  [REST Handlers & RFC 7807 Problem Details]            │
│                          │                             │
│  [Domain Service & Finite State Machine]               │
│         │                               │              │
│         ▼                               ▼              │
│  [Repository / DB]             [Reconciler Engine]     │
│                                         │              │
│                   ┌─────────────────────┴───────┐      │
│                   ▼                             ▼      │
│          [Kubernetes Provider]           [VM Provider] │
└───────────────────┬─────────────────────────────┬──────┘
                    │                             │
                    ▼                             ▼
         Kubernetes Cluster                 VM Cluster
     (MetalLB / Ingress / Gateway)    (HAProxy / Keepalived VRRP)
```

### Production Guarantees
- **Finite State Machine (FSM)**: Strict lifecycle transitions (`PENDING` $\to$ `PROVISIONING` $\to$ `ACTIVE` $\to$ `UPDATING` $\to$ `DELETING` $\to$ `DELETED`).
- **Asynchronous Reconciliation**: Non-blocking API requests. Provisioning and teardown operations run through a persistent background reconciler.
- **Idempotency**: Supports `Idempotency-Key` headers to prevent duplicate provisioning during network retries.
- **Observability**: Structured JSON logging (`log/slog`), Prometheus metrics (`/metrics`), Kubernetes health probes (`/healthz`, `/readyz`).
- **Interactive Documentation**: Interactive Swagger UI served directly at `/docs`, with raw OpenAPI 3.0 specification at `/openapi.yaml`.

---

## 2. API Documentation

### Base URLs
- Local Development: `http://localhost:8080`
- Interactive Swagger UI: `http://localhost:8080/docs`
- OpenAPI Specification: `http://localhost:8080/openapi.yaml`

### Endpoints Matrix

| Method | Path | Description |
| :--- | :--- | :--- |
| `POST` | `/api/v1/loadbalancers` | Create a new Load Balancer |
| `GET` | `/api/v1/loadbalancers` | List Load Balancers with filters & pagination |
| `GET` | `/api/v1/loadbalancers/{id}` | Get Load Balancer configuration and VIP |
| `PUT` | `/api/v1/loadbalancers/{id}` | Update Load Balancer listeners/targets |
| `DELETE` | `/api/v1/loadbalancers/{id}` | Tear down and delete Load Balancer |
| `GET` | `/api/v1/loadbalancers/{id}/status` | Query live target health telemetry |
| `POST` | `/api/v1/loadbalancers/{id}/target-groups/{tgId}/targets` | Dynamically register backend target |
| `DELETE`| `/api/v1/loadbalancers/{id}/target-groups/{tgId}/targets/{targetId}` | Deregister backend target |
| `GET` | `/healthz` | Kubernetes Liveness Probe |
| `GET` | `/readyz` | Kubernetes Readiness Probe |
| `GET` | `/metrics` | Prometheus metrics target |

---

## 3. Example Requests & Workflows

### 3.1 Create a Kubernetes Load Balancer
```bash
curl -X POST http://localhost:8080/api/v1/loadbalancers \
  -H "Content-Type: application/json" \
  -H "X-Request-ID: req-001" \
  -d '{
    "name": "prod-web-ingress",
    "description": "Public entrance for ecommerce web apps",
    "environment": "production",
    "type": "L7_HTTP",
    "cluster_type": "KUBERNETES",
    "cluster_ref": "k8s-us-east-prod",
    "listeners": [
      {
        "port": 80,
        "protocol": "HTTP",
        "target_group_id": "tg-web"
      }
    ],
    "target_groups": [
      {
        "id": "tg-web",
        "name": "web-pods",
        "algorithm": "ROUND_ROBIN",
        "health_check": {
          "protocol": "HTTP",
          "path": "/healthz",
          "port": 8080,
          "interval": "10s",
          "timeout": "2s"
        },
        "targets": [
          {
            "address": "10.244.1.25",
            "port": 8080,
            "weight": 100
          }
        ]
      }
    ]
  }'
```

**Response (`202 Accepted`):**
```json
{
  "id": "lb-7f89b12a",
  "name": "prod-web-ingress",
  "environment": "production",
  "type": "L7_HTTP",
  "cluster_type": "KUBERNETES",
  "state": "PENDING",
  "version": 1,
  "created_at": "2026-10-28T01:00:00Z"
}
```

*Within milliseconds, the background reconciler provisions the load balancer, updates state to `ACTIVE`, and assigns the Virtual IP:*
```json
{
  "id": "lb-7f89b12a",
  "state": "ACTIVE",
  "virtual_ip": "10.96.0.45",
  "dns_name": "lb-prod-web-ingress.lb-system.svc.cluster.local"
}
```

---

### 3.2 Create a VM Cluster Load Balancer (HAProxy + Keepalived)
```bash
curl -X POST http://localhost:8080/api/v1/loadbalancers \
  -H "Content-Type: application/json" \
  -d '{
    "name": "db-proxy-lb",
    "environment": "production",
    "type": "L4_TCP",
    "cluster_type": "VM",
    "cluster_ref": "vm-pool-dc1",
    "listeners": [
      {
        "port": 5432,
        "protocol": "TCP",
        "target_group_id": "tg-pg-replicas"
      }
    ],
    "target_groups": [
      {
        "id": "tg-pg-replicas",
        "name": "postgres-replicas",
        "algorithm": "LEAST_CONN",
        "health_check": {
          "protocol": "TCP",
          "port": 5432
        },
        "targets": [
          { "address": "172.16.10.51", "port": 5432, "weight": 100 },
          { "address": "172.16.10.52", "port": 5432, "weight": 100 }
        ]
      }
    ]
  }'
```

---

### 3.3 Dynamic Target Registration & Deregistration
Register a new instance to a running pool without interrupting active traffic:
```bash
curl -X POST http://localhost:8080/api/v1/loadbalancers/lb-7f89b12a/target-groups/tg-web/targets \
  -H "Content-Type: application/json" \
  -d '{
    "address": "10.244.1.26",
    "port": 8080,
    "weight": 100
  }'
```

---

## 4. Configuration Reference

All settings can be configured via environment variables:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `SERVER_HOST` | `0.0.0.0` | Listen IP address |
| `SERVER_PORT` | `8080` | Listen HTTP port |
| `SERVER_READ_TIMEOUT` | `10s` | HTTP read timeout |
| `SERVER_WRITE_TIMEOUT` | `15s` | HTTP write timeout |
| `RATE_LIMIT_RPS` | `100.0` | Requests per second allowed per IP |
| `RATE_LIMIT_BURST` | `200` | Max burst requests per IP |
| `STORAGE_DRIVER` | `memory` | Storage backend (`memory`, `sqlite`, `postgres`) |
| `KUBECONFIG` | `""` | Path to kubeconfig or K8s API server endpoint |
| `KUBE_NAMESPACE` | `lb-system` | Kubernetes namespace for managed Service/Gateway resources |
| `VM_CLUSTER_URL` | `http://127.0.0.1:5555` | HAProxy Dataplane API base URL |
| `WORKER_POLL_INTERVAL`| `2s` | Fallback polling interval for reconciler |

---

## 5. Development & Testing

### Running Tests
```bash
# Run unit, adapter, and HTTP lifecycle tests with race detection
make test

# Generate HTML coverage report
make coverage
```

### Running Locally
```bash
make run
```
The server will start on port `8080`. Visit `http://localhost:8080/docs` to interact with the API via Swagger UI.

### Building Container
```bash
make docker-build
```
Produces a minimal, distroless, non-root Linux container.
