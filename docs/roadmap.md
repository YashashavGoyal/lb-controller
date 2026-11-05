# Host360 Load Balancer: Feature Roadmap

Oct 29, 2026 · Single tenant first. Multi-tenant and VM creation from the UI wait for OpenStack API permission.

Status: ✅ Done · 🟡 Partly done · ❌ Not started

## Target deployment

Two VMs in active/standby. Each VM runs its own single-node K3s with 3 Caddy + Coraza pods. Keepalived moves one shared virtual IP to the standby VM if the active VM fails. Both VMs pull the same config from the controller, so the standby is always ready.

```
                    Shared virtual IP (keepalived)
                     │                      ┆ (moves on failure)
          ┌──────────▼─────────┐  ┌─────────▼──────────┐
          │ VM 1 (active)      │  │ VM 2 (standby)     │
          │ K3s: 3 Caddy pods  │  │ K3s: 3 Caddy pods  │
          └──────────┬─────────┘  └─────────┬──────────┘
                     │  pull config every few seconds
                     ▼                      ▼
                 lb-controller ──► Database (routes, certificates)
```

## Priority order

### Step 0: Foundation

| # | Feature | Status | Notes |
| --- | --- | --- | --- |
| 1 | Pull-based config: every pod fetches its config from the controller | ❌ | New and restarted pods configure themselves; admin port stays inside the pod |
| 2 | Config validation in the controller before saving | ❌ | Bad config still gets an instant error in the UI |
| 3 | Shared certificate storage across all pods and both VMs | ❌ | Stops each pod requesting its own certificate |
| 4 | Per-pod status in the UI (which config each pod runs) | ❌ | e.g. "6/6 pods on revision 42" |
| 5 | High availability: 2 VMs with keepalived and a shared IP | ❌ | Needs the VIP allowed on both VM ports in OpenStack |
| 6 | REST API and web console | ✅ | Grows with every feature |
| 7 | Zero-downtime config changes | ✅ | |

### Step 1: L7 routing

| # | Feature | Status | Notes |
| --- | --- | --- | --- |
| 8 | Host / domain routing | ✅ | |
| 9 | Algorithms: round robin, weighted, least connections, IP hash | ✅ | |
| 10 | Path-based routing | ❌ | |
| 11 | Header, method and query routing | ❌ | |
| 12 | Active and passive health checks | ❌ | |
| 13 | Redirects and URL rewrites | 🟡 | HTTP to HTTPS redirect works; custom redirects and rewrites do not |
| 14 | Fixed custom responses (e.g. maintenance page) | ❌ | |
| 15 | Sticky sessions | ❌ | |
| 16 | Connection draining | ❌ | |
| 17 | Client IP headers (X-Forwarded-For, X-Real-IP) | 🟡 | X-Forwarded-For is sent; X-Real-IP is not |
| 18 | Compression (gzip, zstd) | ❌ | |
| 19 | HTTP/2, HTTP/3, WebSocket and gRPC | 🟡 | HTTP/2 and WebSocket work; HTTP/3 needs UDP 443 open; gRPC needs a backend setting |

### Step 2: TLS and certificates

| # | Feature | Status | Notes |
| --- | --- | --- | --- |
| 20 | TLS termination with SNI (many domains per LB) | 🟡 | Works on :443; no per-listener settings |
| 21 | Automatic certificates (Let's Encrypt) | 🟡 | Works when DNS points at the LB; no status in the UI |
| 22 | Upload your own certificate | ❌ | |
| 23 | TLS policy presets (TLS 1.2 / 1.3, ciphers) | ❌ | |

### Step 3: WAF

| # | Feature | Status | Notes |
| --- | --- | --- | --- |
| 24 | OWASP Core Rule Set protection | ✅ | On by default |
| 25 | Block and detection-only modes | ✅ | |
| 26 | Custom rules | ✅ | Raw SecLang |
| 27 | IP allow and block lists | ❌ | |
| 28 | Rule exclusions to fix false positives | ❌ | |
| 29 | Request body inspection (JSON, forms, uploads) | 🟡 | Coraza defaults are on; no settings exposed |

### Step 4: Logs and monitoring

| # | Feature | Status | Notes |
| --- | --- | --- | --- |
| 30 | Access logs (structured JSON) | ❌ | |
| 31 | Real-time metrics (requests, errors, latency) | ❌ | Only the controller's own metrics exist |
| 32 | Live log streaming (LB and WAF) | ❌ | |
| 33 | WAF security events log | ❌ | |
| 34 | Request storage for analytics | ❌ | |

### Later

| # | Feature | Status |
| --- | --- | --- |
| 35 | Canary and blue-green deployments | ❌ |
| 36 | Failover to a backup target group | ❌ |
| 37 | Rate limiting | ❌ |
| 38 | Certificate dashboard and expiry alerts | ❌ |
| 39 | Mutual TLS (client certificates) | ❌ |
| 40 | Geo blocking by country | ❌ |
| 41 | Rate-based WAF rules | ❌ |
| 42 | AI bot crawl control (GPTBot, ClaudeBot, Googlebot, etc.) | ❌ |
| 43 | Verified bot detection | ❌ |
| 44 | JavaScript challenge / CAPTCHA | ❌ |
| 45 | Security analytics dashboard | ❌ |
| 46 | Alerts (errors, latency, attacks) | ❌ |
| 47 | Traffic shadowing | ❌ |

### Parked until OpenStack API permission

| # | Feature | Status |
| --- | --- | --- |
| 48 | Dedicated LB per tenant (isolated VM) | ❌ |
| 49 | Create and delete LB VMs from the UI | ❌ |

### L4 phase (after the L7 launch)

| # | Feature | Status |
| --- | --- | --- |
| 50 | TCP load balancing | ❌ |
| 51 | UDP load balancing | ❌ |
| 52 | TCP and UDP on the same port | ❌ |
| 53 | TLS passthrough (route by SNI, no decryption) | ❌ |
| 54 | TLS termination for TCP services | ❌ |
| 55 | PROXY protocol v1/v2 | ❌ |
| 56 | L4 algorithms: round robin, least connections, consistent hashing | ❌ |
| 57 | TCP health checks (plus HTTP checks on TCP targets) | ❌ |
| 58 | L4 connection draining | ❌ |
| 59 | Connection metrics and flow logs | ❌ |
