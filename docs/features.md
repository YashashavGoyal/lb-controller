# Host360 Load Balancer: Feature List

Oct 29, 2026 · Updated Nov 5, 2026 · @Yashsshav

The Host360 Load Balancer will offer 61 features: 36 at launch, 15 later and 10 in the L4 phase. AWS and Cloudflare features that need ML scoring, a global edge network or their own platforms are left out for now. How these features are delivered is described in [architecture.md](architecture.md).

## Platform

| Feature | When |
| --- | --- |
| Dedicated LB per tenant (isolated VM) | Launch |
| Access control: only members of an organization can view or change its LBs | Launch |
| Create and delete LBs from the console | Launch |
| Automatic recovery: a failed LB VM is rebooted or replaced and keeps the same IP | Launch |
| Keeps serving traffic when the control plane is down | Launch |
| REST API and web console for all LB and WAF config | Launch |
| Zero-downtime config changes | Launch |
| Config history (every change saved as a numbered revision) | Launch |
| Roll back to an earlier config | Later |
| Edit the LB's firewall rules | Later |

## L7 load balancing

| Feature | When |
| --- | --- |
| Host / domain routing | Launch |
| Path-based routing | Launch |
| Header, method and query routing | Launch |
| Redirects and URL rewrites | Launch |
| Fixed custom responses (e.g. maintenance page) | Launch |
| Algorithms: round robin, weighted, least connections, IP hash | Launch |
| Active and passive health checks | Launch |
| Backend health in the console | Launch |
| Sticky sessions | Launch |
| Connection draining | Launch |
| Client IP headers (X-Forwarded-For, X-Real-IP) | Launch |
| Compression (gzip, zstd) | Launch |
| HTTP/2, HTTP/3, WebSocket and gRPC | Launch |
| Canary and blue-green deployments (weighted target groups) | Later |
| Failover to a backup target group | Later |
| Rate limiting | Later |
| Traffic shadowing | Later |

## TLS and certificates

| Feature | When |
| --- | --- |
| TLS termination with SNI (many domains per LB) | Launch |
| Automatic certificates (Let's Encrypt) | Launch |
| Upload your own certificate | Launch |
| TLS policy presets (TLS 1.2 / 1.3, ciphers) | Launch |
| Certificate dashboard and expiry alerts | Later |
| Mutual TLS (client certificates) | Later |

## WAF

| Feature | When |
| --- | --- |
| OWASP Core Rule Set protection (SQLi, XSS, RCE, etc.) | Launch |
| Block and detection-only modes | Launch |
| Custom rules | Launch |
| IP allow and block lists | Launch |
| Rule exclusions to fix false positives | Launch |
| Request body inspection (JSON, forms, uploads) | Launch |
| Geo blocking by country | Later |
| Rate-based rules | Later |
| AI bot crawl control (GPTBot, ClaudeBot, Googlebot, etc.) | Later |
| Verified bot detection | Later |
| JavaScript challenge / CAPTCHA | Later |

## Logs and monitoring

| Feature | When |
| --- | --- |
| Real-time metrics (requests, errors, latency) | Launch |
| Access logs (structured JSON) | Launch |
| Live log streaming (LB and WAF) | Launch |
| Request storage for analytics | Launch |
| WAF security events log | Launch |
| Security analytics dashboard | Later |
| Alerts (errors, latency, attacks) | Later |

## L4 load balancing

All L4 features ship in the L4 phase, after the L7 launch.

| Feature | When |
| --- | --- |
| TCP load balancing | L4 phase |
| UDP load balancing | L4 phase |
| TCP and UDP on the same port | L4 phase |
| TLS passthrough (route by SNI, no decryption) | L4 phase |
| TLS termination for TCP services | L4 phase |
| PROXY protocol v1/v2 (client IP to backend) | L4 phase |
| Algorithms: round robin, least connections, consistent hashing | L4 phase |
| TCP health checks (plus HTTP checks on TCP targets) | L4 phase |
| Connection draining | L4 phase |
| Connection metrics and flow logs | L4 phase |

Anycast IPs, Direct Server Return and line-rate throughput need a separate kernel-level network tier and are not part of this phase.

## Changes on Nov 5, 2026

- High availability is now automatic recovery. The standby VM with a shared virtual IP (keepalived) is dropped: the control plane reboots or replaces a failed VM and moves its floating IP.
- Added at launch: access control per organization, creating and deleting LBs from the console, serving through control plane outages, config history and backend health in the console.
- Added for later: config rollback and user-editable firewall rules.
