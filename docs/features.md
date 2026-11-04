# Host360 Load Balancer: Feature List

Oct 29, 2026 · @Yashsshav

The Host360 Load Balancer will offer 54 features: 31 at launch, 13 later and 10 in the L4 phase. AWS and Cloudflare features that need ML scoring, a global edge network or their own platforms are left out for now.

## Platform

| Feature | When |
| --- | --- |
| Dedicated LB per tenant (isolated VM) | Launch |
| High availability (standby VM with shared virtual IP) | Launch |
| REST API and web console for all LB and WAF config | Launch |
| Zero-downtime config changes | Launch |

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
