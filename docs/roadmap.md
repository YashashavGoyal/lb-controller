# Host360 Load Balancer: Feature Roadmap

Oct 29, 2026 · Updated Nov 5, 2026 · Built to the design in [architecture.md](architecture.md). Prototype first, then the OpenStack integration, then the rest of the launch features.

Status: ✅ Done · 🟡 Partly done · ❌ Not started

## Target deployment

![Host360 Load Balancer architecture](architecture.svg)

One LB VM per tenant: Rocky 10 with K3s and 2 Caddy + Coraza pods. The pods pull their config from `lb-controller`, which runs on a Kubernetes cluster of 3 VMs. If an LB VM fails, the control plane reboots it, or replaces it and moves the floating IP to the new VM. There is no standby VM and no keepalived.

## Priority order

### Already done

| # | Feature | Status | Notes |
| --- | --- | --- | --- |
| 1 | Pull-based config: every pod fetches its config from the controller | ✅ | Admin port stays on localhost |
| 2 | Config validation in the controller before saving | ✅ | Same Caddy + Coraza code as the pods |
| 3 | Config history (numbered revisions) | ✅ | |
| 4 | Per-pod status (which revision each pod runs) | ✅ | `GET /api/v1/dataplane/pods` and the console |
| 5 | Keeps serving when the control plane is down | ✅ | Pods start from their last good config |
| 6 | REST API and web console | ✅ | Grows with every feature |
| 7 | Zero-downtime config changes | ✅ | |

### Step 0: Prototype (Nov 6, 2026)

| # | Feature | Status | Notes |
| --- | --- | --- | --- |
| 8 | Management cluster: K3s on 3 VMs with `lb-controller`, Postgres and ClickHouse | ❌ | |
| 9 | LB VM with 2 Caddy + Coraza pods | 🟡 | `setup.sh` installs K3s and 2 pods; becomes the golden image in #16 |
| 10 | Multi-tenancy: each project sees and changes only its own LBs | ✅ | `project_id` and `region_id` query parameters (like the platform's cloud APIs); `lbs` table; routes, revisions and pods belong to an `lb_id` |
| 11 | Signed ticket per VM for config polls | 🟡 | Today every pod shares one `DATAPLANE_TOKEN` |
| 12 | Active health checks on backends | ✅ | Per target group: path, interval, timeout, healthy and unhealthy thresholds, compiled into Caddy ([target-groups.md](target-groups.md)) |
| 13 | Backend health in the console | ❌ | Pods report it on each poll; needs #12 |
| 14 | Vector on the LB VM ships logs to ClickHouse, with a log view in the console | ❌ | |
| 15 | Watchdog detects a down LB VM | ❌ | Polls stop and `/healthz` on the floating IP fails |

### Step 1: OpenStack integration

| # | Feature | Status | Notes |
| --- | --- | --- | --- |
| 16 | Golden VM image (Rocky 10, K3s, Caddy + Coraza, Vector) | ❌ | Replaces `setup.sh` |
| 17 | Create and delete LBs from the console | 🟡 | In the user's project: port (with the user's chosen security groups, or a new group of its own) on a network routed to the public network, VM booted from a volume (lb-node image or volume snapshot), floating IP; background worker with leases. Tested on the real cloud (create, traffic, WAF, delete during boot, cleanup). Still to do: `lb-system` group, cloud-init ticket (#11), an lb-node Glance image other projects can boot (a volume snapshot only works in its own project) |
| 18 | Automatic recovery: reboot, else replace the VM and move the floating IP | ❌ | Needs #15 |
| 19 | Shared certificate storage in the database | ❌ | Both pods and replacement VMs use the same certificates |
| 20 | Production database | ❌ | Neon is for testing only |

### Step 2: L7 routing

| # | Feature | Status | Notes |
| --- | --- | --- | --- |
| 21 | Host / domain routing | ✅ | |
| 22 | Algorithms: round robin, weighted, least connections, IP hash | ✅ | |
| 23 | Path-based routing | ✅ | Route rules by priority, forwarding to target groups ([target-groups.md](target-groups.md)). Exact paths or `*` wildcards (no regex); `/api/*` also matches `/api`; a warning when an earlier rule takes a later rule's path |
| 24 | Header, method and query routing | ✅ | Same rules, as a list of conditions: all must match (AND), any value of one condition will do (OR); at most 10 values per rule |
| 25 | Passive health checks | ✅ | Always on: a target failing the unhealthy threshold of requests within 30 s is left out for 30 s |
| 26 | Redirects and URL rewrites | 🟡 | HTTP to HTTPS and rule redirects (301/302/303/307/308, keep path) work; rewrites do not |
| 27 | Fixed custom responses (e.g. maintenance page) | ✅ | Rule or default action `fixed_response` |
| 28 | Sticky sessions | ❌ | |
| 29 | Connection draining | ❌ | Also used when pods restart or a VM is replaced |
| 30 | Client IP headers (X-Forwarded-For, X-Real-IP) | ✅ | Both sent to targets |
| 31 | Compression (gzip, zstd) | ❌ | |
| 32 | HTTP/2, HTTP/3, WebSocket and gRPC | 🟡 | HTTP/2 and WebSocket work; HTTP/3 needs UDP 443 in the LB's security group (the LB's own group has it); gRPC needs a backend setting |

### Step 3: TLS and certificates

| # | Feature | Status | Notes |
| --- | --- | --- | --- |
| 33 | TLS termination with SNI (many domains per LB) | 🟡 | Works on :443; no per-listener settings |
| 34 | Automatic certificates (Let's Encrypt) | 🟡 | Works when DNS points at the LB; needs #19 to share certificates |
| 35 | Upload your own certificate | ❌ | Needs #19 |
| 36 | TLS policy presets (TLS 1.2 / 1.3, ciphers) | ❌ | |

### Step 4: WAF

WAF settings are WAF policies, shared in the project like target groups; a route uses one or none ([waf-policies.md](waf-policies.md)).

| # | Feature | Status | Notes |
| --- | --- | --- | --- |
| 37 | OWASP Core Rule Set protection | ✅ | On by default in a policy. Allowed methods are ticked per policy (default GET, HEAD, POST, OPTIONS; PUT, PATCH, DELETE can be added) through CRS setting 900200. Protection level Relaxed / Standard / Strict / Very strict (CRS paranoia level and anomaly threshold, 900000/900110), with a preview of the next level in logs (900001); see [WAF protection levels](waf-protection-levels.md) |
| 38 | Block and detection-only modes | ✅ | Per policy: block, detect or off |
| 39 | Custom rules | ✅ | Rule builder per policy, with 11 templates (block a path, allow a path only from some IPs, require an API key header, block attack tools, ...): conditions on path, host, method, query string, User-Agent, header, cookie, argument or client IP, joined by AND; block (403/401/404/429), allow (skip the WAF) or log; run in order before the Core Rule Set. Raw SecLang in Advanced |
| 40 | IP allow and block lists | ✅ | Per policy: block, allowed (only these get in) and trusted (skip the WAF) lists of IPv4/IPv6 addresses and ranges with notes. Refusals and trusted requests are logged |
| 41 | Rule exclusions to fix false positives | ✅ | Per policy: one rule for one field, one rule, one field for every rule, or the whole WAF on a path; with a Core Rule Set rule picker |
| 42 | Request body inspection (JSON, forms, uploads) | 🟡 | Coraza defaults are on; no settings exposed |

### Step 5: Logs and monitoring

| # | Feature | Status | Notes |
| --- | --- | --- | --- |
| 43 | Access logs (structured JSON) | ❌ | Builds on #14 |
| 44 | Real-time metrics (requests, errors, latency) | ❌ | Vector reads Caddy metrics into ClickHouse |
| 45 | Live log streaming (LB and WAF) | ❌ | Design decided when this is built |
| 46 | WAF security events log | ❌ | |
| 47 | Request storage for analytics | ❌ | ClickHouse |

### Hardening (after the features work)

Found in code review on Nov 12, 2026. Parked so the features come first; each has an agreed fix.

| # | Item | Status | Agreed fix |
| --- | --- | --- | --- |
| H1 | Backend targets can point at sensitive addresses (pod admin API, cloud metadata, K3s networks) | ✅ | Reject loopback, link-local, `0.0.0.0`/`::` and `10.42/10.43` targets; IP targets only until hostnames have a safe check |
| H2 | Caddy admin API on TCP `localhost:2019` | ❌ | Move it to a Unix socket in the pod. Change `lb-node.sh` (bootstrap, liveness check `test -S`, socket volume) **before** the controller, then re-run `lb-node.sh configure` on existing VMs |
| H3 | Routes on ports other than 80/443 publish but get no traffic: the VM's K3s Service exposes only 80 and 443 | ✅ | Allow only `:80` and `:443` on create/update (saved routes untouched). Later: expose other ports on the VM |
| H4 | Port `:2019` is not reserved | ✅ for now | Not reachable while H3 limits ports to 80/443. Re-check when other ports return (H2 also removes it) |
| H5 | A wildcard domain (`*.customer.com`) created before an exact one (`api.customer.com`) on the same port takes its traffic | ✅ | Keep the order as created, but warn in the API response when a domain is shadowed |
| H6 | Ports like `:0080` and `:80` count as different | ✅ | Store ports in canonical form (`:80`) |
| H7 | Unknown hosts on `:80` get redirected to HTTPS (then a TLS error) when no route uses `:80` | ✅ | Always create the `:80` server with the 404 when any route uses `:443` |
| H8 | Requests that crash (panic) get no request log line | ❌ | Log the request even when it panics, with status 500 and the request ID |

### Later

| # | Feature | Status |
| --- | --- | --- |
| 48 | Roll back to an earlier config | ❌ |
| 49 | Edit the LB's firewall rules | ✅ | Groups chosen at create, else a default group `lb-<name>` is made; rules added and deleted on the console's Security groups page, groups attached and detached on the LB's Security tab (and through the API). On delete the tenant ticks which of the LB's groups to delete too (none by default; a group something else uses can't be deleted). See [security-groups.md](security-groups.md) |
| 50 | Canary and blue-green deployments | ❌ |
| 51 | Failover to a backup target group | ❌ |
| 52 | Rate limiting | ❌ |
| 53 | Certificate dashboard and expiry alerts | ❌ |
| 54 | Mutual TLS (client certificates) | ❌ |
| 55 | Geo blocking by country | ❌ |
| 56 | Rate-based WAF rules | ❌ |
| 57 | AI bot crawl control (GPTBot, ClaudeBot, Googlebot, etc.) | ❌ |
| 58 | Verified bot detection | ❌ |
| 59 | JavaScript challenge / CAPTCHA | ❌ |
| 60 | Security analytics dashboard | ❌ |
| 61 | Alerts (errors, latency, attacks) | ❌ |
| 62 | Traffic shadowing | ❌ |
| 63 | Upgrade every LB VM in waves (canary, 10%, all) | ❌ |
| 64 | Ticket expiry with automatic renewal | ❌ |

### L4 phase (after the L7 launch)

| # | Feature | Status |
| --- | --- | --- |
| 65 | TCP load balancing | ❌ |
| 66 | UDP load balancing | ❌ |
| 67 | TCP and UDP on the same port | ❌ |
| 68 | TLS passthrough (route by SNI, no decryption) | ❌ |
| 69 | TLS termination for TCP services | ❌ |
| 70 | PROXY protocol v1/v2 | ❌ |
| 71 | L4 algorithms: round robin, least connections, consistent hashing | ❌ |
| 72 | TCP health checks (plus HTTP checks on TCP targets) | ❌ |
| 73 | L4 connection draining | ❌ |
| 74 | Connection metrics and flow logs | ❌ |
