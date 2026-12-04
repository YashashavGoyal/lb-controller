# Target groups and routing rules

Nov 24, 2026. How lb-controller sends requests to backends: two layers, the way AWS ALB does.

```
Route (domain + port :80/:443, WAF policy)
  rule 10: path /api/*            → forward to target group "api"
  rule 20: path /old/*            → redirect 301 to https://new.example.com
  default (no rule matched)       → forward to target group "web"   (or a fixed response, or a redirect)

Target group "api" (HTTP, port 8080, network, algorithm, health check)
  targets: VM api-1 (10.0.0.21), VM api-2 (10.0.0.22)
```

## Layer 1: target groups

A target group is a set of backend servers of one project and region, with these set **once** for all of them:

| Setting | Meaning |
| --- | --- |
| `protocol` | `HTTP` or `HTTPS` to the servers (application load balancer). HTTPS encrypts but does not check the server's certificate, so self-signed ones work (like AWS ALB). TCP and UDP come with network load balancers. |
| `port` | The port on every server. |
| `network_id` | The network the servers are on. VMs are picked from it. It cannot change after create. |
| `algorithm` | `round_robin`, `weighted_round_robin`, `least_conn`, `ip_hash`, `uri_hash`, `random`, `first`. |
| `health_check` | Active check: `GET path` every `interval_seconds`, `timeout_seconds`, healthy after `healthy_threshold` passes, out after `unhealthy_threshold` failures. `path: ""` turns it off. A target that fails `unhealthy_threshold` real requests within 30 s is also left out for 30 s (passive check, always on). |
| `targets` | VMs of the project (`server_id`, resolved to the VM's IP on the group's network) or raw IPs (advanced). `weight` is only used by `weighted_round_robin` (the console only asks for it then). |

Rules:

1. **Shared within a project.** Routes of any load balancer in the same project and region may forward to the same group. A route cannot use another project's group (422).
2. **A change publishes everywhere, all or nothing.** `PUT /target-groups/{id}` locks every load balancer that uses the group, saves the change, then compiles and validates a new config for each of them, in one transaction. If any would be rejected, nothing changes. Each such load balancer's history shows "Target group changed".
3. **In use means it stays.** A group a route forwards to cannot be deleted: 409, naming the routes. The database enforces it too (`ON DELETE RESTRICT`).
4. **Safe targets only (roadmap H1).** Loopback, `0.0.0.0`/`::`, link-local (the metadata service 169.254.169.254) and multicast addresses are refused, as are 10.42.0.0/16 and 10.43.0.0/16 (K3s inside the LB VM). Also for picked VMs.
5. **Network.** Use the load balancer's network, or one a router connects to it. The console warns when a route forwards to a group on another network than its load balancer.
6. **No targets:** requests forwarded there get `503 No targets in this target group`.

## Layer 2: routes, rules and actions

A route keeps its domains, ports and WAF. Where requests go is now:

- `rules`: optional, each with a unique `priority` (1 to 50000, lower first), `conditions`, and an `action`. The first rule that matches wins.
- `default_action`: required. What a request no rule matches gets.

A rule's **conditions** are a list: add only the ones you need. A request must meet every condition (AND); within one condition, any of its `values` will do (OR).

```json
"conditions": [
  { "type": "path",   "values": ["/api/*", "/v2/*"] },
  { "type": "header", "name": "X-Env", "values": ["beta"] }
]
```

| `type` | `name` | `values` |
| --- | --- | --- |
| `path` | — | Exact (`/login`) or with `*` as the only wildcard (`/api/*`, `*.png`). `/api/*` also matches `/api`. No regex: `^`, `\`, `?` and `.*` are refused; `(`, `)`, `$` and `\|` match literally. Case-insensitive. |
| `method` | — | `GET`, `POST`, … |
| `header` | Header name (case-insensitive) | Accepted values (`*` wildcards allowed) |
| `query` | Parameter name (case-sensitive) | Accepted values |

Limits: at least 1 condition and at most **10 values per rule in total**. `path` and `method` may appear once, `header` and `query` once per name (put more values in the same condition instead); `X-Env` and `x-env` are the same header, so both is refused: `Duplicate header 'x-env' (case-insensitive)`. Empty values are refused. Each value is one item: a comma inside a value (`text/html,application/json`) is part of it, never a separator.

Create, update and get answer with `warnings` (the console shows them on the route's page and in its editor) when an earlier rule that matches on path only takes everything a path of a later rule can match, for example rule 10 `/api/*` before rule 20 `/api`, `/api/users` or `/api/v2/*` (`/api/*` also matches `/api`). The rules are kept as given.

An **action** is one of:

| `type` | Settings |
| --- | --- |
| `forward` | `target_group_id` |
| `redirect` | `redirect.url` (absolute http/https), `status_code` 301/302/303/307/308 (default 302), `keep_path` (append the request's path and query) |
| `fixed_response` | `fixed_response.status_code` (200 to 599), `content_type`, `body` (up to 4 KB) |

`{` and `}` are refused in URLs, bodies, header and query values and paths: Caddy would read them as placeholders (`{env.…}`) and could leak the pod's environment.

Also with this change:

- **Ports (H3):** a route may only add `:80` and `:443`, the ports the VM serves. A route saved earlier with another port keeps it. `:0080` counts as `:80` (H6).
- **Shadowed domains (H5):** the order stays as created, but create and update answer with `warnings` when a wildcard of an earlier route takes a domain's traffic (for example `*.example.com` created before `api.example.com`).
- **Unknown hosts on :80 (H7):** when any route uses `:443`, port 80 always exists and answers unknown hosts with the 404, instead of redirecting them to HTTPS.
- **Client IP (#30):** requests to targets carry `X-Real-IP` (and `X-Forwarded-For`, as before).

## Rollback and history

A load balancer's history is its own config: routes, rules and which WAF policy each route uses. Target groups and WAF policies are shared, live resources (like security groups): rolling a load balancer back (roadmap #48) will restore its routes and rules, never a group's or policy's content, so other load balancers using them are not affected.

## Data

| Table | Holds |
| --- | --- |
| `target_groups` | One row per group: project, region, name (unique per project and region), protocol, port, network, algorithm, health check. |
| `targets` | The group's targets in order: `server_id` ('' for a raw IP), `ip`, `weight`. |
| `caddy_routes` | Plus `default_action`, `default_target_group_id` (forward only), `default_action_config` (redirect or fixed response settings, JSON). |
| `route_rules` | One row per rule: `priority` (unique per route), `match` (JSON: the conditions list, checked by the API), `action`, `target_group_id` (forward only), `action_config` (JSON). |

Migration 000009 turned every old upstream pool into a target group named `<lb>-<route>` (numbered if two would clash) with the pool's targets, algorithm and health check; each route forwards to it by default. The old `upstream_pools` and `upstream_targets` tables are dropped. The down migration rebuilds one pool per route from its default target group (rules are lost).

## API

| Call | Notes |
| --- | --- |
| `GET /api/v1/target-groups` | The project's groups, each with `targets` and `used_by` |
| `POST /api/v1/target-groups` | Create. 409 if the name is taken in the project |
| `GET /api/v1/target-groups/{tg_id}` | One group |
| `PUT /api/v1/target-groups/{tg_id}` | Replace settings and targets; publishes to every load balancer using it, all or nothing |
| `DELETE /api/v1/target-groups/{tg_id}` | 409 while a route uses it |
| `GET /api/v1/servers?network_id=…` | The project's VMs on a network with their IPs, for picking targets (LB VMs left out) |
| `POST/PUT/PATCH /api/v1/lbs/{lb_id}/routes…` | Now take `default_action` and `rules` instead of `selection_policy` and `targets` |
