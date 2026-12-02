# WAF policies

A WAF policy is a set of Coraza WAF settings, shared by the routes of every load balancer in a
project and region, like a target group.

```
WAF policy (project + region)          Route (on a load balancer)
  mode: block | detect | off    <----    waf_policy_id   (none = no WAF)
  managed rules (OWASP CRS)
  custom rules (SecLang)
```

- A route uses **at most one** policy. A route without one has no WAF. One policy per route keeps
  what runs obvious: no merging of modes, no Core Rule Set loaded twice, no rule IDs clashing
  between policies. Sharing rules between policies will come as rule templates.
- Changing a policy publishes a new config to every load balancer that uses it, in one
  transaction: if any config would not load, nothing changes (the same as target groups).
- A policy that a route uses cannot be deleted (409, with the routes in `details.used_by`).
- A route can only use a policy of its load balancer's project and region.

## Settings

| Section | Setting | Notes |
| --- | --- | --- |
| Name | `name`, `description` | Name is unique in the project and region |
| Mode | `mode` | `block` (403), `detect` (log only) or `off`: paused, no rules run for routes using it and the settings are kept. A policy is created in `block` or `detect`; `off` is only for pausing one (PUT) |
| Managed rules | `managed_rules.enabled` | OWASP Core Rule Set, on by default |
| | `managed_rules.allowed_methods` | Methods the Core Rule Set lets through (rule 911100). Default `GET HEAD POST OPTIONS`; `PUT PATCH DELETE` can be added. TRACE and CONNECT are never allowed. Set with CRS setting 900200, before the CRS rules |
| IP lists | `ip_lists.block` | Always refused (403). Wins over the other lists |
| | `ip_lists.allow` | When not empty, only these IPs (and trusted ones) get in; the WAF still checks them |
| | `ip_lists.trusted` | Always let in, and skip every WAF rule |
| | `ip_lists.log_trusted` | Log each request from a trusted IP. Default `true` |
| Advanced | `custom_directives` | Raw SecLang, after the managed rules |

Coming next, each as its own section: rule-set strictness (paranoia level, anomaly threshold),
rule exclusions for false positives, and a rule builder with templates that compile to SecLang
(see [roadmap](roadmap.md) step 4).

## Pausing a policy (mode off)

`off` is the emergency switch: when a policy blocks real users, one change pauses it on every
route that uses it, and turning it back on restores everything. It is not offered when creating a
policy (`POST` with `mode: off` gets 422): a new policy that does nothing has no purpose.

In the console the mode is called **Paused (off)**. While a policy is paused, its IP lists,
managed rules and custom rules stay visible but read-only, with a note and a "paused" tag in the
side list: they are kept, not used. Choosing Block or Detect makes them editable again.

## IP lists

Each list holds up to 1000 entries: an IPv4 or IPv6 address or CIDR range, with an optional note
(up to 128 characters) saying who it is.

```json
"ip_lists": {
  "block":   [{ "ip": "203.0.113.7", "note": "scraper" }],
  "allow":   [{ "ip": "198.51.100.10", "note": "office" }, { "ip": "198.51.100.11" }],
  "trusted": [{ "ip": "198.51.100.20", "note": "security team scanner" }],
  "log_trusted": true
}
```

They are checked before every other rule, in this order:

| Order | List | What happens | Logged |
| --- | --- | --- | --- |
| 1 | Block | 403. Wins over the other lists, so `allow 10.0.0.0/8` with `block 10.0.0.5` lets the range in except that address | Always: `IP on the block list` |
| 2 | Trusted | Gets in and skips the remaining rules (Core Rule Set and custom rules). A trusted IP needs no allow entry | `Trusted IP, WAF rules skipped`, unless `log_trusted` is false |
| 3 | Allow (when not empty) | Any IP not on it gets 403. IPs on it go on to the WAF rules, which can still refuse them | Refusals always: `IP not on the allow list` |

With every list empty, everyone gets in and is checked by the WAF. Like every WAF rule the lists
follow the policy's mode: in `detect` the refusals are only logged, and in `off` nothing runs. The
client IP is the address that connects to the load balancer. The log lines go to the data-plane
pod's Caddy log; the console does not show them yet (that needs the VM agent to send logs back).

Entries are stored in their canonical form (`2001:DB8::/32` becomes `2001:db8::/32`), and an
entry repeated on its own list is dropped. Refused: hostnames, IPv6 zones (`fe80::1%eth0`), a
range with bits set after the prefix (`10.0.0.5/8`: the error suggests `10.0.0.0/8`), a range
covering every address (`0.0.0.0/0`, `::/0`), and the same IP on two lists.

They compile to SecLang rules with IDs 1000001 to 1000003. IDs 1000000 to 1000999 are reserved
for the console's own rules, so custom rules may not use them. `internal/caddy/waf_traffic_test.go`
sends requests through the compiled rules in the data plane's Coraza and Core Rule Set versions,
and checks what is logged.

### In the console

- A box per list with a row per entry (IP and note), **Add IP**, **Add my IP** (allowed and
  trusted lists) and **Paste a list** (one or more per line; text after `#` becomes the note).
- Entries are checked as you type: not an IP, bits after the prefix, the same IP on two lists,
  and a warning for a trusted range wider than /24 (IPv4) or /48 (IPv6).
- A line under the lists says who gets in, for example
  `1 blocked · only 5 allowed + 1 trusted get in · everyone else is refused`.
- A warning when your own IP would be shut out (blocked, or missing from a filled allow list and
  the trusted list). Your IP comes from `GET /api/v1/waf-policies/client-ip`: the first
  `X-Forwarded-For` hop, else the connection's address. It is a hint only and never grants access.

## Checks before saving

1. **Directives that touch the load balancer VM are refused**: `Include`, `SecRemoteRules`,
   `SecDataDir`, `SecTmpDir`, `SecUploadDir`, `SecUploadKeepFiles`, `SecGeoLookupDb`, the audit
   and debug log directives, and the operators that read files (`@pmFromFile`,
   `@ipMatchFromFile`, `@pmf`). `SecRuleEngine` is refused too: the mode sets it.
2. **The rules are loaded** in the same Caddy and Coraza versions as the data plane, even when no
   route uses the policy yet, so a policy that saves always loads.

## Database

Migration `000011` drops the old one-row-per-route `waf_policies` table (its rows are not
converted), creates `waf_policies` per project and region, and adds `caddy_routes.waf_policy_id`
(`ON DELETE RESTRICT`). Migration `000012` adds `ip_block`, `ip_allow` and `ip_trusted` (JSONB
arrays of `{ip, note}`) and `ip_log_trusted` to `waf_policies`.

## Console

- **WAF policies** in the sidebar: list, detail, and a form in sections (Name, Mode, IP lists, Managed
  rules, Advanced). Creating is step by step with a review at the end; editing opens any section
  from the side list. The form is `ui/sectionform.js`, shared with other forms.
- A route picks its policy in the route form's Security section and on the load balancer's
  Security tab. The route form uses the same sections form: Name, Where traffic arrives, Where
  requests go (rules and default action), Security; the route page's "Change" links open one
  section.
