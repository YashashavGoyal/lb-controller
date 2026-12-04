# WAF policies

A WAF policy is a set of Coraza WAF settings, shared by the routes of every load balancer in a
project and region, like a target group.

```
WAF policy (project + region)               Route (on a load balancer)
  mode: block | detect | off         <----    waf_policy_id   (none = no WAF)
  IP lists (block, allow, trusted)
  custom rules (built from conditions)
  managed rules (OWASP CRS, protection level, allowed methods)
  exclusions (fix false positives)
  advanced (raw SecLang)
```

A request is checked in that order: IP lists, custom rules, the Core Rule Set (with its
exclusions), then the SecLang rules. The console's form lists its sections the same way.

- A route uses **at most one** policy. A route without one has no WAF. One policy per route keeps
  what runs obvious: no merging of modes, no Core Rule Set loaded twice, no rule IDs clashing
  between policies. Templates (in the console) give each policy a quick start for common
  rules, but they are copied in, not shared.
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
| | `managed_rules.protection` | How strict the Core Rule Set is: `relaxed`, `standard` (default), `strict` or `very_strict`. See [WAF protection levels](waf-protection-levels.md) |
| | `managed_rules.protection_preview` | Also run the next level's rules, logging only. Default `false` |
| IP lists | `ip_lists.block` | Always refused (403). Wins over the other lists |
| | `ip_lists.allow` | When not empty, only these IPs (and trusted ones) get in; the WAF still checks them |
| | `ip_lists.trusted` | Always let in, and skip every WAF rule |
| | `ip_lists.log_trusted` | Log each request from a trusted IP. Default `true` |
| Exclusions | `exclusions` | Parts of the WAF turned off to fix false positives: one rule for one field, one rule, one field for every rule, or the whole WAF on a path. See [Exclusions](#exclusions) |
| Custom rules | `custom_rules` | Rules built from conditions (field, operator, values) that block, allow or log, run in order before the managed rules. See [Custom rules](#custom-rules) |
| Advanced | `custom_directives` | Raw SecLang, after the managed rules |

This is every WAF step planned; see [roadmap](roadmap.md) for what may come later.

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

They compile to SecLang rules with IDs 1000001 to 1000003. IDs 1000000 to 1099999 are reserved
for the console's own rules (IP lists, exclusions, custom rules), so SecLang rules in Advanced
may not use them. `internal/caddy/waf_traffic_test.go`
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

## Exclusions

When the Core Rule Set blocks normal requests (a false positive), an exclusion turns off only the
part that misfires, where it misfires, and keeps everything else checked. Up to 200 per policy.

| `kind` | What is turned off | Needs | Use for |
| --- | --- | --- | --- |
| `rule_field` | One rule stops checking one field | `rule_id`, `field` | Most false positives: the most precise fix, try it first |
| `rule` | One rule is skipped | `rule_id` | A rule that misfires on many fields of a page |
| `field` | No Core Rule Set rule checks one field | `field` | Random data: passwords, tokens |
| `waf` | No WAF rule runs (Core Rule Set and custom rules) | `path` | Health checks, webhooks you trust |

```json
"exclusions": [
  {"kind": "rule_field", "path": "/blog/post", "rule_id": 942100, "field_type": "arg", "field": "content", "note": "users post code"},
  {"kind": "field", "field_type": "arg", "field": "password"},
  {"kind": "waf", "path": "/health"}
]
```

- **`path`** is optional (empty is every path) except for `waf`, where it is required and may not
  cover every path (`/*`): pausing the policy does that. Paths work like route rules: `*` is the
  only wildcard, `/api/*` also covers `/api`, no regex, case does not matter. A request whose
  decoded path has a `.` or `..` segment, `//` or `\` never matches an exclusion, so
  `/hooks/../admin` is checked as usual.
- **`rule_id`** must be a Core Rule Set detection rule (files 911 to 944 and 950 to 956), not the
  blocking evaluation (949110), setup or correlation rules, nor the console's own rules.
  `GET /api/v1/waf-policies/crs-rules` lists them with their message, category and paranoia level.
- **`field_type`** is `arg` (query string or form field; a JSON body's field is `json.content`,
  nested `json.post.content`), `header` or `cookie`. Default `arg`. **`field`** is its name:
  letters, digits and `_ . - [ ]`, up to 128. Case does not matter.
- **IP lists still apply** on an excluded path: a blocked IP stays blocked.
- **The Core Rule Set off**: `rule_field`, `rule` and `field` exclusions are kept but not compiled
  (they name Core Rule Set rules); `waf` ones still apply to custom rules.
- A repeated exclusion is dropped, keeping the first. Exclusions are not logged (they are not
  refusals); the rules they leave on still log as usual.

Each exclusion compiles to a rule that changes what later rules do for the request (`ctl`), after
the IP lists and before the Core Rule Set, with ids from 1000100:

```
SecRule REQUEST_FILENAME "@rx ^/blog/post$" "id:1000100,phase:1,pass,nolog,t:none,t:urlDecodeUni,t:lowercase,chain"
    SecRule REQUEST_FILENAME "!@rx (?:^|/)\.\.?(?:/|$)|//|\\" "t:none,t:urlDecodeUni,ctl:ruleRemoveTargetById=942100;ARGS:content"
SecAction "id:1000101,phase:1,pass,nolog,ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS:password"
```

`ruleRemoveById` (kind `rule`) and `ruleEngine=Off` (kind `waf`) are used the same way. Coraza's
`t:normalizePath` is not used: it cleans paths with the operating system's separator.
`internal/caddy/waf_exclusions_test.go` sends requests through the compiled rules to check each
kind, other fields and paths, case, dot segments and the block list.

### In the console

- An **Exclusions** section after Managed rules, with a numbered box per exclusion (the same style as a custom rule):
  **What to skip** shows only the inputs that kind needs (path, rule, field).
- The rule box suggests every Core Rule Set rule with its category and message.
- Each box says what it does in a sentence, for example *On /blog/post, rule 942100 (SQL
  injection: …) does not check argument content*, or what is wrong while you type.
- With the Core Rule Set unticked, the boxes that need it are greyed with a note.
- The detail page lists the sentences; the policy list counts the exclusions.

## Custom rules

Rules built from conditions instead of SecLang. When a request meets **every** condition (AND),
the rule's action runs. Within one condition any of its values will do (OR). Up to 100 rules,
10 conditions per rule and 50 values per condition.

```json
"custom_rules": [
  {"name": "office admin", "action": "allow", "conditions": [
    {"field": "path", "operator": "starts_with", "values": ["/admin"]},
    {"field": "client_ip", "operator": "in", "values": ["198.51.100.0/24"]}]},
  {"name": "hide admin", "action": "block", "status": 404, "conditions": [
    {"field": "path", "operator": "starts_with", "values": ["/admin"]}]},
  {"name": "api key required", "action": "block", "status": 401, "note": "partners only", "conditions": [
    {"field": "path", "operator": "starts_with", "values": ["/api"]},
    {"field": "header", "name": "X-Api-Key", "operator": "not_exists"}]}
]
```

| `field` | What it is | Operators |
| --- | --- | --- |
| `path` | URL path, without the query string (URL-decoded) | text |
| `host` | Host header; a port is ignored | text |
| `query_string` | The whole query string (URL-decoded) | text |
| `user_agent` | User-Agent header | text |
| `header`, `cookie`, `arg` | One header, cookie or argument by `name`. An argument is a query or form field; a JSON body's field is `json.name` | text, `exists`, `not_exists` |
| `method` | GET, POST, ... | `equals`, `not_equals` |
| `client_ip` | The client's address; values are addresses and CIDR ranges | `in`, `not_in` |

Text operators: `equals`, `contains`, `starts_with`, `ends_with` and their `not_` forms.

- **Text is compared without regard to case**, and values are plain text: `.`, `*`, `|` and `( )`
  match themselves. No regex (Advanced has SecLang for that). Values may not hold quotes,
  backslashes, line breaks or `%{`.
- **A missing header, cookie or argument** matches `not_exists` and every `not_` operator (it does
  not equal the value), and nothing else.
- **Actions**: `block` answers with `status` (403 by default, or 401, 404, 429); `allow` lets the
  request through with no later WAF rule run, the Core Rule Set included; `log` logs it and the
  next rules still check it. Every action is logged with the rule's name
  (`Custom rule: hide admin`). In detect mode a block only logs.
- **Order**: rules run top to bottom, after the IP lists and exclusions and before the Core Rule
  Set. The block list therefore always wins, and an allow rule skips the Core Rule Set. They run
  with the Core Rule Set off too.
- `enabled: false` keeps a rule without running it. Names are unique in the policy (letters,
  digits, spaces and `_ . : / -`, up to 64).

Each rule compiles to one chain, with ids from 1001000 (20 per rule):

```
SecRule REQUEST_FILENAME "@rx ^(?:/admin)" "id:1001000,phase:1,t:none,t:urlDecodeUni,t:lowercase,pass,log,msg:'Custom rule: office admin (allowed, WAF rules skipped)',chain"
    SecRule REMOTE_ADDR "@ipMatch 198.51.100.0/24" "t:none,ctl:ruleEngine=Off"
```

- The action and message go on the first link; `ctl` goes on the last, because Coraza runs a
  link's `ctl` as soon as that link matches, even when a later condition does not.
- A rule with an `arg` condition runs in phase 2, where body arguments are read.
- A `not_` condition on a header, cookie or argument gets a rule before the chain that sets a
  flag when the field matches; the chain checks the flag is not set (a negated operator never
  matches a missing field in SecLang).

`internal/caddy/waf_customrules_test.go` sends requests through the compiled rules for every
field and operator, AND and order, every action and status, detect mode and the block list.

### In the console

- A **Custom rules** section between Exclusions and Advanced: a card per rule with its name,
  Enabled, ↑ ↓ to reorder, conditions joined by AND (field, name, operator, values joined by
  OR, Enter adds a value), Then (Block with a status, Allow, Log only) and a note.
- Each card says what it does, for example *If path starts with /api and header X-Api-Key does
  not exist → Block (401)*, or what is wrong while you type.
- The detail page lists the rules in order; the policy list counts them.

### Templates

Ready-made rules for common needs, in the console only (`TEMPLATES` in `ui/customrules.js`).
Picking one adds a normal rule card, pre-filled, with the cursor on the first blank to fill in;
the result is an ordinary custom rule and nothing records which template it came from. While a
policy has no custom rules the section opens on the templates, with "Start from a blank rule"
below; once it has some, "From a template" next to "Add rule" opens them.

| Template | Rule it adds |
| --- | --- |
| Block a path | path starts with _(blank)_ → block 403 |
| Allow a path only from some IPs | path starts with `/admin` and client IP not in _(blank)_ → block 403 |
| Require an API key header | path starts with `/api` and header `X-Api-Key` does not exist → block 401 |
| Block attack tools | User-Agent contains sqlmap, nikto, nmap, masscan, zgrab, nuclei, wpscan, dirbuster, gobuster, ffuf, acunetix, nessus, havij, w3af, netsparker, jaeles → block 403 |
| Block scripts and HTTP tools | User-Agent contains `curl/`, `wget/`, python-requests, python-urllib, go-http-client, libwww-perl, scrapy, httpclient, okhttp, aiohttp → block 403 |
| Block requests without a User-Agent | header `User-Agent` does not exist → block 403 |
| Allow only some methods on a path | path starts with `/api` and method is not GET or POST → block 403 |
| Hide a path (404) | path starts with _(blank)_ → block 404 |
| Block sensitive files | path contains `/.git`, `/.env`, `/.svn`, `/.hg`, `/.htaccess`, `/.htpasswd`, `/.ds_store`, `.sql`, `.bak`, `/backup`, `/wp-config.php` → block 404 |
| Let a webhook through | path starts with `/hooks/` and client IP in _(blank)_ → allow |
| Watch a path (log only) | path starts with _(blank)_ → log |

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
arrays of `{ip, note}`) and `ip_log_trusted` to `waf_policies`. Migration `000013` adds
`exclusions` (a JSONB array, checked by the controller). Migration `000014` adds `custom_rules`
(a JSONB array, checked by the controller). Migration `000015` adds `crs_protection` (text,
default `standard`, checked by the controller) and `crs_protection_preview` (boolean).

## Console

- **WAF policies** in the sidebar: list, detail, and a form in sections (Name, Mode, IP lists, Custom
  rules, Managed rules, Exclusions, Advanced: the order a request is checked in,
  with Exclusions next to the Core Rule Set they tune). Creating is step by step with a review at the end; editing opens any section
  from the side list. The form is `ui/sectionform.js`, shared with other forms.
- A route picks its policy in the route form's Security section and on the load balancer's
  Security tab. The route form uses the same sections form: Name, Where traffic arrives, Where
  requests go (rules and default action), Security; the route page's "Change" links open one
  section.
