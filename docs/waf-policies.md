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
| Mode | `mode` | `block` (403), `detect` (log only) or `off` (no rules run for routes using it) |
| Managed rules | `managed_rules.enabled` | OWASP Core Rule Set, on by default |
| | `managed_rules.allowed_methods` | Methods the Core Rule Set lets through (rule 911100). Default `GET HEAD POST OPTIONS`; `PUT PATCH DELETE` can be added. TRACE and CONNECT are never allowed. Set with CRS setting 900200, before the CRS rules |
| Advanced | `custom_directives` | Raw SecLang, after the managed rules |

Coming next, each as its own section: IP allow and block lists, rule-set strictness (paranoia
level, anomaly threshold), rule exclusions for false positives, and a rule builder with
templates that compile to SecLang (see [roadmap](roadmap.md) step 4).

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
(`ON DELETE RESTRICT`).

## Console

- **WAF policies** in the sidebar: list, detail, and a form in sections (Name, Mode, Managed
  rules, Advanced). Creating is step by step with a review at the end; editing opens any section
  from the side list. The form is `ui/sectionform.js`, shared with other forms.
- A route picks its policy in the route form's Security section and on the load balancer's
  Security tab. The route form uses the same sections form: Name, Where traffic arrives, Where
  requests go (rules and default action), Security; the route page's "Change" links open one
  section.
