# WAF protection levels

> **Status: built** (WAF step C, the last WAF step).

A WAF policy's **Managed rules** section has one setting for how strict the OWASP Core Rule Set
(CRS) is: **Relaxed**, **Standard**, **Strict** or **Very strict**. Users pick a name; the
console never shows the CRS's own knobs (paranoia level, anomaly score). The mapping lives in the
controller's code, so we can tune a level once and every policy gets it on its next publish.

## The levels

| Level | Use it for | False positives | CRS paranoia level | Blocks at score |
| --- | --- | --- | --- | --- |
| **Relaxed** | Sites with a lot of free text from users: blogs, forums, comments, code snippets | Fewest | 1 | 10 |
| **Standard** (default) | Most websites and apps | Rare | 1 | 5 |
| **Strict** | APIs, login pages, admin panels | Some: check the logs after switching | 2 | 5 |
| **Very strict** | Payments, sensitive data | Many: start in Detect mode, then add exclusions | 3 | 5 |

CRS paranoia level 4 is not offered: it flags almost any unusual input and breaks most real apps.

## How the two CRS knobs work

The CRS does not block on the first rule that matches. Each matching rule adds points to the
request's **anomaly score** (critical 5, error 4, warning 3, notice 2), and the request is
blocked once the score reaches the threshold.

- **Paranoia level**: which rules run. Each level adds rules on top of the ones below it.
- **Threshold**: how many points it takes to block. At 5, one critical match blocks. At 10, a
  single critical match is let through: it takes two (which is what a real attack usually
  triggers).

So **Relaxed** runs the same rules as **Standard** but needs two serious matches before it
blocks, and **Strict** and **Very strict** run more rules with a single match still enough.

## What each level checks

Counted from the CRS version we ship (coraza-coreruleset v4.25.0). The counts are approximate
(some rules are chained) and change with CRS versions; the categories do not.

Rules that check **requests**, by category and the paranoia level that adds them:

| Category (CRS file) | What it catches | Level 1 | + Level 2 | + Level 3 |
| --- | --- | --- | --- | --- |
| Method enforcement (911) | Methods not in `allowed_methods` | 1 | | |
| Scanner detection (913) | Known attack tools by User-Agent (sqlmap, nikto…) | 1 | | |
| Protocol enforcement (920) | Malformed HTTP, bad headers, odd encodings, banned file extensions | 40 | 9 | 5 |
| Protocol attacks (921) | Request smuggling, header injection, response splitting | 11 | 2 | 3 |
| Multipart attacks (922) | Malformed file uploads | 4 | | |
| Local file inclusion (930) | `../../etc/passwd`, access to system files | 5 | 1 | |
| Remote file inclusion (931) | `?page=http://evil.com/shell.txt` | 3 | 2 | |
| Remote code execution (932) | Unix and Windows shell commands, PowerShell | 19 | 19 | 9 |
| PHP injection (933) | PHP functions, variables and wrappers | 13 | 3 | 5 |
| Generic attacks (934) | Node.js, Ruby, Perl injection, SSRF | 7 | 4 | |
| Cross-site scripting (941) | `<script>`, event handlers, JavaScript URIs | 26 | 7 | |
| SQL injection (942) | `' OR 1=1`, `UNION SELECT`, SQL comments and functions | 20 | 31 | 7 |
| Session fixation (943) | Session IDs set from the URL | 3 | | |
| Java attacks (944) | Java deserialization, Log4Shell-style payloads | 6 | 6 | 1 |
| **Total** | | **~159** | **+~84** | **+~30** |

Rules that check **responses** (data leaking out: SQL errors, stack traces, web shells) are about
54 at level 1 and 5 more at level 2. They only run when the response body is inspected.

So, per protection level:

| Level | Request rules that run |
| --- | --- |
| Relaxed | ~159 (level 1), block at score 10 |
| Standard | ~159 (level 1), block at score 5 |
| Strict | ~243 (levels 1–2) |
| Very strict | ~273 (levels 1–3) |

### In practice

- **Level 1** catches the textbook payloads that automated scanners and most real attacks use.
- **Level 2** mostly adds SQL injection and shell-command variants (50 of its 84 rules): unusual
  SQL syntax, obfuscated keywords, commands split by quotes or variables.
- **Level 3** flags special characters and odd encodings in places where they are rare but legal,
  which is where false positives on normal text start (`Tom's "best" <deal>` can trip it).

## Preview the next level

A tick box under the levels: **Preview the next level in logs**. It runs the next level's rules
too but only logs what they would block (CRS detection paranoia level), so a user can watch the
logs for a while and move up without surprises. It costs some CPU, since more rules run.

## Fixing false positives

Raising the threshold (Relaxed) loosens the whole rule set. When one rule blocks normal users,
an **exclusion** for that rule and path is the better fix: everything else stays as strict as it
was.

## Implementation

- API: `managed_rules.protection` (`relaxed`, `standard`, `strict`, `very_strict`; left out or
  empty means `standard`) and `managed_rules.protection_preview` (boolean).
- Migration `000015` adds `crs_protection TEXT NOT NULL DEFAULT 'standard'` and
  `crs_protection_preview BOOLEAN NOT NULL DEFAULT FALSE` to `waf_policies` (schema only; the
  value is checked in code).
- The map is `Protection.Settings()` in `src/modules/wafpolicies/models.go`. The compiler writes
  CRS settings 900000 (blocking paranoia level), 900001 (detection paranoia level, preview only)
  and 900110 (inbound anomaly threshold) after `crs-setup.conf` and before the CRS rules, like
  `allowed_methods` (900200), and only those that differ from the CRS defaults: a Standard
  policy without preview compiles exactly as before.
- Tests in `internal/caddy/waf_protection_test.go` send requests through Coraza and the real CRS:
  `select name from users` (rule 942260) passes at Standard and is blocked at Strict, `~~~~~~~~`
  (942431) passes at Strict and is blocked at Very strict, `' OR 1=1--` (one critical match)
  passes at Relaxed and is blocked at Standard, and `sleep(5)` (two matches) is blocked even at
  Relaxed. With preview on, the next level's rules log without blocking.
- Console: radio cards in the Managed rules section, greyed out when the Core Rule Set is off
  and read-only while the policy is paused. The detail page shows "Protection: Strict
  (previewing Very strict in logs)".
