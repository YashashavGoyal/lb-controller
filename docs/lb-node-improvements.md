# LB Node Script: Future Improvements

Nov 7, 2026 · @Yashsshav · Things to add to [`deploy/lb-node/lb-node.sh`](../deploy/lb-node/lb-node.sh) later, so none get forgotten. Add new items as they come up and tick them off when done.

Priority: 🔴 Needed before launch · 🟡 Needed soon after · ⚪ Nice to have

Nov 23, 2026: review and bug fixes on branch `working-on-lb-node` (see [Bug fixes](#bug-fixes-nov-1623)). Upgrades now replace the VM instead of changing it in place (see #8).

## Security

| # | Improvement | Priority | Why |
| --- | --- | --- | --- |
| 1 | Replace the shared `DATAPLANE_TOKEN` with the signed ticket (`LB_ID`, `VM_ID`, `TICKET` in `lb.env`) | 🔴 | Today every LB VM shares one token; see [architecture.md § 3](architecture.md#3-security) |
| 2 | Require HTTPS for `CONTROLLER_URL` and trust a pinned CA for the controller | 🔴 | The config carries TLS private keys and the token; plain HTTP is only for the prototype |
| 3 | Ticket renewal: save a new ticket from the poll response before it expires | 🟡 | Comes with ticket expiry (roadmap #64) |
| 4 | ✅ Verify the K3s installer and binary by checksum instead of `curl \| sh` | Done (Nov 23) | The installer comes from the pinned K3s release tag and is checked against its sha256; the installer checks the K3s binary. `get.k3s.io` already served a different installer |

## Image and build

| # | Improvement | Priority | Why |
| --- | --- | --- | --- |
| 5 | Build the Caddy + Coraza image once in CI and pull it from a registry instead of building on every VM | 🔴 | Same image everywhere, faster installs, no build tools on LB VMs |
| 6 | ✅ Pin `caddy:2-builder` and `caddy:2-alpine` by digest | Done (Nov 17) | Now `caddy:2.11.7-builder` / `caddy:2.11.7-alpine` by digest. The image tag adds a hash of both, so a base image change is imported and rolled out |
| 7 | Remove `dnf update` from install, or pin package versions | 🟡 | Two golden images built a week apart should be identical |
| 8 | ~~Read the Caddy image version from the config response and roll pods to it~~ | Dropped (Nov 23) | Upgrades (Caddy, Coraza, K3s, OS, lb-node) replace the VM: the controller boots a new VM from the new snapshot with the same LB_ID and security groups, checks it, moves the floating IP, then deletes the old VM. Same path as the watchdog's VM replacement. No in-place upgrade code on LB VMs |

## Features

| # | Improvement | Priority | Why |
| --- | --- | --- | --- |
| 9 | Install and configure Vector to ship Caddy logs and metrics to ClickHouse | 🔴 | Roadmap #14 |
| 10 | Open UDP 443 (firewall and Service) for HTTP/3 | 🟡 | Roadmap #32 |
| 11 | Read `LB_ID` / `VM_ID` / `project_id` from the OpenStack metadata service as a fallback to `lb.env` | ⚪ | Fewer values to pass through cloud-init |
| 12 | Make `CADDY_REPLICAS` and pod CPU/memory limits settings in `lb.env`, sized from the VM flavor | ⚪ | Bigger flavors for busy tenants |

## Operations

| # | Improvement | Priority | Why |
| --- | --- | --- | --- |
| 13 | Confirm the watchdog's `http://<floating-ip>/healthz` check is served by every compiled config | 🔴 | The watchdog relies on it (roadmap #15) |
| 14 | `status --json` for machine-readable output | ⚪ | Easier debugging from the control plane |
| 15 | `uninstall` command | ⚪ | Clean test VMs without recreating them |
| 18 | ✅ Find and reset pods stuck polling a wrong URL: `configure` repairs them, `status` shows the URL each pod polls, `reset-config` resets every pod | Done (Nov 14) | A controller started with the wrong URL left pods polling `lb-controller:8080`, and restarts resumed the saved config |
| 19 | ✅ A new `DATAPLANE_TOKEN` restarts the pods (token hash on the pod template) | Done (Nov 14) | Pods read the token only at start, so a rotated token was never used |
| 33 | Check firewalld with K3s on the real VM | 🔴 | K3s suggests turning firewalld off; we keep it on and trust the pod and service networks. Untested on a real VM |
| 34 | Changing `cluster-cidr` / `service-cidr` after install is ignored by K3s | ⚪ | Only matters if the fixed CIDRs in the script ever change |
| 35 | `status` "Last config fetches" mostly shows lb-node's own admin queries | ⚪ | Goes away with the agent, which replaces Caddy's HTTP polling |

## Bug fixes (Nov 16–23)

Branch `working-on-lb-node`. Each fix was shown failing on the old code and passing on the new one, in Rocky Linux 10 containers: stub tests, and real K3s v1.37.2+k3s1 with the real Caddy image and a fake controller.

| # | Fix | Status | Why |
| --- | --- | --- | --- |
| 20 | Refactor: `kctl()` instead of the `$KUBECTL` string, `die` instead of `log_error`, one `/healthz` check, `wait_pod_ready` for one pod | ✅ Done | Cleaner base for the fixes below |
| 21 | Stop resetting pods after the first one that does not come back Ready | ✅ Done | A controller with a bad config made `configure` and `reset-config` take down both pods |
| 22 | Never reset the last Ready pod; reset pods that are not Ready first (`--force` still resets all) | ✅ Done | The `lb-node.service` retry undid #21 and took the LB down: 40 of 183 requests failed before, 0 of 142 after |
| 23 | Wait for the Kubernetes rollout before repairing stuck pods | ✅ Done | Repair and rollout restarted the same pods at once after a URL change |
| 24 | Image tag carries the Caddy and Coraza versions and a hash of the base images | ✅ Done | With a fixed `:v2` tag a version bump kept the old binary running |
| 25 | `lb-node.service` retries `configure` (every 30 s, at most 10 times an hour); K3s gets 300 s instead of 120 s | ✅ Done | A slow first boot left the LB idle |
| 26 | A crash names its line and command (`set -E`) | ✅ Done | Failures inside functions were silent |
| 27 | `lb-node install` works from the installed copy; `configure` and `status` warn when `/usr/sbin/lb-node` differs from the script run | ✅ Done | Copying the script onto itself stopped install; a newer script run without install was undone at the next reboot |
| 28 | Fixed 10 s config fetch timeout, in lb-node's bootstrap and the controller (`ConfigFetchTimeout`) | ✅ Done | With a 500 ms poll every slower fetch failed and pods never got a config. **Needs a controller redeploy** |
| 29 | 5 s `preStop` drain on the Caddy pods | ✅ Done | Pod restarts dropped requests: 5 of 291 failed before, 0 of 531 after |
| 30 | Read command output whole, then search it (no `cmd \| grep -q` under `pipefail`) | ✅ Done | Duplicate `ip rule`s, needless image re-imports, false "WAF module missing" |
| 31 | `install` needs both or neither of `CONTROLLER_URL` and `DATAPLANE_TOKEN`, checked before the build | ✅ Done | With only one set, install finished silently without pods |
| 32 | kubeconfig copy uses the admin's real group | ✅ Done | Install failed ("invalid group") when the group name differs from the user name |

## Testing

| # | Improvement | Priority | Why |
| --- | --- | --- | --- |
| 16 | Run `shellcheck` and `bash -n` on the script in CI | 🟡 | Catch mistakes before they reach a golden image |
| 17 | End-to-end test: build the snapshot, boot a VM from it with cloud-init, check both pods load a config | 🟡 | Proves the snapshot flow, not just a one-shot install. Passed by hand on the real cloud (2026-11-13); still to automate |
| 36 | Give `lb-node.sh` its own folder with a test suite: stub tests (~100 checks: the real script with fake `k3s`, `ip`, `podman`, `systemctl`, `dnf`, `firewall-cmd` in a Rocky 10 container) and real K3s tests (real Caddy image, fake controller with good, slow and bad-config modes: fresh configure, URL change, bad config + retry, slow controller with a 500 ms poll, restarts under load). Run each test against the old code too, to prove it catches the bug. README with how to run | 🔴 | The tests for #20–32 lived in a temp folder and were lost once. Each new fix should rerun all earlier tests: #22 was two earlier fixes working against each other |
| 37 | VM test of the `working-on-lb-node` fixes on OpenStack: fresh `install` (real `dnf`, firewalld, K3s installer); `configure` against the real controller, traffic and WAF through the floating IP; reboot recovers by itself; `prepare-snapshot` → new VM via cloud-init configures itself; `status` and `reset-config` | 🔴 | Docker could not cover firewalld (#33), the cloud's routing rules (`pod-routes`), the real boot order or the real controller |
