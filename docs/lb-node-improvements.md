# LB Node Script: Future Improvements

Nov 7, 2026 · @Yashsshav · Things to add to [`deploy/lb-node/lb-node.sh`](../deploy/lb-node/lb-node.sh) later, so none get forgotten. Add new items as they come up and tick them off when done.

Priority: 🔴 Needed before launch · 🟡 Needed soon after · ⚪ Nice to have

## Security

| # | Improvement | Priority | Why |
| --- | --- | --- | --- |
| 1 | Replace the shared `DATAPLANE_TOKEN` with the signed ticket (`LB_ID`, `VM_ID`, `TICKET` in `lb.env`) | 🔴 | Today every LB VM shares one token; see [architecture.md § 3](architecture.md#3-security) |
| 2 | Require HTTPS for `CONTROLLER_URL` and trust a pinned CA for the controller | 🔴 | The config carries TLS private keys and the token; plain HTTP is only for the prototype |
| 3 | Ticket renewal: save a new ticket from the poll response before it expires | 🟡 | Comes with ticket expiry (roadmap #64) |
| 4 | Verify the K3s installer and binary by checksum instead of `curl \| sh` | 🟡 | Supply-chain safety for the golden image |

## Image and build

| # | Improvement | Priority | Why |
| --- | --- | --- | --- |
| 5 | Build the Caddy + Coraza image once in CI and pull it from a registry instead of building on every VM | 🔴 | Same image everywhere, faster installs, no build tools on LB VMs |
| 6 | Pin `caddy:2-builder` and `caddy:2-alpine` by digest | 🟡 | Floating tags can change the image between builds |
| 7 | Remove `dnf update` from install, or pin package versions | 🟡 | Two golden images built a week apart should be identical |
| 8 | Read the Caddy image version from the config response and roll pods to it | ⚪ | Fleet upgrades without a new golden image ([architecture.md § 5](architecture.md#5-upgrades-later)) |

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

## Testing

| # | Improvement | Priority | Why |
| --- | --- | --- | --- |
| 16 | Run `shellcheck` and `bash -n` on the script in CI | 🟡 | Catch mistakes before they reach a golden image |
| 17 | End-to-end test: build the snapshot, boot a VM from it with cloud-init, check both pods load a config | 🟡 | Proves the snapshot flow, not just a one-shot install. Passed by hand on the real cloud (2026-11-13); still to automate |
