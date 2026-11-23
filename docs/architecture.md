# Host360 Load Balancer: Architecture

Nov 5, 2026 · @Yashsshav · Agreed design for the L7 launch. Items marked *later* come after the prototype.

![Host360 Load Balancer architecture](architecture.svg)

## 1. LB VM (data plane), one per tenant

Every user or organization gets its own VM for its L7 load balancer.

| Part | Decision |
| --- | --- |
| Image | Rocky 10 golden image with K3s, the Caddy + Coraza image and Vector already installed. `setup.sh` is for testing only. |
| Pods | 2 Caddy + Coraza pods behind 80/443 (and UDP 443 for HTTP/3). One pod restarting causes no downtime. |
| Config | Pods pull their config from the control plane every 5 seconds. Each pod keeps its last good config on disk (`caddy run --resume`), so it keeps serving if the control plane is down. |
| Status | Each poll reports the revision the pod runs and the health of the user's backends. |
| Caddy admin API | Port 2019 listens on localhost only. The control plane never calls it. |
| Logs and metrics | Vector runs on the host (systemd) and ships Caddy logs and metrics to ClickHouse. |
| Networks | A floating IP for clients, and a port on the user's own network to reach backends. |
| Identity | cloud-init writes `lb_id`, `vm_id` and a signed ticket into the VM. |

## 2. Control plane

`lb-controller` runs as several replicas on a Kubernetes cluster of 3 VMs.

| Part | Decision |
| --- | --- |
| API and console | REST API and web console for all LB and WAF settings. |
| Config pipeline | Every change is checked with the same Caddy + Coraza code the pods run, then saved with a new numbered revision in one database transaction. Pods only ever receive valid revisions. |
| Multi-tenancy | The tenant is the OpenStack project. The platform passes `project_id` and `region_id` with every call (query parameters, like its own cloud APIs), and `lb-controller` only shows and changes LBs of that project and region. Table: `lbs(id, project_id, region_id, name, state, node_id, server_id, network_id, port_id, floating_ip)`. The LB VM is created in the user's project with a token scoped to it, and tagged with `lb_id`. |
| Certificates | Stored in the database and sent to pods with the config, so both pods and any replacement VM use the same certificates. |
| Backend health | Shown in the console from what the pods report on each poll. |
| Watchdog | Marks a VM down when its pods stop polling and `http://<floating-ip>/healthz` also fails. *Later:* hard reboot through the OpenStack API, and if that fails, delete the VM, create a new one from the image and move the floating IP to it. |
| Storage | Postgres for config, certificates and LB state (Neon while testing). ClickHouse for logs and metrics. |

## 3. Security

**Signed tickets for VMs.** The config endpoint returns TLS private keys and backend addresses, so the control plane must know which VM is asking.

1. When it creates a VM, the control plane signs `{lb_id, vm_id}` with one master key and passes the ticket in through cloud-init.
2. On every poll, the control plane checks the signature, checks that `lb_id` matches the config asked for, and checks that `vm_id` is still active.
3. Blocking a VM means marking its `vm_id` inactive. The watchdog does this when it replaces a VM.

One master key covers every tenant, so there is no token per tenant to store. The prototype tickets have no expiry. *Later:* a 30-day expiry, renewed automatically in the poll response.

**Security groups.** The user chooses the groups of each LB VM port from their project's own groups (`security_group_ids` on `POST /lbs`), creating one first if needed (`POST /security-groups`). With none chosen, the LB gets a new group of its own, `lb-<name>`: 80/443 TCP and 443 UDP in from anywhere, everything out, made in the user's project with the VM. The controller records its ID on the LB and sets its rules only then; afterwards the user edits any group's rules and attaches or detaches groups at any time (a port update, no VM rebuild). Deleting an LB deletes its own group unless the user keeps it; other groups are never deleted. Every security group change is all or nothing and idempotent, with the port in OpenStack as the source of truth: see [security-groups.md](security-groups.md).

| Group | Owner | Rules |
| --- | --- | --- |
| User's groups, or the LB's own `lb-<name>` | User, in their project | Own group starts with 80/443 TCP and 443 UDP in, everything out |
| `lb-system` (later) | Control plane only; users cannot see or edit it | Admin SSH, control plane access. Comes with the agent (Phase 3) |

**Provisioning.** `POST /lbs` saves the LB as `PENDING_CREATE` together with its first config (one transaction, so no worker sees an LB without a config) and returns. A worker in each controller replica claims pending LBs with a lease (`FOR UPDATE SKIP LOCKED`), creates port (with the LB's security groups), server and floating IP in the user's project through gophercloud, and records each object as soon as it exists, so a crash resumes instead of leaking. The server boots from a new volume made from the lb-node image or volume snapshot and deleted with it, because the cloud's flavors have no local disk. Success is `ACTIVE`; a failure removes what was made and is `ERROR` with the reason. `DELETE` is `PENDING_DELETE` until the objects are gone, then the row is removed; a delete that comes in while the VM boots stops the create at once.

All controllers sharing a database must use the same `CLOUD_PROVIDER` and `CONTROLLER_URL`: any of them may run any job, and every revision carries the poll URL.

## 4. Failure handling

| Failure | What happens | Downtime |
| --- | --- | --- |
| One Caddy pod crashes | K3s restarts it; the other pod keeps serving | None |
| Control plane or database down | Pods keep serving their last good config; changes wait | None for traffic |
| LB VM down | Watchdog reboots it, or replaces it and moves the floating IP (*later*) | About 1–3 min (reboot), 3–6 min (replace) |

## 5. Upgrades (*later*)

| What changes | How | Downtime |
| --- | --- | --- |
| WAF settings, CRS rules | Sent with the normal config | None |
| Caddy + Coraza image | The config response names the image version; K3s replaces the 2 pods one at a time | None |
| OS, K3s, Vector | New golden image. Create a new VM, wait until it is healthy, move the floating IP, delete the old VM | About 1–2 seconds |

Upgrades go out in waves: one canary LB, then 10%, then every LB, stopping automatically if health checks fail.

## 6. Prototype scope

- Management cluster: K3s on 3 VMs running `lb-controller`, Postgres and ClickHouse.
- One LB VM with 2 pods pulling config with a signed ticket.
- Two organizations, each seeing only its own LB.
- Backend health page in the console.
- Vector shipping logs to ClickHouse, with a log view in the console.
- Watchdog detects a down VM. Reboot and replace come with the OpenStack integration.

## 7. Decided after the prototype

- How the watchdog avoids double actions when several replicas run (one-replica Deployment, a database claim, or leader election).
- Live log streaming design.
- Recovery through OpenStack: reboot and replace a VM (create, delete, floating IP and security groups are built).
- Production database.
- Rolling out upgrades across all LB VMs.
