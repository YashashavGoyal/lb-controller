# Security groups: how changes stay safe

Nov 23, 2026. How lb-controller changes security groups so that every change either fully happens or does not happen at all, and running it twice is the same as running it once. OpenStack has no transactions, so these are the rules the code follows to get there.

## The model

- A load balancer's VM has one port. The **port's security groups** are the load balancer's firewall.
- With no group chosen at create, the load balancer gets **its own group**, `lb-<name>` (HTTP, HTTPS and HTTP/3 in, everything out). Its description names the load balancer ID.
- Groups live in the tenant's project. The tenant edits rules on the group's page and attaches or removes groups on the load balancer's Security tab.
- Deleting a load balancer deletes its own group too, unless the tenant keeps it. Other groups are never deleted.

## The rules

### Atomic: all or nothing

1. **Check everything first.** Every group exists in the project, every rule is valid, the load balancer is ACTIVE, at least one group stays on the port. If anything fails, the call returns an error before it changes anything.
2. **Undo on failure.** When a change needs several OpenStack calls and one fails, the calls already made are undone:
   - creating a group: a refused rule deletes the half-made group;
   - adding rules: rules added by this call are deleted again;
   - changing a port's groups: if recording the change fails, the port goes back to its old groups.

### Consistent: what is always true

3. After every operation:
   - every load balancer's port has at least one security group;
   - every group on a port belongs to the load balancer's project;
   - a load balancer that wants its own group either has it recorded, or the group does not exist yet.

### Isolated: one change at a time

4. Attaching and removing groups on a load balancer take a **lock per load balancer** (a Postgres advisory lock, shared by every controller replica). The change is computed from the port's groups **as they are when the lock is held**, so two people attaching at once both get their group: nobody's change is lost.

### Durable: crashes do not lose work

5. **The own group carries its owner's name, so nothing extra has to be saved.** Its description names the load balancer ID (`Security group of load balancer lb-…, made by lb-controller…`). That tag is unique to the load balancer, so it answers "which group is this load balancer's own?" without any extra column:
   - **Create:** with no group chosen, the worker looks for a group with the tag and makes one only if there is none. A crash between making the group and saving its ID never makes a second one.
   - **Delete:** the worker removes the own group by its saved ID or, if the ID was never saved (deleted within the first second, or a crash), by the tag. A load balancer that only has chosen groups has no tagged group, so nothing is deleted. No timing can leave the group behind.
   - **Keep:** when the tenant deletes the load balancer and keeps the group, the delete request **releases** it first, before anything else: the tag is replaced (`Kept when load balancer … was deleted`) and the saved ID is cleared. The group is now an ordinary group of the project; the worker can no longer find it, so it stays. If releasing fails, the request fails and nothing changes.

   **Edge case: keep while the load balancer is still being created.** The worker makes the own group as its first step, within a second or two of the create. If the tenant deletes with "keep" before that step ran, there is no group yet, so there is nothing to release. The create then either stops before making it, or makes it and stops at its next step (it sees the delete); in that second case the group carries the tag and the delete removes it with the rest. So "keep" only keeps a group that existed when the tenant clicked Delete. That is fine: a group made in those seconds was never edited by the tenant and never protected any traffic, so there is nothing to keep. In the console this cannot happen through the dialog anyway: the "Also delete security group" box only appears once the own group exists.

### Idempotent: twice is the same as once

6. Every change states the end result, not a step:
   - **Attach** a group that is already attached: success, nothing changes.
   - **Remove** a group that is not attached: success, nothing changes.
   - **Add a rule** that the group already has: success, reported as "already there".
   - **Delete a rule** that is already gone: success.
   - **Replace** the groups (`PUT`) with the list the port already has: success, nothing changes.
7. Everything lb-controller makes is **tagged with the load balancer ID** (the own group's description), so a retry finds it instead of making a copy.

### One source of truth

8. **The port in OpenStack is the truth.** The Security tab reads the groups from the port, and every read refreshes the copy in the database. A change made in Horizon shows up as it is; the copy can never send stale group IDs back.

### No silent outcomes

9. Every call says what really happened: which rules were added and which were already there; whether a group was attached or already attached. Before deleting a load balancer, the dialog says if its own group is also used by another server: then it is kept, and the tenant knows it up front.

## Known limits

- **Creating a group twice creates two groups.** `POST /security-groups` has no idempotency key yet; the console disables the button while a request runs. Later: an `Idempotency-Key` header.
- **Deleting a group** is not offered: a group can be shared, and OpenStack refuses to delete one in use. The tenant deletes unused groups in OpenStack.

## API

| Call | Idempotent | Atomic |
| --- | --- | --- |
| `POST /api/v1/lbs` (no groups) | The own group is found by its tag on retry | A failed create removes everything it made |
| `GET /api/v1/lbs/{id}/security-groups` | Read only; refreshes the database copy | – |
| `PUT /api/v1/lbs/{id}/security-groups` | Same list: no change | Port reverted if recording fails |
| `POST /api/v1/lbs/{id}/security-groups/{sg_id}` | Already attached: no change | One port update |
| `DELETE /api/v1/lbs/{id}/security-groups/{sg_id}` | Not attached: no change | Refused up front if it is the last group |
| `POST /api/v1/security-groups/{sg_id}/rules` | Existing rules reported, not errors | Rules this call added are removed on failure |
| `DELETE /api/v1/security-groups/{sg_id}/rules/{rule_id}` | Already gone: success | One call |
| `DELETE /api/v1/lbs/{id}?delete_security_group=false` | Releasing twice releases nothing more | The group is released before the load balancer is marked for deletion; if that fails, nothing changes |
