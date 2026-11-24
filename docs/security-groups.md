# Security groups: how changes stay safe

Nov 23, 2026, updated Nov 24. How lb-controller changes security groups so that every change either fully happens or does not happen at all, and running it twice is the same as running it once. OpenStack has no transactions, so these are the rules the code follows to get there.

## The model

- A load balancer's VM has one port. The **port's security groups** are the load balancer's firewall.
- With no group chosen at create, the load balancer gets a **default group**, `lb-<name>` (HTTP, HTTPS and HTTP/3 in, everything out), because it needs at least one to work. After that it is just one of the port's groups, like any other.
- Groups live in the tenant's project. The tenant edits rules on the group's page and attaches or removes groups on the load balancer's Security tab.
- Deleting a load balancer asks which of its groups to delete too. **None is ticked**; the tenant ticks the ones to delete, or none. A group something else uses can't be ticked.

## The data

One column, `lbs.security_group_ids` (`TEXT[]`):

| Load balancer state | `security_group_ids` holds |
| --- | --- |
| `PENDING_CREATE`, `ACTIVE`, `ERROR` | The groups on the VM's port: the chosen ones, or the default group once made. A copy: the port in OpenStack is the truth (rule 8). |
| `PENDING_DELETE` | The groups the tenant ticked to delete. The port's list is no longer needed, so the same column carries the choice to the worker. |

Nothing else is stored: there is no "own group" column (dropped in migration 000008).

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
   - a group is only deleted with a load balancer if the tenant ticked it, and nothing else used it at that moment.

### Isolated: one change at a time

4. Attaching and removing groups on a load balancer take a **lock per load balancer** (a Postgres advisory lock, shared by every controller replica). The change is computed from the port's groups **as they are when the lock is held**, so two people attaching at once both get their group: nobody's change is lost.

### Durable: crashes do not lose work

5. **The choice is saved before anything is deleted.**
   - **Delete:** the delete request checks every ticked group (on this load balancer's port, used by no other port) and saves them in `security_group_ids` with the state `PENDING_DELETE`. Only then does the worker run: it deletes the VM, port and floating IP, then the ticked groups, in parallel. Groups come last because OpenStack refuses to delete a group a port still uses. A crash in between resumes from the saved list; deleting a group that is already gone is not an error.
   - **Create:** the default group's description names the load balancer ID (`Security group of load balancer lb-…`). This tag is used **only while creating**: a create resumed after a crash finds the group it made instead of making a second one. Nothing reads it after that, so the tenant may change the description freely (at worst, an edit in the first minute plus a crash at that moment makes one extra unused group).
   - **Failed create:** the default group it made is deleted with the rest; nothing ever used it.

   **Edge case: delete while the load balancer is still being created.** The dialog lists the groups the load balancer has at that moment. If the default group is not made yet (the first second or two), it is not listed, so it is not deleted: it stays in the project as an ordinary group the tenant can delete. Nothing is lost or broken; at most one unused group is left.

### Idempotent: twice is the same as once

6. Every change states the end result, not a step:
   - **Attach** a group that is already attached: success, nothing changes.
   - **Remove** a group that is not attached: success, nothing changes.
   - **Add a rule** that the group already has: success, reported as "already there".
   - **Delete a rule** that is already gone: success.
   - **Replace** the groups (`PUT`) with the list the port already has: success, nothing changes.
7. The default group is **tagged with the load balancer ID** (its description), so a retried create finds it instead of making a copy.

### One source of truth

8. **The port in OpenStack is the truth.** The Security tab reads the groups from the port, and every read refreshes the copy in the database. A change made in Horizon shows up as it is; the copy can never send stale group IDs back.

### No silent outcomes

9. Every call says what really happened: which rules were added and which were already there; whether a group was attached or already attached. The delete dialog shows a group that something else uses as "Used by …: can't delete" (its box can't be ticked), and the API refuses such a delete (409) instead of silently keeping the group.

## Known limits

- **Creating a group twice creates two groups.** `POST /security-groups` has no idempotency key yet; the console disables the button while a request runs. Later: an `Idempotency-Key` header.
- **Deleting a group** is not offered: a group can be shared, and OpenStack refuses to delete one in use. The tenant deletes unused groups in OpenStack.

## API

| Call | Idempotent | Atomic |
| --- | --- | --- |
| `POST /api/v1/lbs` (no groups) | The default group is found by its tag on retry | A failed create removes everything it made |
| `GET /api/v1/lbs/{id}/security-groups` | Read only; refreshes the database copy | – |
| `PUT /api/v1/lbs/{id}/security-groups` | Same list: no change | Port reverted if recording fails |
| `POST /api/v1/lbs/{id}/security-groups/{sg_id}` | Already attached: no change | One port update |
| `DELETE /api/v1/lbs/{id}/security-groups/{sg_id}` | Not attached: no change | Refused up front if it is the last group |
| `POST /api/v1/security-groups/{sg_id}/rules` | Existing rules reported, not errors | Rules this call added are removed on failure |
| `DELETE /api/v1/security-groups/{sg_id}/rules/{rule_id}` | Already gone: success | One call |
| `DELETE /api/v1/lbs/{id}?delete_security_group_ids=a,b` | Groups already gone are not errors | Every group checked first (on this load balancer, used by nothing else): one fails, nothing is deleted |
