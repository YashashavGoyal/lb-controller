-- 000008_drop_own_security_group.up.sql
-- A load balancer no longer tracks "its own" security group. Deleting it asks which of its
-- groups to delete (none by default), and saves them in security_group_ids while it is
-- PENDING_DELETE, for the worker to delete once the VM is gone (docs/security-groups.md).

-- Rows already being deleted held their port's groups there: delete none of them.
UPDATE lbs SET security_group_ids = '{}' WHERE state = 'PENDING_DELETE';
ALTER TABLE lbs DROP COLUMN IF EXISTS security_group_id;
