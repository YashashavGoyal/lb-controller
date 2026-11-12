-- 000005_lb_provisioning.up.sql
-- OpenStack provisioning: the resources each load balancer's VM is made of, and a lease so
-- only one controller replica works on a load balancer at a time.

ALTER TABLE lbs ADD COLUMN IF NOT EXISTS security_group_id VARCHAR(64) NOT NULL DEFAULT '';
ALTER TABLE lbs ADD COLUMN IF NOT EXISTS floating_ip_id    VARCHAR(64) NOT NULL DEFAULT '';
ALTER TABLE lbs ADD COLUMN IF NOT EXISTS private_ip        VARCHAR(64) NOT NULL DEFAULT '';
-- Worker lease: claimed_by is the replica working on the row, until claimed_until. A lease
-- that runs out (the replica died) lets another replica resume the work.
ALTER TABLE lbs ADD COLUMN IF NOT EXISTS claimed_by        VARCHAR(64) NOT NULL DEFAULT '';
ALTER TABLE lbs ADD COLUMN IF NOT EXISTS claimed_until     TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_lbs_pending ON lbs(updated_at)
    WHERE state IN ('PENDING_CREATE', 'PENDING_DELETE');
