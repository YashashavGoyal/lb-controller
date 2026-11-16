-- 000005_lb_provisioning.down.sql

DROP INDEX IF EXISTS idx_lbs_pending;
ALTER TABLE lbs DROP COLUMN IF EXISTS claimed_until;
ALTER TABLE lbs DROP COLUMN IF EXISTS claimed_by;
ALTER TABLE lbs DROP COLUMN IF EXISTS private_ip;
ALTER TABLE lbs DROP COLUMN IF EXISTS floating_ip_id;
ALTER TABLE lbs DROP COLUMN IF EXISTS security_group_id;
