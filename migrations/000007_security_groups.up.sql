-- 000007_security_groups.up.sql
-- Security groups of each load balancer's VM port. security_group_ids holds every group on the
-- port: the ones the tenant chose or attached later, and the load balancer's own group.
-- security_group_id (since 000005) is that own group: the one lb-controller made because none
-- was chosen. Only that one may be deleted with the load balancer, and only if the tenant asks.

ALTER TABLE lbs ADD COLUMN IF NOT EXISTS security_group_ids TEXT[] NOT NULL DEFAULT '{}';

-- Load balancers made before this migration have their own group: record it as attached.
UPDATE lbs SET security_group_ids = ARRAY[security_group_id] WHERE security_group_id <> '' AND security_group_ids = '{}';
