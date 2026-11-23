-- 000007_security_groups.down.sql

ALTER TABLE lbs DROP COLUMN IF EXISTS security_group_ids;
