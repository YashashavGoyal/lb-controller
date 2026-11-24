-- 000008_drop_own_security_group.down.sql

ALTER TABLE lbs ADD COLUMN IF NOT EXISTS security_group_id VARCHAR(64) NOT NULL DEFAULT '';
