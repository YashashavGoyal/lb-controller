-- 000010_waf_allow_api_methods.down.sql

ALTER TABLE waf_policies DROP COLUMN IF EXISTS allow_api_methods;
