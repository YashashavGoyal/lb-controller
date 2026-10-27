-- 000001_create_caddy_tables.down.sql
-- Rollback schema for Caddy & Coraza WAF Control Plane

DROP TABLE IF EXISTS config_revisions CASCADE;
DROP TABLE IF EXISTS waf_policies CASCADE;
DROP TABLE IF EXISTS upstream_targets CASCADE;
DROP TABLE IF EXISTS upstream_pools CASCADE;
DROP TABLE IF EXISTS caddy_routes CASCADE;
