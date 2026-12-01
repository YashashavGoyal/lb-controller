-- 000010_waf_allow_api_methods.up.sql
-- Let a route's WAF (OWASP CRS) allow PUT, PATCH and DELETE, which CRS blocks by default.

ALTER TABLE waf_policies ADD COLUMN allow_api_methods BOOLEAN NOT NULL DEFAULT FALSE;
