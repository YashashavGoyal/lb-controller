-- IP lists of a WAF policy, checked by the controller. Each list is a JSON array of
-- {"ip": "10.0.0.0/8", "note": "office"}: addresses or CIDR ranges with an optional note.
--   block    always refused (403)
--   allow    when not empty, only these IPs (and trusted ones) get in
--   trusted  always let in, and skip the WAF rules (logged unless ip_log_trusted is off)

ALTER TABLE waf_policies
    ADD COLUMN ip_block       JSONB   NOT NULL DEFAULT '[]',
    ADD COLUMN ip_allow       JSONB   NOT NULL DEFAULT '[]',
    ADD COLUMN ip_trusted     JSONB   NOT NULL DEFAULT '[]',
    ADD COLUMN ip_log_trusted BOOLEAN NOT NULL DEFAULT TRUE;
