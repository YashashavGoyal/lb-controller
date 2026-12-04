-- Protection level of a WAF policy's Core Rule Set: relaxed, standard, strict or very_strict,
-- checked by the controller, which maps it to a CRS paranoia level and anomaly threshold.
-- crs_protection_preview also runs the next level's rules, logging only.
ALTER TABLE waf_policies
    ADD COLUMN crs_protection         TEXT    NOT NULL DEFAULT 'standard',
    ADD COLUMN crs_protection_preview BOOLEAN NOT NULL DEFAULT FALSE;
