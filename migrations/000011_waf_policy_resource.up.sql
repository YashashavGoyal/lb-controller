-- 000011_waf_policy_resource.up.sql
-- WAF policies become their own resource, shared within a project and region (like target
-- groups). A route uses at most one policy; a route without one has no WAF.
-- The old one-row-per-route table is dropped, not converted: its rows are dev data.

DROP TABLE waf_policies;

CREATE TABLE waf_policies (
    id                VARCHAR(64)  PRIMARY KEY,
    project_id        VARCHAR(64)  NOT NULL,
    region_id         VARCHAR(64)  NOT NULL,
    name              VARCHAR(128) NOT NULL,
    description       VARCHAR(512) NOT NULL DEFAULT '',
    mode              VARCHAR(16)  NOT NULL,                     -- block | detect | off
    crs_enabled       BOOLEAN      NOT NULL DEFAULT TRUE,        -- OWASP Core Rule Set
    allowed_methods   TEXT[]       NOT NULL,                     -- methods the Core Rule Set lets through
    custom_directives TEXT         NOT NULL DEFAULT '',          -- raw SecLang (Advanced)
    created_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    UNIQUE (project_id, region_id, name)
);

ALTER TABLE caddy_routes
    ADD COLUMN waf_policy_id VARCHAR(64) REFERENCES waf_policies(id) ON DELETE RESTRICT;
CREATE INDEX idx_caddy_routes_waf_policy ON caddy_routes(waf_policy_id);
