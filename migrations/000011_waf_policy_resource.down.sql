-- 000011_waf_policy_resource.down.sql
-- Back to one WAF row per route. Shared policies are dropped, not converted.

ALTER TABLE caddy_routes DROP COLUMN waf_policy_id;
DROP TABLE waf_policies;

CREATE TABLE waf_policies (
    id VARCHAR(64) PRIMARY KEY,
    route_id VARCHAR(64) NOT NULL REFERENCES caddy_routes(id) ON DELETE CASCADE,
    engine_mode VARCHAR(32) NOT NULL DEFAULT 'On',
    enable_crs BOOLEAN NOT NULL DEFAULT TRUE,
    custom_directives TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    allow_api_methods BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX idx_waf_policies_route ON waf_policies(route_id);
CREATE UNIQUE INDEX uq_waf_policies_route ON waf_policies(route_id);
