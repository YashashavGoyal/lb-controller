-- 000001_create_caddy_tables.up.sql
-- Database schema for Caddy Reverse Proxy & Coraza WAF Control Plane

CREATE TABLE IF NOT EXISTS caddy_routes (
    id VARCHAR(64) PRIMARY KEY,
    name VARCHAR(128) NOT NULL,
    domains JSONB NOT NULL,
    listen_ports JSONB NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_caddy_routes_active ON caddy_routes(is_active);

CREATE TABLE IF NOT EXISTS upstream_pools (
    id VARCHAR(64) PRIMARY KEY,
    route_id VARCHAR(64) NOT NULL REFERENCES caddy_routes(id) ON DELETE CASCADE,
    name VARCHAR(128) NOT NULL,
    selection_policy VARCHAR(32) NOT NULL DEFAULT 'round_robin',
    health_check_path VARCHAR(256),
    health_check_interval VARCHAR(32)
);

CREATE INDEX IF NOT EXISTS idx_upstream_pools_route ON upstream_pools(route_id);

CREATE TABLE IF NOT EXISTS upstream_targets (
    id VARCHAR(64) PRIMARY KEY,
    pool_id VARCHAR(64) NOT NULL REFERENCES upstream_pools(id) ON DELETE CASCADE,
    dial VARCHAR(128) NOT NULL,
    weight INT NOT NULL DEFAULT 100
);

CREATE INDEX IF NOT EXISTS idx_upstream_targets_pool ON upstream_targets(pool_id);

CREATE TABLE IF NOT EXISTS waf_policies (
    id VARCHAR(64) PRIMARY KEY,
    route_id VARCHAR(64) NOT NULL REFERENCES caddy_routes(id) ON DELETE CASCADE,
    engine_mode VARCHAR(32) NOT NULL DEFAULT 'On',
    enable_crs BOOLEAN NOT NULL DEFAULT TRUE,
    custom_directives TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_waf_policies_route ON waf_policies(route_id);

CREATE TABLE IF NOT EXISTS config_revisions (
    id VARCHAR(64) PRIMARY KEY,
    revision_number BIGSERIAL,
    compiled_json TEXT NOT NULL,
    caddy_status VARCHAR(32) NOT NULL,
    caddy_error TEXT,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_config_revisions_status ON config_revisions(caddy_status);
