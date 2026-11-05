-- 000002_targets_order_and_revisions.up.sql
-- Keeps upstream order stable, records what triggered each revision,
-- and enforces one pool and one WAF policy per route.

ALTER TABLE upstream_targets ADD COLUMN IF NOT EXISTS position INT NOT NULL DEFAULT 0;

ALTER TABLE config_revisions ADD COLUMN IF NOT EXISTS trigger VARCHAR(32) NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_config_revisions_number ON config_revisions(revision_number DESC);

CREATE UNIQUE INDEX IF NOT EXISTS uq_upstream_pools_route ON upstream_pools(route_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_waf_policies_route ON waf_policies(route_id);
