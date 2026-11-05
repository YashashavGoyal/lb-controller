DROP INDEX IF EXISTS uq_waf_policies_route;
DROP INDEX IF EXISTS uq_upstream_pools_route;
DROP INDEX IF EXISTS idx_config_revisions_number;
ALTER TABLE config_revisions DROP COLUMN IF EXISTS trigger;
ALTER TABLE upstream_targets DROP COLUMN IF EXISTS position;
