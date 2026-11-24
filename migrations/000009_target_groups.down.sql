-- 000009_target_groups.down.sql
-- Back to one pool per route. Each route gets a copy of its default target group's targets
-- (ip:port). Rules, redirects and fixed responses cannot be expressed in the old model and
-- are lost; a route whose default is not "forward" gets an empty pool.

CREATE TABLE upstream_pools (
    id VARCHAR(64) PRIMARY KEY,
    route_id VARCHAR(64) NOT NULL REFERENCES caddy_routes(id) ON DELETE CASCADE,
    name VARCHAR(128) NOT NULL,
    selection_policy VARCHAR(32) NOT NULL DEFAULT 'round_robin',
    health_check_path VARCHAR(256),
    health_check_interval VARCHAR(32)
);
CREATE INDEX idx_upstream_pools_route ON upstream_pools(route_id);
CREATE UNIQUE INDEX uq_upstream_pools_route ON upstream_pools(route_id);

CREATE TABLE upstream_targets (
    id VARCHAR(64) PRIMARY KEY,
    pool_id VARCHAR(64) NOT NULL REFERENCES upstream_pools(id) ON DELETE CASCADE,
    dial VARCHAR(128) NOT NULL,
    weight INT NOT NULL DEFAULT 100,
    position INT NOT NULL DEFAULT 0
);
CREATE INDEX idx_upstream_targets_pool ON upstream_targets(pool_id);

INSERT INTO upstream_pools (id, route_id, name, selection_policy, health_check_path, health_check_interval)
SELECT 'pool-' || substring(md5(r.id) FROM 1 FOR 12), r.id, left(r.name || '-pool', 128),
       COALESCE(g.algorithm, 'round_robin'),
       NULLIF(g.hc_path, ''),
       CASE WHEN COALESCE(g.hc_path, '') <> '' THEN g.hc_interval_s || 's' END
FROM caddy_routes r
LEFT JOIN target_groups g ON g.id = r.default_target_group_id AND r.default_action = 'forward';

INSERT INTO upstream_targets (id, pool_id, dial, weight, position)
SELECT 'tgt-' || substring(md5(r.id || t.id) FROM 1 FOR 12),
       'pool-' || substring(md5(r.id) FROM 1 FOR 12),
       CASE WHEN t.ip LIKE '%:%' THEN '[' || t.ip || ']' ELSE t.ip END || ':' || g.port,
       t.weight, t.position
FROM caddy_routes r
JOIN target_groups g ON g.id = r.default_target_group_id AND r.default_action = 'forward'
JOIN targets t ON t.target_group_id = g.id;

DROP TABLE route_rules;
ALTER TABLE caddy_routes
    DROP COLUMN default_action,
    DROP COLUMN default_target_group_id,
    DROP COLUMN default_action_config;
DROP TABLE targets;
DROP TABLE target_groups;
