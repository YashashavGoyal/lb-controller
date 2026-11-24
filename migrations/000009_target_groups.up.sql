-- 000009_target_groups.up.sql
-- Routing in two layers (docs/target-groups.md):
--   1. target_groups: backends shared within a project and region: protocol, port, network,
--      algorithm and health check set once; targets are VMs of the project or raw IPs.
--   2. routes (caddy_routes): domain + port, rules by priority (path, method, header, query)
--      with an action, and a default action for requests no rule matches.
-- Each old upstream pool becomes a target group, and its route forwards to it by default.
-- The old pool and target tables are dropped: nothing old is left behind.

CREATE TABLE target_groups (
    id                  VARCHAR(64)  PRIMARY KEY,
    project_id          VARCHAR(64)  NOT NULL,
    region_id           VARCHAR(64)  NOT NULL,
    name                VARCHAR(128) NOT NULL,
    protocol            VARCHAR(16)  NOT NULL,                       -- HTTP | HTTPS (ALB)
    port                INT          NOT NULL,                       -- every target's port
    network_id          VARCHAR(64)  NOT NULL,
    algorithm           VARCHAR(32)  NOT NULL DEFAULT 'round_robin',
    hc_path             VARCHAR(256) NOT NULL DEFAULT '/',           -- '' turns active checks off
    hc_interval_s       INT          NOT NULL DEFAULT 10,
    hc_timeout_s        INT          NOT NULL DEFAULT 5,
    healthy_threshold   INT          NOT NULL DEFAULT 2,
    unhealthy_threshold INT          NOT NULL DEFAULT 3,
    created_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    UNIQUE (project_id, region_id, name)
);

CREATE TABLE targets (
    id              VARCHAR(64) PRIMARY KEY,
    target_group_id VARCHAR(64) NOT NULL REFERENCES target_groups(id) ON DELETE CASCADE,
    server_id       VARCHAR(64) NOT NULL DEFAULT '',  -- the picked VM; '' for a raw IP
    ip              VARCHAR(64) NOT NULL,             -- the VM's IP on the group's network
    weight          INT         NOT NULL DEFAULT 1,   -- weighted_round_robin only
    position        INT         NOT NULL DEFAULT 0,
    UNIQUE (target_group_id, ip)
);

ALTER TABLE caddy_routes
    ADD COLUMN default_action          VARCHAR(32) NOT NULL DEFAULT 'forward',
    ADD COLUMN default_target_group_id VARCHAR(64) REFERENCES target_groups(id) ON DELETE RESTRICT,
    ADD COLUMN default_action_config   JSONB       NOT NULL DEFAULT '{}';
CREATE INDEX idx_caddy_routes_default_tg ON caddy_routes(default_target_group_id);

CREATE TABLE route_rules (
    id              VARCHAR(64) PRIMARY KEY,
    route_id        VARCHAR(64) NOT NULL REFERENCES caddy_routes(id) ON DELETE CASCADE,
    priority        INT         NOT NULL,              -- lower wins
    match           JSONB       NOT NULL,              -- {path, methods, headers, query}
    action          VARCHAR(32) NOT NULL,              -- forward | redirect | fixed_response
    target_group_id VARCHAR(64) REFERENCES target_groups(id) ON DELETE RESTRICT,
    action_config   JSONB       NOT NULL DEFAULT '{}', -- redirect or fixed response settings
    UNIQUE (route_id, priority)
);
CREATE INDEX idx_route_rules_tg ON route_rules(target_group_id);

-- A pool whose targets use different ports cannot become one target group (one port).
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM upstream_targets
        GROUP BY pool_id
        HAVING COUNT(DISTINCT substring(dial FROM ':([0-9]+)$')) > 1
    ) THEN
        RAISE EXCEPTION 'an upstream pool has targets on different ports; split it by hand before migrating';
    END IF;
END $$;

-- Pools -> target groups. Name "<lb>-<route>", numbered when two would clash in a project.
INSERT INTO target_groups (id, project_id, region_id, name, protocol, port, network_id, algorithm,
                           hc_path, hc_interval_s, created_at, updated_at)
SELECT 'tg-' || substring(p.id FROM 6),
       l.project_id, l.region_id,
       CASE WHEN n.dup = 1 THEN n.base ELSE left(n.base, 120) || '-' || n.dup END,
       'HTTP',
       COALESCE((SELECT substring(t.dial FROM ':([0-9]+)$')::int FROM upstream_targets t WHERE t.pool_id = p.id LIMIT 1), 80),
       l.network_id,
       p.selection_policy,
       COALESCE(p.health_check_path, ''),
       COALESCE(NULLIF(regexp_replace(COALESCE(p.health_check_interval, ''), '[^0-9]', '', 'g'), '')::int, 10),
       r.created_at, r.updated_at
FROM upstream_pools p
JOIN caddy_routes r ON r.id = p.route_id
JOIN lbs l ON l.id = r.lb_id
JOIN (
    SELECT p2.id,
           left(l2.name || '-' || r2.name, 128) AS base,
           ROW_NUMBER() OVER (PARTITION BY l2.project_id, l2.region_id, left(l2.name || '-' || r2.name, 128) ORDER BY r2.created_at, p2.id) AS dup
    FROM upstream_pools p2
    JOIN caddy_routes r2 ON r2.id = p2.route_id
    JOIN lbs l2 ON l2.id = r2.lb_id
) n ON n.id = p.id;

INSERT INTO targets (id, target_group_id, server_id, ip, weight, position)
SELECT t.id, 'tg-' || substring(t.pool_id FROM 6), '',
       regexp_replace(regexp_replace(t.dial, ':[0-9]+$', ''), '^\[(.*)\]$', '\1'),
       t.weight, t.position
FROM upstream_targets t;

UPDATE caddy_routes r
SET default_action = 'forward', default_target_group_id = 'tg-' || substring(p.id FROM 6)
FROM upstream_pools p
WHERE p.route_id = r.id;

DROP TABLE upstream_targets;
DROP TABLE upstream_pools;
