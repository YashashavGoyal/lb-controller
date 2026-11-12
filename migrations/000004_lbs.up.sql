-- 000004_lbs.up.sql
-- Multi-tenancy: every load balancer belongs to one OpenStack project in one region, and
-- routes, config revisions and pod status belong to one load balancer.
-- Rows that existed before move to the "default" load balancer, which pods without an
-- X-LB-ID header (the current test VM) keep fetching.

CREATE TABLE IF NOT EXISTS lbs (
    id          VARCHAR(64)  PRIMARY KEY,
    project_id  VARCHAR(64)  NOT NULL,
    region_id   VARCHAR(64)  NOT NULL,
    name        VARCHAR(128) NOT NULL,
    state       VARCHAR(32)  NOT NULL,
    node_id     VARCHAR(64)  NOT NULL DEFAULT '',
    server_id   VARCHAR(64)  NOT NULL DEFAULT '',
    network_id  VARCHAR(64)  NOT NULL DEFAULT '',
    port_id     VARCHAR(64)  NOT NULL DEFAULT '',
    floating_ip VARCHAR(64)  NOT NULL DEFAULT '',
    error       TEXT         NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_lbs_project_region_name ON lbs(project_id, region_id, name);

INSERT INTO lbs (id, project_id, region_id, name, state)
VALUES ('default', 'default', 'default', 'default', 'ACTIVE')
ON CONFLICT (id) DO NOTHING;

ALTER TABLE caddy_routes ADD COLUMN IF NOT EXISTS lb_id VARCHAR(64) NOT NULL DEFAULT 'default'
    REFERENCES lbs(id) ON DELETE CASCADE;
ALTER TABLE caddy_routes ALTER COLUMN lb_id DROP DEFAULT;
CREATE INDEX IF NOT EXISTS idx_caddy_routes_lb ON caddy_routes(lb_id);

ALTER TABLE config_revisions ADD COLUMN IF NOT EXISTS lb_id VARCHAR(64) NOT NULL DEFAULT 'default'
    REFERENCES lbs(id) ON DELETE CASCADE;
ALTER TABLE config_revisions ALTER COLUMN lb_id DROP DEFAULT;
CREATE INDEX IF NOT EXISTS idx_config_revisions_lb_number ON config_revisions(lb_id, revision_number DESC);

-- Pod names are only unique on one VM, so a pod is identified by its LB and name.
ALTER TABLE dataplane_pods ADD COLUMN IF NOT EXISTS lb_id VARCHAR(64) NOT NULL DEFAULT 'default'
    REFERENCES lbs(id) ON DELETE CASCADE;
ALTER TABLE dataplane_pods ALTER COLUMN lb_id DROP DEFAULT;
ALTER TABLE dataplane_pods DROP CONSTRAINT IF EXISTS dataplane_pods_pkey;
ALTER TABLE dataplane_pods ADD PRIMARY KEY (lb_id, name);
