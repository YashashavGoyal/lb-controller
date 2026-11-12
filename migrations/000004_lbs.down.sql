-- 000004_lbs.down.sql
-- Keeps only the default load balancer's data: other LBs' routes, revisions and pods are deleted.

DELETE FROM dataplane_pods WHERE lb_id <> 'default';
ALTER TABLE dataplane_pods DROP CONSTRAINT IF EXISTS dataplane_pods_pkey;
ALTER TABLE dataplane_pods DROP COLUMN IF EXISTS lb_id;
ALTER TABLE dataplane_pods ADD PRIMARY KEY (name);

DELETE FROM config_revisions WHERE lb_id <> 'default';
DROP INDEX IF EXISTS idx_config_revisions_lb_number;
ALTER TABLE config_revisions DROP COLUMN IF EXISTS lb_id;

DELETE FROM caddy_routes WHERE lb_id <> 'default';
DROP INDEX IF EXISTS idx_caddy_routes_lb;
ALTER TABLE caddy_routes DROP COLUMN IF EXISTS lb_id;

DROP TABLE IF EXISTS lbs;
