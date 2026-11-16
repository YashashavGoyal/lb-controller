-- 000006_per_lb_revision_numbers.up.sql
-- Config revision numbers count per load balancer (#1, #2, ...) instead of coming from one
-- sequence shared by every load balancer. Each lbs row holds its last-used number; the
-- controller increments it inside the publish transaction, under the per-LB change lock.
-- Existing load balancers continue from their highest number, so running pods never see
-- a number go backwards.

ALTER TABLE lbs ADD COLUMN IF NOT EXISTS revision_counter BIGINT NOT NULL DEFAULT 0;

UPDATE lbs SET revision_counter = COALESCE(
    (SELECT MAX(revision_number) FROM config_revisions c WHERE c.lb_id = lbs.id), 0);

-- Numbers are now only unique within one load balancer.
ALTER TABLE config_revisions ALTER COLUMN revision_number DROP DEFAULT;
CREATE UNIQUE INDEX IF NOT EXISTS uq_config_revisions_lb_number ON config_revisions(lb_id, revision_number);
DROP INDEX IF EXISTS idx_config_revisions_lb_number;
DROP INDEX IF EXISTS idx_config_revisions_number;
