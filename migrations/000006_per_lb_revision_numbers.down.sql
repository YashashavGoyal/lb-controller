-- 000006_per_lb_revision_numbers.down.sql
-- Back to one shared sequence. It restarts above every existing number so new revisions
-- stay unique; the per-LB unique index goes, since old rows may repeat numbers across LBs.

CREATE INDEX IF NOT EXISTS idx_config_revisions_number ON config_revisions(revision_number DESC);
CREATE INDEX IF NOT EXISTS idx_config_revisions_lb_number ON config_revisions(lb_id, revision_number DESC);
DROP INDEX IF EXISTS uq_config_revisions_lb_number;

SELECT setval(pg_get_serial_sequence('config_revisions', 'revision_number'),
    GREATEST((SELECT COALESCE(MAX(revision_number), 0) FROM config_revisions),
             (SELECT last_value FROM config_revisions_revision_number_seq)));
ALTER TABLE config_revisions ALTER COLUMN revision_number
    SET DEFAULT nextval(pg_get_serial_sequence('config_revisions', 'revision_number'));

ALTER TABLE lbs DROP COLUMN IF EXISTS revision_counter;
