-- 000003_dataplane_pods.up.sql
-- Data-plane pod status, shared by every controller instance.

CREATE TABLE IF NOT EXISTS dataplane_pods (
    name        TEXT PRIMARY KEY,
    revision    BIGINT NOT NULL,
    remote_addr TEXT NOT NULL DEFAULT '',
    last_seen   TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_dataplane_pods_last_seen ON dataplane_pods(last_seen);
