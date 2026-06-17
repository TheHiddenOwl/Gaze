CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

CREATE TABLE batches (
    batch_id     UUID PRIMARY KEY,
    agent_id     UUID NOT NULL,
    hostname     TEXT NOT NULL,
    os_version   TEXT,
    received_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    event_count  INT NOT NULL
);

CREATE TABLE dns_events (
    event_id          UUID PRIMARY KEY,
    batch_id          UUID REFERENCES batches(batch_id),
    agent_id          UUID NOT NULL,
    hostname          TEXT NOT NULL,
    ts                TIMESTAMPTZ NOT NULL,
    pid               INT,
    process_name      TEXT,
    process_path      TEXT,
    process_sha256    TEXT,
    parent_pid        INT,
    parent_name       TEXT,
    username          TEXT,
    query_name        TEXT NOT NULL,
    query_type        TEXT NOT NULL,
    status            TEXT NOT NULL,
    response_code     INT,
    resolved_addrs    TEXT[],
    ttl_seconds       INT,
    duration_ms       INT,
    dns_server_ip     TEXT
);

CREATE TABLE connection_events (
    event_id          UUID PRIMARY KEY,
    batch_id          UUID REFERENCES batches(batch_id),
    agent_id          UUID NOT NULL,
    hostname          TEXT NOT NULL,
    ts                TIMESTAMPTZ NOT NULL,
    pid               INT,
    process_name      TEXT,
    process_path      TEXT,
    process_sha256    TEXT,
    parent_pid        INT,
    parent_name       TEXT,
    username          TEXT,
    protocol          TEXT NOT NULL,
    direction         TEXT NOT NULL,
    local_ip          TEXT NOT NULL,
    local_port        INT NOT NULL,
    remote_ip         TEXT NOT NULL,
    remote_port       INT NOT NULL,
    ip_version        SMALLINT,
    action            TEXT NOT NULL,
    wfp_filter_id     BIGINT,
    wfp_layer_id      INT
);

CREATE INDEX ON dns_events (agent_id, ts DESC);
CREATE INDEX ON dns_events (query_name);
CREATE INDEX ON dns_events (pid, ts);
CREATE INDEX ON connection_events (agent_id, ts DESC);
CREATE INDEX ON connection_events (remote_ip, remote_port);
CREATE INDEX ON connection_events (pid, ts);
