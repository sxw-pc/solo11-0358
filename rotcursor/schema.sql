CREATE TABLE IF NOT EXISTS streams (
    stream TEXT PRIMARY KEY,
    writer TEXT NOT NULL,
    reader TEXT NOT NULL,
    archive_officer TEXT NOT NULL,
    dispatcher TEXT NOT NULL,
    incident_officer TEXT NOT NULL,
    route_owner TEXT NOT NULL,
    risk_officer TEXT NOT NULL,
    head INTEGER NOT NULL DEFAULT 0,
    closed INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS segments (
    stream TEXT NOT NULL REFERENCES streams,
    ordinal INTEGER NOT NULL,
    fingerprint TEXT NOT NULL,
    final_size INTEGER,
    PRIMARY KEY (stream, ordinal),
    UNIQUE (stream, fingerprint)
);
CREATE TABLE IF NOT EXISTS chunks (
    stream TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    start INTEGER NOT NULL,
    stop INTEGER NOT NULL CHECK (stop > start),
    bytes_hex TEXT NOT NULL,
    PRIMARY KEY (stream, ordinal, start),
    FOREIGN KEY (stream, ordinal) REFERENCES segments
);
CREATE TABLE IF NOT EXISTS cursors (
    stream TEXT PRIMARY KEY REFERENCES streams,
    ordinal INTEGER NOT NULL DEFAULT 0,
    offset INTEGER NOT NULL DEFAULT 0,
    next_line INTEGER NOT NULL DEFAULT 1,
    pending_hex TEXT NOT NULL DEFAULT '',
    spans TEXT NOT NULL DEFAULT '[]',
    discard INTEGER NOT NULL DEFAULT 0,
    finished INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS lines (
    stream TEXT NOT NULL REFERENCES streams,
    number INTEGER NOT NULL,
    payload_hex TEXT NOT NULL,
    spans TEXT NOT NULL,
    PRIMARY KEY (stream, number)
);
CREATE TABLE IF NOT EXISTS losses (
    stream TEXT NOT NULL REFERENCES streams,
    loss_id TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    start INTEGER NOT NULL,
    stop INTEGER NOT NULL,
    reason TEXT NOT NULL,
    pending_hex TEXT NOT NULL,
    spans TEXT NOT NULL,
    PRIMARY KEY (stream, loss_id)
);
CREATE TABLE IF NOT EXISTS archive_heads (
    stream TEXT PRIMARY KEY REFERENCES streams,
    through_line INTEGER NOT NULL DEFAULT 0,
    seal_digest TEXT NOT NULL DEFAULT 'genesis'
);
CREATE TABLE IF NOT EXISTS archive_seals (
    stream TEXT NOT NULL REFERENCES streams,
    seal TEXT NOT NULL,
    start_line INTEGER NOT NULL,
    through_line INTEGER NOT NULL,
    prior_digest TEXT NOT NULL,
    seal_digest TEXT NOT NULL,
    manifest TEXT NOT NULL,
    PRIMARY KEY (stream, seal)
);
CREATE TABLE IF NOT EXISTS routes (
    stream TEXT NOT NULL REFERENCES streams,
    revision INTEGER NOT NULL,
    receiver TEXT NOT NULL,
    policy TEXT NOT NULL,
    PRIMARY KEY (stream, revision)
);
CREATE TABLE IF NOT EXISTS live_permits (
    stream TEXT NOT NULL,
    revision INTEGER NOT NULL,
    through_line INTEGER NOT NULL,
    expires INTEGER NOT NULL,
    incident TEXT NOT NULL,
    PRIMARY KEY (stream, revision),
    FOREIGN KEY (stream, revision) REFERENCES routes
);
CREATE TABLE IF NOT EXISTS shipment_heads (
    stream TEXT PRIMARY KEY REFERENCES streams,
    through_line INTEGER NOT NULL DEFAULT 0,
    logical_tick INTEGER NOT NULL DEFAULT 0,
    open_batch TEXT
);
CREATE TABLE IF NOT EXISTS handoffs (
    stream TEXT NOT NULL REFERENCES streams,
    batch TEXT NOT NULL,
    revision INTEGER NOT NULL,
    start_line INTEGER NOT NULL,
    through_line INTEGER NOT NULL,
    manifest_digest TEXT NOT NULL,
    basis TEXT NOT NULL,
    receiver TEXT NOT NULL,
    fence INTEGER NOT NULL,
    lease_until INTEGER NOT NULL,
    state TEXT NOT NULL,
    PRIMARY KEY (stream, batch)
);
CREATE TABLE IF NOT EXISTS shipment_receipts (
    stream TEXT NOT NULL,
    batch TEXT NOT NULL,
    fence INTEGER NOT NULL,
    receiver TEXT NOT NULL,
    manifest_digest TEXT NOT NULL,
    tick INTEGER NOT NULL,
    PRIMARY KEY (stream, batch),
    FOREIGN KEY (stream, batch) REFERENCES handoffs
);
CREATE TABLE IF NOT EXISTS preservation_policies (
    stream TEXT PRIMARY KEY REFERENCES streams,
    cutoff TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS oversize_cases (
    stream TEXT NOT NULL,
    loss_id TEXT NOT NULL,
    cutoff TEXT NOT NULL,
    quarantine_seq INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    offset INTEGER NOT NULL,
    spans TEXT NOT NULL,
    pending_hex TEXT NOT NULL,
    state TEXT NOT NULL,
    reason TEXT,
    seal TEXT,
    PRIMARY KEY (stream, loss_id),
    FOREIGN KEY (stream, loss_id) REFERENCES losses
);
CREATE TABLE IF NOT EXISTS oversize_evidence (
    stream TEXT NOT NULL,
    loss_id TEXT NOT NULL,
    point TEXT NOT NULL,
    runtime_seq INTEGER NOT NULL,
    segments TEXT NOT NULL,
    journal_seq INTEGER NOT NULL,
    PRIMARY KEY (stream, loss_id, point),
    FOREIGN KEY (stream, loss_id) REFERENCES losses
);
CREATE TABLE IF NOT EXISTS preservation_pieces (
    stream TEXT NOT NULL,
    loss_id TEXT NOT NULL,
    payload_hex TEXT NOT NULL,
    spans TEXT NOT NULL,
    byte_length INTEGER NOT NULL,
    piece_digest TEXT NOT NULL,
    newline_ordinal INTEGER NOT NULL,
    newline_offset INTEGER NOT NULL,
    journal_seq INTEGER NOT NULL,
    PRIMARY KEY (stream, loss_id),
    FOREIGN KEY (stream, loss_id) REFERENCES losses
);
CREATE TABLE IF NOT EXISTS seal_preservation (
    stream TEXT NOT NULL,
    seal TEXT NOT NULL,
    loss_id TEXT NOT NULL,
    outcome TEXT NOT NULL,
    reason TEXT,
    piece_digest TEXT,
    PRIMARY KEY (stream, seal, loss_id),
    FOREIGN KEY (stream, seal) REFERENCES archive_seals
);
