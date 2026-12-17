CREATE TABLE IF NOT EXISTS inbound_groups (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS inbound_group_members (
    group_id TEXT NOT NULL REFERENCES inbound_groups(id) ON DELETE CASCADE,
    inbound_id TEXT NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, inbound_id)
);

CREATE INDEX IF NOT EXISTS idx_inbound_group_members_inbound
    ON inbound_group_members(inbound_id);
