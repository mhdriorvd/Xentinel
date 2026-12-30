CREATE TABLE IF NOT EXISTS admins (
    id UUID PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('super_admin', 'it_operator', 'auditor')),
    active BOOLEAN NOT NULL DEFAULT TRUE,
    totp_secret TEXT NULL,
    last_login_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS admins_email_lower_idx
    ON admins (LOWER(email));

CREATE TABLE IF NOT EXISTS admin_sessions (
    token_hash TEXT PRIMARY KEY,
    admin_id UUID NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS admin_sessions_admin_id_idx
    ON admin_sessions (admin_id);
CREATE INDEX IF NOT EXISTS admin_sessions_expires_at_idx
    ON admin_sessions (expires_at);

CREATE TABLE IF NOT EXISTS device_groups (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    description TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO device_groups (id, name, description)
VALUES
    ('00000000-0000-0000-0000-000000000001', 'Default', 'Standard managed Windows endpoints'),
    ('00000000-0000-0000-0000-000000000002', 'Canary', 'Early-rollout validation endpoints')
ON CONFLICT (name) DO NOTHING;

CREATE TABLE IF NOT EXISTS enrollment_tokens (
    id UUID PRIMARY KEY,
    label TEXT NOT NULL,
    token_prefix TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    group_id UUID NULL REFERENCES device_groups(id) ON DELETE SET NULL,
    max_uses INT NULL CHECK (max_uses IS NULL OR max_uses > 0),
    used_count INT NOT NULL DEFAULT 0 CHECK (used_count >= 0),
    expires_at TIMESTAMPTZ NULL,
    revoked BOOLEAN NOT NULL DEFAULT FALSE,
    created_by UUID NULL REFERENCES admins(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (max_uses IS NULL OR used_count <= max_uses)
);

CREATE TABLE IF NOT EXISTS devices (
    id UUID PRIMARY KEY,
    hardware_fingerprint TEXT NOT NULL UNIQUE,
    public_key TEXT NOT NULL,
    hostname TEXT NOT NULL,
    last_user TEXT NULL,
    os_edition TEXT NULL,
    os_build TEXT NULL,
    agent_version TEXT NULL,
    group_id UUID NULL REFERENCES device_groups(id) ON DELETE SET NULL,
    revoked BOOLEAN NOT NULL DEFAULT FALSE,
    revoked_reason TEXT NULL,
    revoked_at TIMESTAMPTZ NULL,
    screen_locked BOOLEAN NOT NULL DEFAULT FALSE,
    idle_seconds BIGINT NULL,
    last_seen_at TIMESTAMPTZ NULL,
    inventory_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS devices_group_id_idx ON devices (group_id);
CREATE INDEX IF NOT EXISTS devices_last_seen_at_idx ON devices (last_seen_at);
CREATE INDEX IF NOT EXISTS devices_revoked_idx ON devices (revoked);

CREATE TABLE IF NOT EXISTS audit_logs (
    id UUID PRIMARY KEY,
    admin_id UUID NULL REFERENCES admins(id) ON DELETE SET NULL,
    device_id UUID NULL REFERENCES devices(id) ON DELETE SET NULL,
    action TEXT NOT NULL,
    target_type TEXT NULL,
    target_id TEXT NULL,
    target_label TEXT NULL,
    detail TEXT NULL,
    ip_address TEXT NULL,
    details_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS audit_logs_created_at_idx ON audit_logs (created_at DESC);
CREATE INDEX IF NOT EXISTS audit_logs_action_idx ON audit_logs (action);
CREATE INDEX IF NOT EXISTS audit_logs_admin_id_idx ON audit_logs (admin_id);
CREATE INDEX IF NOT EXISTS audit_logs_device_id_idx ON audit_logs (device_id);

CREATE TABLE IF NOT EXISTS agent_releases (
    version TEXT PRIMARY KEY,
    sha256 TEXT NOT NULL,
    size_bytes BIGINT NOT NULL CHECK (size_bytes > 0),
    signature_b64 TEXT NOT NULL,
    channel TEXT NOT NULL DEFAULT 'canary' CHECK (channel IN ('canary', 'stable')),
    file_path TEXT NOT NULL,
    created_by UUID NULL REFERENCES admins(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS device_update_status (
    device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    version TEXT NOT NULL REFERENCES agent_releases(version) ON DELETE CASCADE,
    state TEXT NOT NULL CHECK (state IN ('pending', 'downloading', 'updated', 'rolled_back')),
    detail TEXT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (device_id, version)
);

CREATE TABLE IF NOT EXISTS shell_jobs (
    id UUID PRIMARY KEY,
    device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    admin_id UUID NULL REFERENCES admins(id) ON DELETE SET NULL,
    shell TEXT NOT NULL CHECK (shell IN ('powershell', 'cmd')),
    command TEXT NOT NULL,
    timeout_secs INT NOT NULL DEFAULT 60 CHECK (timeout_secs > 0 AND timeout_secs <= 600),
    status TEXT NOT NULL CHECK (status IN ('pending', 'running', 'completed', 'failed', 'timeout')),
    stdout TEXT NULL,
    stderr TEXT NULL,
    exit_code INT NULL,
    truncated BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ NULL
);

CREATE INDEX IF NOT EXISTS shell_jobs_device_created_idx
    ON shell_jobs (device_id, created_at DESC);
