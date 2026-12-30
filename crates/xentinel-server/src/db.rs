use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use xentinel_protocol::messages::{HardwareInventory, ShellKind, ShellResult};

use crate::auth::{hash_password, AdminRole};

#[derive(Clone)]
pub struct Db {
    pool: PgPool,
}

#[derive(Debug, Clone, FromRow)]
pub struct AdminRow {
    pub id: Uuid,
    pub email: String,
    pub display_name: String,
    pub password_hash: String,
    pub role: String,
    pub active: bool,
    pub created_at: DateTime<Utc>,
    pub last_login_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, FromRow)]
pub struct AuditLogRow {
    pub id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub actor_email: Option<String>,
    pub actor_role: Option<String>,
    pub action: String,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub target_label: Option<String>,
    pub detail: Option<String>,
    pub ip_address: Option<String>,
}

pub struct NewAuditLog<'a> {
    pub admin_id: Option<Uuid>,
    pub device_id: Option<Uuid>,
    pub action: &'a str,
    pub target_type: Option<&'a str>,
    pub target_id: Option<&'a str>,
    pub target_label: Option<&'a str>,
    pub detail: Option<&'a str>,
    pub ip_address: Option<&'a str>,
    pub details_json: Value,
}

impl Db {
    pub async fn connect(database_url: &str) -> Result<Self, sqlx::Error> {
        let pool = PgPoolOptions::new()
            .max_connections(16)
            .connect(database_url)
            .await?;
        Ok(Self { pool })
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    pub async fn migrate(&self) -> Result<(), sqlx::migrate::MigrateError> {
        sqlx::migrate!("./migrations").run(&self.pool).await
    }

    /// Inserts the initial SuperAdmin only if the `admins` table is empty.
    pub async fn bootstrap_super_admin(
        &self,
        email: &str,
        password: &str,
        display_name: &str,
    ) -> anyhow::Result<bool> {
        let normalized_email = email.trim().to_ascii_lowercase();
        let trimmed_name = display_name.trim();
        if normalized_email.is_empty() || password.is_empty() {
            return Ok(false);
        }

        let mut tx = self.pool.begin().await?;
        // Serialize concurrent startups bootstrapping into an empty table.
        sqlx::query("SELECT pg_advisory_xact_lock(72839104512)")
            .execute(&mut *tx)
            .await?;

        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM admins")
            .fetch_one(&mut *tx)
            .await?;
        if count > 0 {
            tx.commit().await?;
            return Ok(false);
        }

        let password_hash =
            hash_password(password).map_err(|err| anyhow::anyhow!("password hash failed: {err}"))?;
        let admin_id = Uuid::new_v4();

        sqlx::query(
            "INSERT INTO admins (id, email, display_name, password_hash, role, active)
             VALUES ($1, $2, $3, $4, $5, TRUE)",
        )
        .bind(admin_id)
        .bind(&normalized_email)
        .bind(if trimmed_name.is_empty() {
            "Super Admin"
        } else {
            trimmed_name
        })
        .bind(&password_hash)
        .bind(AdminRole::SuperAdmin.as_db_str())
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(true)
    }
}

/// Strictly append-only audit log writer. Never updates or deletes existing rows.
pub async fn append_audit_log(pool: &PgPool, entry: NewAuditLog<'_>) -> Result<Uuid, sqlx::Error> {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO audit_logs
            (id, admin_id, device_id, action, target_type, target_id, target_label, detail, ip_address, details_json)
         VALUES
            ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(id)
    .bind(entry.admin_id)
    .bind(entry.device_id)
    .bind(entry.action)
    .bind(entry.target_type)
    .bind(entry.target_id)
    .bind(entry.target_label)
    .bind(entry.detail)
    .bind(entry.ip_address)
    .bind(entry.details_json)
    .execute(pool)
    .await?;
    Ok(id)
}

pub async fn find_admin_by_email(pool: &PgPool, email: &str) -> Result<Option<AdminRow>, sqlx::Error> {
    sqlx::query_as::<_, AdminRow>(
        "SELECT id, email, display_name, password_hash, role, active, created_at, last_login_at
         FROM admins
         WHERE LOWER(email) = LOWER($1)",
    )
    .bind(email.trim())
    .fetch_optional(pool)
    .await
}

pub async fn create_admin_session(
    pool: &PgPool,
    token_hash: &str,
    admin_id: Uuid,
    expires_at: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO admin_sessions (token_hash, admin_id, expires_at)
         VALUES ($1, $2, $3)",
    )
    .bind(token_hash)
    .bind(admin_id)
    .bind(expires_at)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn delete_admin_session(pool: &PgPool, token_hash: &str) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar::<_, Uuid>(
        "DELETE FROM admin_sessions WHERE token_hash = $1 RETURNING admin_id",
    )
    .bind(token_hash)
    .fetch_optional(pool)
    .await
}

pub async fn find_active_admin_by_session_hash(
    pool: &PgPool,
    token_hash: &str,
) -> Result<Option<AdminRow>, sqlx::Error> {
    sqlx::query_as::<_, AdminRow>(
        "SELECT a.id, a.email, a.display_name, a.password_hash, a.role, a.active, a.created_at, a.last_login_at
         FROM admin_sessions s
         INNER JOIN admins a ON a.id = s.admin_id
         WHERE s.token_hash = $1
           AND s.expires_at > NOW()
           AND a.active = TRUE",
    )
    .bind(token_hash)
    .fetch_optional(pool)
    .await
}

pub async fn mark_admin_login(pool: &PgPool, admin_id: Uuid) -> Result<DateTime<Utc>, sqlx::Error> {
    sqlx::query_scalar::<_, DateTime<Utc>>(
        "UPDATE admins SET last_login_at = NOW() WHERE id = $1 RETURNING last_login_at",
    )
    .bind(admin_id)
    .fetch_one(pool)
    .await
}

pub async fn list_admins(pool: &PgPool) -> Result<Vec<AdminRow>, sqlx::Error> {
    sqlx::query_as::<_, AdminRow>(
        "SELECT id, email, display_name, password_hash, role, active, created_at, last_login_at
         FROM admins
         ORDER BY created_at ASC",
    )
    .fetch_all(pool)
    .await
}

pub async fn insert_admin(
    pool: &PgPool,
    email: &str,
    display_name: &str,
    password_hash: &str,
    role: AdminRole,
) -> Result<AdminRow, sqlx::Error> {
    let id = Uuid::new_v4();
    sqlx::query_as::<_, AdminRow>(
        "INSERT INTO admins (id, email, display_name, password_hash, role, active)
         VALUES ($1, $2, $3, $4, $5, TRUE)
         RETURNING id, email, display_name, password_hash, role, active, created_at, last_login_at",
    )
    .bind(id)
    .bind(email)
    .bind(display_name)
    .bind(password_hash)
    .bind(role.as_db_str())
    .fetch_one(pool)
    .await
}

pub async fn list_audit_logs(pool: &PgPool, limit: i64) -> Result<Vec<AuditLogRow>, sqlx::Error> {
    sqlx::query_as::<_, AuditLogRow>(
        "SELECT
            l.id,
            l.created_at AS timestamp,
            a.email AS actor_email,
            a.role AS actor_role,
            l.action,
            l.target_type,
            l.target_id,
            COALESCE(l.target_label, d.hostname) AS target_label,
            l.detail,
            l.ip_address
         FROM audit_logs l
         LEFT JOIN admins a ON a.id = l.admin_id
         LEFT JOIN devices d ON d.id = l.device_id
         ORDER BY l.created_at DESC
         LIMIT $1",
    )
    .bind(limit)
    .fetch_all(pool)
    .await
}

pub async fn device_counts(pool: &PgPool) -> Result<(i64, i64), sqlx::Error> {
    sqlx::query_as::<_, (i64, i64)>(
        "SELECT
            COUNT(*) FILTER (WHERE revoked = FALSE AND last_seen_at > NOW() - INTERVAL '2 minutes'),
            COUNT(*)
         FROM devices",
    )
    .fetch_one(pool)
    .await
}

pub const DEFAULT_DEVICE_GROUP_ID: Uuid = Uuid::from_u128(1);

pub fn is_system_device_group(id: Uuid) -> bool {
    id == DEFAULT_DEVICE_GROUP_ID || id == CANARY_DEVICE_GROUP_ID
}

#[derive(Debug, Clone, FromRow)]
pub struct DeviceGroupRow {
    pub id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub device_count: i64,
    pub token_count: i64,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, FromRow)]
pub struct EnrollmentTokenRow {
    pub id: Uuid,
    pub label: String,
    pub token_prefix: String,
    pub group_id: Option<Uuid>,
    pub group_name: Option<String>,
    pub max_uses: Option<i32>,
    pub used_count: i32,
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked: bool,
    pub created_by: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, FromRow)]
pub struct DeviceRow {
    pub id: Uuid,
    pub hardware_fingerprint: String,
    pub public_key: String,
    pub hostname: String,
    pub last_user: Option<String>,
    pub os_edition: Option<String>,
    pub os_build: Option<String>,
    pub agent_version: Option<String>,
    pub group_id: Option<Uuid>,
    pub group_name: Option<String>,
    pub revoked: bool,
    pub revoked_reason: Option<String>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub screen_locked: bool,
    pub idle_seconds: Option<i64>,
    pub last_seen_at: Option<DateTime<Utc>>,
    pub inventory_json: Value,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, FromRow)]
pub struct DeviceAuthRow {
    pub id: Uuid,
    pub public_key: String,
    pub revoked: bool,
}

#[derive(Debug)]
pub enum EnrollTxError {
    InvalidToken(&'static str),
    Db(sqlx::Error),
}

impl From<sqlx::Error> for EnrollTxError {
    fn from(err: sqlx::Error) -> Self {
        Self::Db(err)
    }
}

pub struct EnrollParams<'a> {
    pub token_hash: &'a str,
    pub hardware_fingerprint: &'a str,
    pub public_key_b64: &'a str,
    pub hostname: &'a str,
    pub agent_version: &'a str,
    pub last_user: Option<&'a str>,
    pub os_edition: Option<&'a str>,
    pub os_build: Option<&'a str>,
    pub inventory_json: Option<&'a Value>,
    pub ip_address: &'a str,
}

pub struct EnrollOutcome {
    pub device_id: Uuid,
    pub rotated_existing: bool,
}

pub async fn list_device_groups(pool: &PgPool) -> Result<Vec<DeviceGroupRow>, sqlx::Error> {
    sqlx::query_as::<_, DeviceGroupRow>(
        "SELECT g.id, g.name, g.description,
                (SELECT COUNT(*) FROM devices d WHERE d.group_id = g.id) AS device_count,
                (SELECT COUNT(*) FROM enrollment_tokens t
                 WHERE t.group_id = g.id AND t.revoked = FALSE) AS token_count,
                g.created_at
         FROM device_groups g
         ORDER BY LOWER(g.name) ASC",
    )
    .fetch_all(pool)
    .await
}

pub async fn find_device_group(
    pool: &PgPool,
    group_id: Uuid,
) -> Result<Option<DeviceGroupRow>, sqlx::Error> {
    sqlx::query_as::<_, DeviceGroupRow>(
        "SELECT g.id, g.name, g.description,
                (SELECT COUNT(*) FROM devices d WHERE d.group_id = g.id) AS device_count,
                (SELECT COUNT(*) FROM enrollment_tokens t
                 WHERE t.group_id = g.id AND t.revoked = FALSE) AS token_count,
                g.created_at
         FROM device_groups g
         WHERE g.id = $1",
    )
    .bind(group_id)
    .fetch_optional(pool)
    .await
}

pub async fn find_device_group_by_name_ci(
    pool: &PgPool,
    name: &str,
) -> Result<Option<DeviceGroupRow>, sqlx::Error> {
    sqlx::query_as::<_, DeviceGroupRow>(
        "SELECT g.id, g.name, g.description,
                (SELECT COUNT(*) FROM devices d WHERE d.group_id = g.id) AS device_count,
                (SELECT COUNT(*) FROM enrollment_tokens t
                 WHERE t.group_id = g.id AND t.revoked = FALSE) AS token_count,
                g.created_at
         FROM device_groups g
         WHERE LOWER(g.name) = LOWER($1)",
    )
    .bind(name)
    .fetch_optional(pool)
    .await
}

pub async fn insert_device_group(
    pool: &PgPool,
    name: &str,
    description: Option<&str>,
) -> Result<DeviceGroupRow, sqlx::Error> {
    let id = Uuid::new_v4();
    sqlx::query_as::<_, DeviceGroupRow>(
        "INSERT INTO device_groups (id, name, description)
         VALUES ($1, $2, $3)
         RETURNING id, name, description, 0::BIGINT AS device_count, 0::BIGINT AS token_count, created_at",
    )
    .bind(id)
    .bind(name)
    .bind(description)
    .fetch_one(pool)
    .await
}

pub async fn delete_device_group(
    pool: &PgPool,
    group_id: Uuid,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar::<_, String>(
        "DELETE FROM device_groups WHERE id = $1 RETURNING name",
    )
    .bind(group_id)
    .fetch_optional(pool)
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn insert_enrollment_token(
    pool: &PgPool,
    label: &str,
    token_prefix: &str,
    token_hash: &str,
    group_id: Option<Uuid>,
    max_uses: Option<i32>,
    expires_at: Option<DateTime<Utc>>,
    created_by_id: Uuid,
) -> Result<EnrollmentTokenRow, sqlx::Error> {
    let id = Uuid::new_v4();
    sqlx::query_as::<_, EnrollmentTokenRow>(
        "WITH inserted AS (
            INSERT INTO enrollment_tokens
                (id, label, token_prefix, token_hash, group_id, max_uses, expires_at, created_by)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            RETURNING id, label, token_prefix, group_id, max_uses, used_count, expires_at, revoked, created_by, created_at
         )
         SELECT i.id, i.label, i.token_prefix, i.group_id, g.name AS group_name,
                i.max_uses, i.used_count, i.expires_at, i.revoked,
                a.email AS created_by, i.created_at
         FROM inserted i
         LEFT JOIN device_groups g ON g.id = i.group_id
         LEFT JOIN admins a ON a.id = i.created_by",
    )
    .bind(id)
    .bind(label)
    .bind(token_prefix)
    .bind(token_hash)
    .bind(group_id)
    .bind(max_uses)
    .bind(expires_at)
    .bind(created_by_id)
    .fetch_one(pool)
    .await
}

pub async fn list_enrollment_tokens(pool: &PgPool) -> Result<Vec<EnrollmentTokenRow>, sqlx::Error> {
    sqlx::query_as::<_, EnrollmentTokenRow>(
        "SELECT t.id, t.label, t.token_prefix, t.group_id, g.name AS group_name,
                t.max_uses, t.used_count, t.expires_at, t.revoked,
                a.email AS created_by, t.created_at
         FROM enrollment_tokens t
         LEFT JOIN device_groups g ON g.id = t.group_id
         LEFT JOIN admins a ON a.id = t.created_by
         ORDER BY t.created_at DESC",
    )
    .fetch_all(pool)
    .await
}

pub async fn revoke_enrollment_token(
    pool: &PgPool,
    token_id: Uuid,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar::<_, String>(
        "UPDATE enrollment_tokens SET revoked = TRUE WHERE id = $1 RETURNING label",
    )
    .bind(token_id)
    .fetch_optional(pool)
    .await
}

/// Validates and consumes an enrollment token atomically (`FOR UPDATE`), upserts the
/// device by `hardware_fingerprint` (rotating `public_key` on reinstall without
/// duplicating the device), and writes `device_enrolled` to `audit_logs`.
pub async fn enroll_device_tx(
    pool: &PgPool,
    params: EnrollParams<'_>,
) -> Result<EnrollOutcome, EnrollTxError> {
    let mut tx = pool.begin().await?;

    #[derive(FromRow)]
    struct LockedToken {
        id: Uuid,
        label: String,
        group_id: Option<Uuid>,
        max_uses: Option<i32>,
        used_count: i32,
        expires_at: Option<DateTime<Utc>>,
        revoked: bool,
    }

    let token = sqlx::query_as::<_, LockedToken>(
        "SELECT id, label, group_id, max_uses, used_count, expires_at, revoked
         FROM enrollment_tokens
         WHERE token_hash = $1
         FOR UPDATE",
    )
    .bind(params.token_hash)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(EnrollTxError::InvalidToken(
        "Token enrollment tidak valid.",
    ))?;

    if token.revoked {
        return Err(EnrollTxError::InvalidToken(
            "Token enrollment sudah dicabut.",
        ));
    }
    if let Some(exp) = token.expires_at {
        if exp <= Utc::now() {
            return Err(EnrollTxError::InvalidToken(
                "Token enrollment sudah kedaluwarsa.",
            ));
        }
    }
    if let Some(max_uses) = token.max_uses {
        if token.used_count >= max_uses {
            return Err(EnrollTxError::InvalidToken(
                "Kuota penggunaan token enrollment sudah habis.",
            ));
        }
    }

    let new_id = Uuid::new_v4();
    let group_id = token.group_id;
    let has_inventory = params.inventory_json.is_some();
    let inv_value = params
        .inventory_json
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));

    let (device_id, rotated_existing): (Uuid, bool) = sqlx::query_as(
        "INSERT INTO devices (
            id, hardware_fingerprint, public_key, hostname, last_user,
            os_edition, os_build, agent_version, group_id, revoked,
            revoked_reason, revoked_at, last_seen_at, inventory_json
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, FALSE, NULL, NULL, NOW(), $10)
         ON CONFLICT (hardware_fingerprint) DO UPDATE SET
            public_key = EXCLUDED.public_key,
            hostname = EXCLUDED.hostname,
            last_user = COALESCE(EXCLUDED.last_user, devices.last_user),
            os_edition = COALESCE(EXCLUDED.os_edition, devices.os_edition),
            os_build = COALESCE(EXCLUDED.os_build, devices.os_build),
            agent_version = EXCLUDED.agent_version,
            group_id = COALESCE(EXCLUDED.group_id, devices.group_id),
            revoked = FALSE,
            revoked_reason = NULL,
            revoked_at = NULL,
            last_seen_at = NOW(),
            inventory_json = CASE WHEN $11 THEN EXCLUDED.inventory_json ELSE devices.inventory_json END
         RETURNING id, (xmax <> 0) AS rotated_existing",
    )
    .bind(new_id)
    .bind(params.hardware_fingerprint)
    .bind(params.public_key_b64)
    .bind(params.hostname)
    .bind(params.last_user)
    .bind(params.os_edition)
    .bind(params.os_build)
    .bind(params.agent_version)
    .bind(group_id)
    .bind(&inv_value)
    .bind(has_inventory)
    .fetch_one(&mut *tx)
    .await?;

    sqlx::query("UPDATE enrollment_tokens SET used_count = used_count + 1 WHERE id = $1")
        .bind(token.id)
        .execute(&mut *tx)
        .await?;

    let detail = if rotated_existing {
        "re-enrolled existing device (public key rotated)"
    } else {
        "new device enrolled"
    };
    let audit_id = Uuid::new_v4();
    let details_json = serde_json::json!({
        "token_id": token.id,
        "token_label": token.label,
        "group_id": group_id,
        "hardware_fingerprint": params.hardware_fingerprint,
        "rotated_existing": rotated_existing,
        "agent_version": params.agent_version,
    });
    sqlx::query(
        "INSERT INTO audit_logs
            (id, admin_id, device_id, action, target_type, target_id, target_label, detail, ip_address, details_json)
         VALUES ($1, NULL, $2, 'device_enrolled', 'device', $3, $4, $5, $6, $7)",
    )
    .bind(audit_id)
    .bind(device_id)
    .bind(device_id.to_string())
    .bind(params.hostname)
    .bind(detail)
    .bind(params.ip_address)
    .bind(details_json)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(EnrollOutcome {
        device_id,
        rotated_existing,
    })
}

pub async fn find_device_auth(
    pool: &PgPool,
    device_id: Uuid,
) -> Result<Option<DeviceAuthRow>, sqlx::Error> {
    sqlx::query_as::<_, DeviceAuthRow>(
        "SELECT id, public_key, revoked FROM devices WHERE id = $1",
    )
    .bind(device_id)
    .fetch_optional(pool)
    .await
}

pub async fn is_device_revoked(pool: &PgPool, device_id: Uuid) -> Result<Option<bool>, sqlx::Error> {
    sqlx::query_scalar::<_, bool>("SELECT revoked FROM devices WHERE id = $1")
        .bind(device_id)
        .fetch_optional(pool)
        .await
}

pub async fn list_devices(pool: &PgPool) -> Result<Vec<DeviceRow>, sqlx::Error> {
    sqlx::query_as::<_, DeviceRow>(
        "SELECT d.id, d.hardware_fingerprint, d.public_key, d.hostname, d.last_user,
                d.os_edition, d.os_build, d.agent_version, d.group_id, g.name AS group_name,
                d.revoked, d.revoked_reason, d.revoked_at, d.screen_locked,
                d.idle_seconds, d.last_seen_at, d.inventory_json, d.created_at
         FROM devices d
         LEFT JOIN device_groups g ON g.id = d.group_id
         ORDER BY d.hostname ASC, d.created_at DESC",
    )
    .fetch_all(pool)
    .await
}

pub async fn find_device(pool: &PgPool, device_id: Uuid) -> Result<Option<DeviceRow>, sqlx::Error> {
    sqlx::query_as::<_, DeviceRow>(
        "SELECT d.id, d.hardware_fingerprint, d.public_key, d.hostname, d.last_user,
                d.os_edition, d.os_build, d.agent_version, d.group_id, g.name AS group_name,
                d.revoked, d.revoked_reason, d.revoked_at, d.screen_locked,
                d.idle_seconds, d.last_seen_at, d.inventory_json, d.created_at
         FROM devices d
         LEFT JOIN device_groups g ON g.id = d.group_id
         WHERE d.id = $1",
    )
    .bind(device_id)
    .fetch_optional(pool)
    .await
}

pub async fn update_device_group(
    pool: &PgPool,
    device_id: Uuid,
    group_id: Option<Uuid>,
) -> Result<Option<DeviceRow>, sqlx::Error> {
    let updated = sqlx::query_scalar::<_, Uuid>(
        "UPDATE devices SET group_id = $2 WHERE id = $1 RETURNING id",
    )
    .bind(device_id)
    .bind(group_id)
    .fetch_optional(pool)
    .await?;

    if updated.is_none() {
        return Ok(None);
    }
    find_device(pool, device_id).await
}

pub async fn revoke_device(
    pool: &PgPool,
    device_id: Uuid,
    reason: Option<&str>,
) -> Result<Option<DeviceRow>, sqlx::Error> {
    let updated = sqlx::query_scalar::<_, Uuid>(
        "UPDATE devices
         SET revoked = TRUE, revoked_reason = $2, revoked_at = NOW()
         WHERE id = $1
         RETURNING id",
    )
    .bind(device_id)
    .bind(reason)
    .fetch_optional(pool)
    .await?;

    if updated.is_none() {
        return Ok(None);
    }
    find_device(pool, device_id).await
}

pub async fn mark_device_seen(pool: &PgPool, device_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE devices SET last_seen_at = NOW() WHERE id = $1 AND revoked = FALSE")
        .bind(device_id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn update_device_heartbeat(
    pool: &PgPool,
    device_id: Uuid,
    agent_version: &str,
    active_user: Option<&str>,
    screen_locked: bool,
    idle_seconds: u64,
    uptime_seconds: u64,
) -> Result<(), sqlx::Error> {
    let idle_i64 = i64::try_from(idle_seconds).unwrap_or(i64::MAX);
    let uptime_patch = serde_json::json!({ "uptime_seconds": uptime_seconds });
    sqlx::query(
        "UPDATE devices
         SET agent_version = $2,
             last_user = COALESCE($3, last_user),
             screen_locked = $4,
             idle_seconds = $5,
             last_seen_at = NOW(),
             inventory_json = inventory_json || $6
         WHERE id = $1 AND revoked = FALSE",
    )
    .bind(device_id)
    .bind(agent_version)
    .bind(active_user)
    .bind(screen_locked)
    .bind(idle_i64)
    .bind(uptime_patch)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn update_device_inventory(
    pool: &PgPool,
    device_id: Uuid,
    inv: &HardwareInventory,
) -> Result<(), sqlx::Error> {
    let inventory_json = serde_json::to_value(inv).unwrap_or_else(|_| serde_json::json!({}));
    sqlx::query(
        "UPDATE devices
         SET hostname = $2,
             last_user = COALESCE($3, last_user),
             os_edition = $4,
             os_build = $5,
             agent_version = $6,
             inventory_json = $7,
             last_seen_at = NOW()
         WHERE id = $1 AND revoked = FALSE",
    )
    .bind(device_id)
    .bind(&inv.hostname)
    .bind(inv.last_user.as_deref())
    .bind(&inv.os_edition)
    .bind(&inv.os_build)
    .bind(&inv.agent_version)
    .bind(inventory_json)
    .execute(pool)
    .await?;
    Ok(())
}

pub const MAX_SHELL_OUTPUT_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, FromRow)]
pub struct ShellJobRow {
    pub id: Uuid,
    pub device_id: Uuid,
    pub shell: String,
    pub command: String,
    pub status: String,
    pub stdout: Option<String>,
    pub stderr: Option<String>,
    pub exit_code: Option<i32>,
    pub truncated: bool,
    pub created_by: Option<String>,
    pub created_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
}

fn shell_kind_to_db(shell: ShellKind) -> &'static str {
    match shell {
        ShellKind::PowerShell => "powershell",
        ShellKind::Cmd => "cmd",
    }
}

pub fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> (&str, bool) {
    if s.len() <= max_bytes {
        return (s, false);
    }
    let mut end = max_bytes;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    (&s[..end], true)
}

pub async fn insert_shell_job(
    pool: &PgPool,
    device_id: Uuid,
    admin_id: Uuid,
    shell: ShellKind,
    command: &str,
    timeout_secs: i32,
) -> Result<ShellJobRow, sqlx::Error> {
    let id = Uuid::new_v4();
    sqlx::query_as::<_, ShellJobRow>(
        "WITH inserted AS (
            INSERT INTO shell_jobs (id, device_id, admin_id, shell, command, timeout_secs, status)
            VALUES ($1, $2, $3, $4, $5, $6, 'running')
            RETURNING id, device_id, admin_id, shell, command, status, stdout, stderr,
                      exit_code, truncated, created_at, completed_at
         )
         SELECT i.id, i.device_id, i.shell, i.command, i.status, i.stdout, i.stderr,
                i.exit_code, i.truncated, a.email AS created_by, i.created_at, i.completed_at
         FROM inserted i
         LEFT JOIN admins a ON a.id = i.admin_id",
    )
    .bind(id)
    .bind(device_id)
    .bind(admin_id)
    .bind(shell_kind_to_db(shell))
    .bind(command)
    .bind(timeout_secs)
    .fetch_one(pool)
    .await
}

pub async fn list_shell_jobs_for_device(
    pool: &PgPool,
    device_id: Uuid,
    limit: i64,
) -> Result<Vec<ShellJobRow>, sqlx::Error> {
    sqlx::query_as::<_, ShellJobRow>(
        "SELECT j.id, j.device_id, j.shell, j.command, j.status, j.stdout, j.stderr,
                j.exit_code, j.truncated, a.email AS created_by, j.created_at, j.completed_at
         FROM shell_jobs j
         LEFT JOIN admins a ON a.id = j.admin_id
         WHERE j.device_id = $1
         ORDER BY j.created_at DESC
         LIMIT $2",
    )
    .bind(device_id)
    .bind(limit)
    .fetch_all(pool)
    .await
}

pub async fn fail_shell_job(
    pool: &PgPool,
    job_id: Uuid,
    message: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE shell_jobs
         SET status = 'failed', stderr = $2, completed_at = NOW()
         WHERE id = $1 AND status IN ('pending', 'running')",
    )
    .bind(job_id)
    .bind(message)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn append_shell_job_chunk(
    pool: &PgPool,
    device_id: Uuid,
    job_id: Uuid,
    is_stderr: bool,
    chunk: &str,
    max_bytes: usize,
) -> Result<(), sqlx::Error> {
    if chunk.is_empty() {
        return Ok(());
    }

    let mut tx = pool.begin().await?;
    let current = sqlx::query_as::<_, (String, Option<String>, Option<String>, bool)>(
        "SELECT status, stdout, stderr, truncated
         FROM shell_jobs
         WHERE id = $1 AND device_id = $2
         FOR UPDATE",
    )
    .bind(job_id)
    .bind(device_id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some((status, stdout, stderr, already_truncated)) = current else {
        return Ok(());
    };
    if status != "pending" && status != "running" {
        return Ok(());
    }

    let used = stdout.as_deref().map_or(0, str::len) + stderr.as_deref().map_or(0, str::len);
    let remaining = max_bytes.saturating_sub(used);
    if remaining == 0 {
        if !already_truncated {
            sqlx::query("UPDATE shell_jobs SET truncated = TRUE WHERE id = $1")
                .bind(job_id)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        return Ok(());
    }

    let (slice, clipped) = truncate_utf8_bytes(chunk, remaining);
    let truncated = already_truncated || clipped;
    if is_stderr {
        let mut next = stderr.unwrap_or_default();
        next.push_str(slice);
        sqlx::query("UPDATE shell_jobs SET stderr = $2, truncated = $3 WHERE id = $1")
            .bind(job_id)
            .bind(next)
            .bind(truncated)
            .execute(&mut *tx)
            .await?;
    } else {
        let mut next = stdout.unwrap_or_default();
        next.push_str(slice);
        sqlx::query("UPDATE shell_jobs SET stdout = $2, truncated = $3 WHERE id = $1")
            .bind(job_id)
            .bind(next)
            .bind(truncated)
            .execute(&mut *tx)
            .await?;
    }

    tx.commit().await?;
    Ok(())
}

pub async fn complete_shell_job(
    pool: &PgPool,
    device_id: Uuid,
    result: &ShellResult,
    max_bytes: usize,
) -> Result<(), sqlx::Error> {
    let status = if result.timed_out {
        "timeout"
    } else if result.exit_code == Some(0) {
        "completed"
    } else {
        "failed"
    };

    let mut tx = pool.begin().await?;
    let current = sqlx::query_as::<_, (String, Option<String>, Option<String>, bool)>(
        "SELECT status, stdout, stderr, truncated
         FROM shell_jobs
         WHERE id = $1 AND device_id = $2
         FOR UPDATE",
    )
    .bind(result.job_id)
    .bind(device_id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some((cur_status, existing_stdout, existing_stderr, already_truncated)) = current else {
        return Ok(());
    };
    if cur_status != "pending" && cur_status != "running" {
        return Ok(());
    }

    let raw_stdout = if result.stdout.is_empty() {
        existing_stdout.as_deref().unwrap_or("")
    } else {
        result.stdout.as_str()
    };
    let raw_stderr = if result.stderr.is_empty() {
        existing_stderr.as_deref().unwrap_or("")
    } else {
        result.stderr.as_str()
    };

    // Enforce a single combined byte cap across stdout + stderr (never 2 MiB each).
    let (stdout_capped, out_clipped) = truncate_utf8_bytes(raw_stdout, max_bytes);
    let stderr_budget = max_bytes.saturating_sub(stdout_capped.len());
    let (stderr_capped, err_clipped) = truncate_utf8_bytes(raw_stderr, stderr_budget);
    let truncated = already_truncated || result.truncated || out_clipped || err_clipped;

    let final_stdout = (!stdout_capped.is_empty()).then_some(stdout_capped);
    let final_stderr = (!stderr_capped.is_empty()).then_some(stderr_capped);

    sqlx::query(
        "UPDATE shell_jobs
         SET status = $3,
             stdout = $4,
             stderr = $5,
             exit_code = $6,
             truncated = $7,
             completed_at = $8
         WHERE id = $1 AND device_id = $2 AND status IN ('pending', 'running')",
    )
    .bind(result.job_id)
    .bind(device_id)
    .bind(status)
    .bind(final_stdout)
    .bind(final_stderr)
    .bind(result.exit_code)
    .bind(truncated)
    .bind(result.completed_at)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(())
}

pub const CANARY_DEVICE_GROUP_ID: Uuid = Uuid::from_u128(2);

#[derive(Debug, Clone, FromRow)]
pub struct AgentReleaseRow {
    pub version: String,
    pub sha256: String,
    pub size_bytes: i64,
    pub signature_b64: String,
    pub channel: String,
    pub file_path: String,
    pub created_by: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, FromRow)]
pub struct DeviceUpdateStatusRow {
    pub device_id: Uuid,
    pub hostname: String,
    pub group_name: Option<String>,
    pub version: String,
    pub state: String,
    pub detail: Option<String>,
    pub updated_at: DateTime<Utc>,
}

fn update_state_to_db(state: xentinel_protocol::messages::UpdateState) -> &'static str {
    use xentinel_protocol::messages::UpdateState;
    match state {
        UpdateState::Pending => "pending",
        UpdateState::Downloading => "downloading",
        UpdateState::Updated => "updated",
        UpdateState::RolledBack => "rolled_back",
    }
}

pub async fn insert_agent_release(
    pool: &PgPool,
    version: &str,
    sha256: &str,
    size_bytes: i64,
    signature_b64: &str,
    file_path: &str,
    created_by_id: Uuid,
) -> Result<AgentReleaseRow, sqlx::Error> {
    sqlx::query_as::<_, AgentReleaseRow>(
        "WITH inserted AS (
            INSERT INTO agent_releases
                (version, sha256, size_bytes, signature_b64, channel, file_path, created_by)
            VALUES ($1, $2, $3, $4, 'canary', $5, $6)
            RETURNING version, sha256, size_bytes, signature_b64, channel, file_path, created_by, created_at
         )
         SELECT i.version, i.sha256, i.size_bytes, i.signature_b64, i.channel, i.file_path,
                a.email AS created_by, i.created_at
         FROM inserted i
         LEFT JOIN admins a ON a.id = i.created_by",
    )
    .bind(version)
    .bind(sha256)
    .bind(size_bytes)
    .bind(signature_b64)
    .bind(file_path)
    .bind(created_by_id)
    .fetch_one(pool)
    .await
}

pub async fn find_agent_release(
    pool: &PgPool,
    version: &str,
) -> Result<Option<AgentReleaseRow>, sqlx::Error> {
    sqlx::query_as::<_, AgentReleaseRow>(
        "SELECT r.version, r.sha256, r.size_bytes, r.signature_b64, r.channel, r.file_path,
                a.email AS created_by, r.created_at
         FROM agent_releases r
         LEFT JOIN admins a ON a.id = r.created_by
         WHERE r.version = $1",
    )
    .bind(version)
    .fetch_optional(pool)
    .await
}

pub async fn list_agent_releases(pool: &PgPool) -> Result<Vec<AgentReleaseRow>, sqlx::Error> {
    sqlx::query_as::<_, AgentReleaseRow>(
        "SELECT r.version, r.sha256, r.size_bytes, r.signature_b64, r.channel, r.file_path,
                a.email AS created_by, r.created_at
         FROM agent_releases r
         LEFT JOIN admins a ON a.id = r.created_by
         ORDER BY r.created_at DESC",
    )
    .fetch_all(pool)
    .await
}

pub async fn list_device_update_statuses(
    pool: &PgPool,
    version: Option<&str>,
) -> Result<Vec<DeviceUpdateStatusRow>, sqlx::Error> {
    sqlx::query_as::<_, DeviceUpdateStatusRow>(
        "SELECT s.device_id, d.hostname, g.name AS group_name, s.version, s.state, s.detail, s.updated_at
         FROM device_update_status s
         INNER JOIN devices d ON d.id = s.device_id
         LEFT JOIN device_groups g ON g.id = d.group_id
         WHERE ($1::text IS NULL OR s.version = $1)
         ORDER BY s.updated_at DESC, d.hostname ASC",
    )
    .bind(version)
    .fetch_all(pool)
    .await
}

/// Updates release channel, queues `pending` status for eligible non-revoked
/// devices that have not already reached `updated`, and returns the release row
/// alongside the device IDs that should be notified via `TriggerUpdate`.
pub async fn prepare_release_rollout(
    pool: &PgPool,
    version: &str,
    target_all: bool,
) -> Result<Option<(AgentReleaseRow, Vec<Uuid>)>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let next_channel = if target_all { "stable" } else { "canary" };

    let updated = sqlx::query_scalar::<_, String>(
        "UPDATE agent_releases
         SET channel = CASE WHEN channel = 'stable' THEN 'stable' ELSE $2 END
         WHERE version = $1
         RETURNING version",
    )
    .bind(version)
    .bind(next_channel)
    .fetch_optional(&mut *tx)
    .await?;

    if updated.is_none() {
        return Ok(None);
    }

    let target_ids: Vec<Uuid> = if target_all {
        sqlx::query_scalar::<_, Uuid>(
            "SELECT d.id
             FROM devices d
             LEFT JOIN device_update_status s
               ON s.device_id = d.id AND s.version = $1
             WHERE d.revoked = FALSE
               AND COALESCE(s.state, '') <> 'updated'",
        )
        .bind(version)
        .fetch_all(&mut *tx)
        .await?
    } else {
        sqlx::query_scalar::<_, Uuid>(
            "SELECT d.id
             FROM devices d
             INNER JOIN device_groups g ON g.id = d.group_id
             LEFT JOIN device_update_status s
               ON s.device_id = d.id AND s.version = $1
             WHERE d.revoked = FALSE
               AND g.name = 'Canary'
               AND COALESCE(s.state, '') <> 'updated'",
        )
        .bind(version)
        .fetch_all(&mut *tx)
        .await?
    };

    for device_id in &target_ids {
        sqlx::query(
            "INSERT INTO device_update_status (device_id, version, state, detail, updated_at)
             VALUES ($1, $2, 'pending', 'queued for rollout', NOW())
             ON CONFLICT (device_id, version) DO UPDATE SET
                state = 'pending',
                detail = 'queued for rollout',
                updated_at = NOW()
             WHERE device_update_status.state <> 'updated'",
        )
        .bind(device_id)
        .bind(version)
        .execute(&mut *tx)
        .await?;
    }

    let row = sqlx::query_as::<_, AgentReleaseRow>(
        "SELECT r.version, r.sha256, r.size_bytes, r.signature_b64, r.channel, r.file_path,
                a.email AS created_by, r.created_at
         FROM agent_releases r
         LEFT JOIN admins a ON a.id = r.created_by
         WHERE r.version = $1",
    )
    .bind(version)
    .fetch_one(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(Some((row, target_ids)))
}

pub async fn record_device_update_status(
    pool: &PgPool,
    device_id: Uuid,
    version: &str,
    state: xentinel_protocol::messages::UpdateState,
    detail: Option<&str>,
    _updated_at: DateTime<Utc>,
) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let release_exists =
        sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM agent_releases WHERE version = $1)")
            .bind(version)
            .fetch_one(&mut *tx)
            .await?;
    if !release_exists {
        return Ok(false);
    }

    let res = sqlx::query(
        "INSERT INTO device_update_status (device_id, version, state, detail, updated_at)
         VALUES ($1, $2, $3, $4, NOW())
         ON CONFLICT (device_id, version) DO UPDATE SET
            state = EXCLUDED.state,
            detail = EXCLUDED.detail,
            updated_at = NOW()
         WHERE NOT (
            device_update_status.state = 'updated'
            AND EXCLUDED.state IN ('pending', 'downloading')
         )",
    )
    .bind(device_id)
    .bind(version)
    .bind(update_state_to_db(state))
    .bind(detail)
    .execute(&mut *tx)
    .await?;

    if res.rows_affected() == 0 {
        tx.commit().await?;
        return Ok(false);
    }

    if state == xentinel_protocol::messages::UpdateState::Updated {
        sqlx::query(
            "UPDATE devices SET agent_version = $2 WHERE id = $1 AND revoked = FALSE",
        )
        .bind(device_id)
        .bind(version)
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;
    Ok(true)
}

/// Returns the latest release row for `device_id` ONLY if it is still `pending`
/// and has not failed. Prevents falling back to an older `pending` release once
/// a newer release has failed or succeeded.
pub async fn find_pending_release_for_device(
    pool: &PgPool,
    device_id: Uuid,
) -> Result<Option<AgentReleaseRow>, sqlx::Error> {
    sqlx::query_as::<_, AgentReleaseRow>(
        "WITH latest AS (
            SELECT r.version, r.sha256, r.size_bytes, r.signature_b64, r.channel, r.file_path,
                   a.email AS created_by, r.created_at, s.state, s.detail
            FROM device_update_status s
            INNER JOIN agent_releases r ON r.version = s.version
            LEFT JOIN admins a ON a.id = r.created_by
            WHERE s.device_id = $1
            ORDER BY r.created_at DESC
            LIMIT 1
         )
         SELECT version, sha256, size_bytes, signature_b64, channel, file_path, created_by, created_at
         FROM latest
         WHERE state = 'pending'
           AND (detail IS NULL OR detail NOT LIKE 'failed:%')",
    )
    .bind(device_id)
    .fetch_optional(pool)
    .await
}

/// Records an update download/verification failure for a specific validated
/// version so `device_update_status` does not remain stuck at `downloading`.
/// When `version` is `None`, skips mutating DB rows so unrelated active
/// downloads are never corrupted.
pub async fn record_device_update_failure(
    pool: &PgPool,
    device_id: Uuid,
    version: Option<&str>,
    reason: &str,
) -> Result<Option<String>, sqlx::Error> {
    let Some(ver) = version else {
        return Ok(None);
    };
    let detail = format!("failed: {reason}");
    let updated = sqlx::query_scalar::<_, String>(
        "INSERT INTO device_update_status (device_id, version, state, detail, updated_at)
         SELECT $1, r.version, 'pending', $3, NOW()
         FROM agent_releases r
         WHERE r.version = $2
         ON CONFLICT (device_id, version) DO UPDATE SET
            state = 'pending',
            detail = EXCLUDED.detail,
            updated_at = NOW()
         WHERE device_update_status.state <> 'updated'
         RETURNING version",
    )
    .bind(device_id)
    .bind(ver)
    .bind(&detail)
    .fetch_optional(pool)
    .await?;
    Ok(updated)
}
