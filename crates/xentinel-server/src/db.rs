use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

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
