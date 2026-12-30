use std::net::SocketAddr;
use std::path::PathBuf;

use axum::http::StatusCode;
use axum::routing::any;
use axum::Json;
use serde_json::json;
use tokio::net::TcpListener;
use tower_http::services::{ServeDir, ServeFile};

use xentinel_server::db::Db;
use xentinel_server::{build_app, AppState};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let database_url = std::env::var("DATABASE_URL")
        .map_err(|_| anyhow::anyhow!("DATABASE_URL environment variable is required"))?;
    let bind_addr: SocketAddr = std::env::var("XENTINEL_BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8080".into())
        .parse()?;
    let cookie_secure = std::env::var("XENTINEL_COOKIE_SECURE")
        .map(|v| matches!(v.as_str(), "1" | "true" | "TRUE" | "yes"))
        .unwrap_or(false);

    let db = Db::connect(&database_url).await?;
    db.migrate().await?;

    if let (Ok(email), Ok(password)) = (
        std::env::var("XENTINEL_INIT_ADMIN_EMAIL"),
        std::env::var("XENTINEL_INIT_ADMIN_PASSWORD"),
    ) {
        let name = std::env::var("XENTINEL_INIT_ADMIN_NAME")
            .unwrap_or_else(|_| "Super Admin".into());
        if db.bootstrap_super_admin(&email, &password, &name).await? {
            eprintln!("bootstrapped initial SuperAdmin: {}", email.trim().to_ascii_lowercase());
        }
    }

    let mut app = build_app(AppState::new(db, cookie_secure));

    if let Ok(web_dist) = std::env::var("XENTINEL_WEB_DIST") {
        let dir = PathBuf::from(web_dist);
        let index = dir.join("index.html");
        if dir.is_dir() && index.is_file() {
            app = app
                .route("/api/{*rest}", any(api_not_found))
                .fallback_service(ServeDir::new(&dir).not_found_service(ServeFile::new(index)));
            eprintln!("serving SPA assets from {}", dir.display());
        }
    }

    let listener = TcpListener::bind(bind_addr).await?;
    eprintln!("xentinel-server listening on http://{bind_addr}");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}

async fn api_not_found() -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "error": "Endpoint tidak ditemukan." })),
    )
}
