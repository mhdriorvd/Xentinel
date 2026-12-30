use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::Utc;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use uuid::Uuid;
use xentinel_protocol::auth::{verify_release_manifest, ReleaseManifest, VerifyingKey};

pub const DEFAULT_INSTALL_DIR: &str = r"C:\Program Files\Xentinel";
pub const DEFAULT_STAGING_DIR: &str = r"C:\ProgramData\Xentinel\staging";
pub const DEFAULT_BACKUP_DIR: &str = r"C:\ProgramData\Xentinel\backup";
pub const DEFAULT_PENDING_MARKER: &str = r"C:\ProgramData\Xentinel\pending_update.json";
pub const LIVE_BINARY_NAME: &str = "xentinel-service.exe";
pub const DEFAULT_CHECKIN_DEADLINE: Duration = Duration::from_secs(60);
pub const MAX_CRASH_COUNT_BEFORE_ROLLBACK: u32 = 2;
pub const MAX_RELEASE_BINARY_BYTES: u64 = 16 * 1024 * 1024;
const MAX_VERSION_LEN: usize = 64;

#[cfg(debug_assertions)]
const DEV_RELEASE_SIGNING_SEED: [u8; 32] = [0x58; 32];

#[derive(Debug, Clone)]
pub struct UpdatePaths {
    pub install_dir: PathBuf,
    pub staging_dir: PathBuf,
    pub backup_dir: PathBuf,
    pub pending_marker: PathBuf,
}

impl UpdatePaths {
    pub fn default_windows() -> Self {
        Self {
            install_dir: PathBuf::from(DEFAULT_INSTALL_DIR),
            staging_dir: PathBuf::from(DEFAULT_STAGING_DIR),
            backup_dir: PathBuf::from(DEFAULT_BACKUP_DIR),
            pending_marker: PathBuf::from(DEFAULT_PENDING_MARKER),
        }
    }

    pub fn from_dirs(install_dir: impl Into<PathBuf>, data_dir: &Path) -> Self {
        Self {
            install_dir: install_dir.into(),
            staging_dir: data_dir.join("staging"),
            backup_dir: data_dir.join("backup"),
            pending_marker: data_dir.join("pending_update.json"),
        }
    }

    pub fn live_binary(&self) -> PathBuf {
        self.install_dir.join(LIVE_BINARY_NAME)
    }

    pub fn old_binary(&self) -> PathBuf {
        self.install_dir.join(format!("{LIVE_BINARY_NAME}.old"))
    }

    pub fn backup_binary(&self) -> PathBuf {
        self.backup_dir.join(LIVE_BINARY_NAME)
    }

    pub fn staged_binary(&self, version: &str) -> PathBuf {
        self.staging_dir.join(format!("{version}.exe"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingUpdateMarker {
    pub from_version: String,
    pub to_version: String,
    pub deadline_epoch: i64,
    pub crash_count: u32,
    pub rolled_back: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateOutcome {
    Confirmed { version: String },
    RolledBack { version: String, reason: String },
}

pub fn validate_release_version(version: &str) -> Result<()> {
    if version.is_empty() || version.len() > MAX_VERSION_LEN {
        bail!("invalid release version length");
    }
    if version.starts_with('.') || version.starts_with('-') || version.contains("..") {
        bail!("invalid release version format");
    }
    if !version
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        bail!("release version contains disallowed characters");
    }
    Ok(())
}

/// Loads the embedded release-signing Ed25519 verifying key compiled via
/// `XENTINEL_RELEASE_PUBKEY` (base64). Debug builds fall back to a deterministic
/// dev key; release builds fail closed if unset.
pub fn load_release_pubkey() -> Result<VerifyingKey> {
    if let Some(raw) = option_env!("XENTINEL_RELEASE_PUBKEY") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let bytes = STANDARD
                .decode(trimmed)
                .context("decode XENTINEL_RELEASE_PUBKEY base64")?;
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| anyhow::anyhow!("XENTINEL_RELEASE_PUBKEY must decode to 32 bytes"))?;
            return VerifyingKey::from_bytes(&arr)
                .context("parse XENTINEL_RELEASE_PUBKEY Ed25519 verifying key");
        }
    }

    #[cfg(debug_assertions)]
    {
        // Dev/test builds only; release builds reject missing XENTINEL_RELEASE_PUBKEY.
        let dev_sk = xentinel_protocol::auth::SigningKey::from_bytes(&DEV_RELEASE_SIGNING_SEED);
        Ok(dev_sk.verifying_key())
    }

    #[cfg(not(debug_assertions))]
    {
        bail!("XENTINEL_RELEASE_PUBKEY must be set at build time for release builds");
    }
}

pub async fn download_release_binary(
    client: &reqwest::Client,
    server_url: &str,
    download_url: &str,
    max_bytes: u64,
) -> Result<Vec<u8>> {
    let base = Url::parse(server_url.trim()).context("parse server_url")?;
    let target = if download_url.starts_with('/') {
        base.join(download_url).context("join relative download_url")?
    } else {
        let parsed = Url::parse(download_url.trim()).context("parse download_url")?;
        if parsed.scheme() != base.scheme()
            || parsed.host_str() != base.host_str()
            || parsed.port_or_known_default() != base.port_or_known_default()
        {
            bail!("refusing cross-origin release download URL");
        }
        parsed
    };

    let mut resp = client
        .get(target.clone())
        .send()
        .await
        .with_context(|| format!("download release from {target}"))?;
    if !resp.status().is_success() {
        bail!("release download returned HTTP {}", resp.status());
    }
    if let Some(len) = resp.content_length() {
        if len > max_bytes {
            bail!("release download exceeds max size ({len} > {max_bytes})");
        }
    }

    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.context("read release download chunk")? {
        if (buf.len() as u64).saturating_add(chunk.len() as u64) > max_bytes {
            bail!("release download stream exceeded max size ({max_bytes})");
        }
        buf.extend_from_slice(&chunk);
    }
    if buf.is_empty() {
        bail!("downloaded release binary is empty");
    }
    Ok(buf)
}

/// Verifies `manifest` (Ed25519 + SHA-256 + exact `size_bytes`) BEFORE touching
/// `staging_dir`, `backup_dir`, `pending_marker`, or the live executable, then
/// swaps the verified payload into place with backup + pending marker.
pub fn apply_staged_update(
    paths: &UpdatePaths,
    manifest: &ReleaseManifest,
    payload_bytes: &[u8],
    release_pubkey: &VerifyingKey,
    current_version: &str,
    checkin_deadline: Duration,
) -> Result<PendingUpdateMarker> {
    validate_release_version(&manifest.version)?;
    verify_release_manifest(manifest, payload_bytes, release_pubkey)
        .context("release manifest verification failed")?;

    let live = paths.live_binary();
    if !live.exists() {
        bail!("live binary not found at {}", live.display());
    }

    let staged = paths.staged_binary(&manifest.version);
    write_file_atomic(&staged, payload_bytes).context("write verified staged binary")?;

    let backup = paths.backup_binary();
    copy_file_atomic(&live, &backup).context("backup live binary before swap")?;

    let deadline_secs = checkin_deadline.as_secs().max(1) as i64;
    let marker = PendingUpdateMarker {
        from_version: current_version.to_string(),
        to_version: manifest.version.clone(),
        deadline_epoch: Utc::now().timestamp().saturating_add(deadline_secs),
        crash_count: 0,
        rolled_back: false,
    };
    let marker_bytes =
        serde_json::to_vec_pretty(&marker).context("serialize pending_update marker")?;
    write_file_atomic(&paths.pending_marker, &marker_bytes)
        .context("write pending_update marker")?;

    if let Err(err) = replace_live_binary_from(&staged, paths) {
        let _ = std::fs::remove_file(&paths.pending_marker);
        return Err(err);
    }

    Ok(marker)
}

/// Runs on startup to supervise `pending_update.json`. Confirms the update when
/// `checkin_rx` becomes `true` before the deadline; automatically restores
/// `backup_dir` if `crash_count >= 2`, `deadline_epoch` has elapsed, or check-in
/// times out.
pub async fn run_post_update_watchdog(
    paths: UpdatePaths,
    mut checkin_rx: watch::Receiver<bool>,
    deadline: Duration,
) -> Result<Option<UpdateOutcome>> {
    if !paths.pending_marker.exists() {
        return Ok(None);
    }

    let raw = std::fs::read_to_string(&paths.pending_marker)
        .with_context(|| format!("read {}", paths.pending_marker.display()))?;
    let mut marker: PendingUpdateMarker = serde_json::from_str(&raw)
        .with_context(|| format!("parse {}", paths.pending_marker.display()))?;

    marker.crash_count = marker.crash_count.saturating_add(1);
    let updated_bytes =
        serde_json::to_vec_pretty(&marker).context("serialize updated pending_update marker")?;
    write_file_atomic(&paths.pending_marker, &updated_bytes)
        .context("persist incremented crash_count")?;

    if marker.crash_count >= MAX_CRASH_COUNT_BEFORE_ROLLBACK {
        return Ok(Some(perform_rollback(
            &paths,
            &marker.to_version,
            format!(
                "crash loop detected (crash_count={})",
                marker.crash_count
            ),
        )?));
    }

    let now_epoch = Utc::now().timestamp();
    if now_epoch >= marker.deadline_epoch {
        return Ok(Some(perform_rollback(
            &paths,
            &marker.to_version,
            "post-update check-in deadline expired".into(),
        )?));
    }

    if *checkin_rx.borrow() {
        return Ok(Some(confirm_update(&paths, &marker.to_version)));
    }

    let remaining_epoch =
        Duration::from_secs((marker.deadline_epoch - now_epoch).max(1) as u64);
    let effective_deadline = deadline.min(remaining_epoch);

    let wait_result = tokio::time::timeout(effective_deadline, async {
        loop {
            if *checkin_rx.borrow() {
                return true;
            }
            if checkin_rx.changed().await.is_err() {
                return false;
            }
        }
    })
    .await;

    match wait_result {
        Ok(true) => Ok(Some(confirm_update(&paths, &marker.to_version))),
        Ok(false) => {
            // Sender dropped before check-in (e.g. abrupt shutdown/crash); keep marker
            // on disk so the next boot increments crash_count and rolls back at >= 2.
            Ok(None)
        }
        Err(_) => Ok(Some(perform_rollback(
            &paths,
            &marker.to_version,
            format!(
                "post-update check-in timed out after {}ms",
                effective_deadline.as_millis()
            ),
        )?)),
    }
}

fn confirm_update(paths: &UpdatePaths, version: &str) -> UpdateOutcome {
    let _ = std::fs::remove_file(&paths.pending_marker);
    let _ = std::fs::remove_file(paths.old_binary());
    UpdateOutcome::Confirmed {
        version: version.to_string(),
    }
}

fn perform_rollback(paths: &UpdatePaths, version: &str, reason: String) -> Result<UpdateOutcome> {
    restore_backup_binary(paths).context("restore backup binary during rollback")?;
    let _ = std::fs::remove_file(&paths.pending_marker);
    Ok(UpdateOutcome::RolledBack {
        version: version.to_string(),
        reason,
    })
}

fn restore_backup_binary(paths: &UpdatePaths) -> Result<()> {
    let backup = paths.backup_binary();
    if !backup.exists() {
        bail!("backup binary missing at {}", backup.display());
    }
    let tmp_restore = paths
        .install_dir
        .join(format!(".{LIVE_BINARY_NAME}.restore.{}.tmp", Uuid::new_v4()));
    copy_file_atomic(&backup, &tmp_restore).context("stage backup copy in install_dir")?;
    let res = replace_live_binary_from(&tmp_restore, paths);
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp_restore);
    }
    res
}

/// Replaces `xentinel-service.exe` safely on Windows even while the current
/// process executable is locked: renames live -> `.old` before moving the new
/// binary into place, restoring `.old` if the second step fails.
fn replace_live_binary_from(source: &Path, paths: &UpdatePaths) -> Result<()> {
    let live = paths.live_binary();
    let old_path = pick_available_old_path(paths);

    let moved_live = if live.exists() {
        std::fs::rename(&live, &old_path)
            .with_context(|| format!("rename {} -> {}", live.display(), old_path.display()))?;
        true
    } else {
        false
    };

    let swap_res = match std::fs::rename(source, &live) {
        Ok(()) => Ok(()),
        Err(_) => {
            // Cross-volume fallback (e.g. ProgramData -> Program Files): copy to
            // temp file inside install_dir so final rename is same-volume atomic.
            let tmp_live = paths
                .install_dir
                .join(format!(".{LIVE_BINARY_NAME}.swap.{}.tmp", Uuid::new_v4()));
            let copy_res = copy_file_atomic(source, &tmp_live)
                .and_then(|()| {
                    std::fs::rename(&tmp_live, &live)
                        .with_context(|| format!("rename {} -> {}", tmp_live.display(), live.display()))
                });
            if copy_res.is_ok() {
                let _ = std::fs::remove_file(source);
            } else {
                let _ = std::fs::remove_file(&tmp_live);
            }
            copy_res
        }
    };

    if let Err(err) = swap_res {
        if moved_live {
            let _ = std::fs::rename(&old_path, &live);
        }
        return Err(err);
    }

    // Best-effort cleanup; if Windows holds a handle to `.old`, watchdog cleans it post-restart.
    let _ = std::fs::remove_file(&old_path);
    Ok(())
}

fn pick_available_old_path(paths: &UpdatePaths) -> PathBuf {
    let default_old = paths.old_binary();
    if !default_old.exists() || std::fs::remove_file(&default_old).is_ok() {
        return default_old;
    }
    paths
        .install_dir
        .join(format!("{LIVE_BINARY_NAME}.old.{}", Uuid::new_v4()))
}

fn copy_file_atomic(src: &Path, dst: &Path) -> Result<()> {
    let parent = dst
        .parent()
        .context("destination path has no parent directory")?;
    std::fs::create_dir_all(parent)
        .with_context(|| format!("create directory {}", parent.display()))?;
    let name = dst
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp = parent.join(format!(".{name}.{}.tmp", Uuid::new_v4()));
    std::fs::copy(src, &tmp)
        .with_context(|| format!("copy {} -> {}", src.display(), tmp.display()))?;
    if let Err(err) = std::fs::rename(&tmp, dst) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("rename {} -> {}", tmp.display(), dst.display()));
    }
    Ok(())
}

fn write_file_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .context("target path has no parent directory")?;
    std::fs::create_dir_all(parent)
        .with_context(|| format!("create directory {}", parent.display()))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp = parent.join(format!(".{name}.{}.tmp", Uuid::new_v4()));
    std::fs::write(&tmp, data).with_context(|| format!("write temp file {}", tmp.display()))?;
    if let Err(err) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("rename {} -> {}", tmp.display(), path.display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use xentinel_protocol::auth::{generate_keypair, sha256_hex};

    fn make_temp_paths() -> (PathBuf, UpdatePaths) {
        let root = std::env::temp_dir().join(format!("xentinel-upd-test-{}", Uuid::new_v4()));
        let install_dir = root.join("install");
        let data_dir = root.join("data");
        std::fs::create_dir_all(&install_dir).expect("create install dir");
        std::fs::create_dir_all(&data_dir).expect("create data dir");
        let paths = UpdatePaths::from_dirs(&install_dir, &data_dir);
        (root, paths)
    }

    #[tokio::test]
    async fn updater_rejects_bad_signature_before_touching_live_binary() {
        let (root, paths) = make_temp_paths();
        let old_bytes = b"known-good-v0.1.0-binary";
        std::fs::write(paths.live_binary(), old_bytes).unwrap();

        let (real_sk, real_pk) = generate_keypair();
        let (wrong_sk, _) = generate_keypair();
        let new_bytes = b"candidate-v0.2.0-binary";
        let new_sha = sha256_hex(new_bytes);

        let bad_manifest = ReleaseManifest::signed("0.2.0", &new_sha, new_bytes.len() as u64, &wrong_sk);
        let res = apply_staged_update(
            &paths,
            &bad_manifest,
            new_bytes,
            &real_pk,
            "0.1.0",
            DEFAULT_CHECKIN_DEADLINE,
        );
        assert!(res.is_err(), "expected tampered signature to fail");
        assert_eq!(std::fs::read(paths.live_binary()).unwrap(), old_bytes);
        assert!(!paths.backup_binary().exists(), "backup must not be touched");
        assert!(!paths.pending_marker.exists(), "marker must not be written");

        let valid_manifest = ReleaseManifest::signed("0.2.0", &new_sha, new_bytes.len() as u64, &real_sk);
        let res_tampered_payload = apply_staged_update(
            &paths,
            &valid_manifest,
            b"tampered-bytes-different-length",
            &real_pk,
            "0.1.0",
            DEFAULT_CHECKIN_DEADLINE,
        );
        assert!(res_tampered_payload.is_err(), "expected tampered payload to fail");
        assert_eq!(std::fs::read(paths.live_binary()).unwrap(), old_bytes);
        assert!(!paths.pending_marker.exists());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn updater_rolls_back_automatically_when_new_version_fails_checkin_deadline() {
        let (root, paths) = make_temp_paths();
        let old_bytes = b"known-good-v0.1.0";
        let new_bytes = b"broken-v0.2.0";
        std::fs::write(paths.live_binary(), old_bytes).unwrap();

        let (sk, pk) = generate_keypair();
        let manifest = ReleaseManifest::signed(
            "0.2.0",
            sha256_hex(new_bytes),
            new_bytes.len() as u64,
            &sk,
        );
        let marker = apply_staged_update(
            &paths,
            &manifest,
            new_bytes,
            &pk,
            "0.1.0",
            Duration::from_millis(200),
        )
        .expect("stage valid update");
        assert_eq!(marker.from_version, "0.1.0");
        assert_eq!(marker.to_version, "0.2.0");
        assert_eq!(marker.crash_count, 0);
        assert!(!marker.rolled_back);
        assert_eq!(std::fs::read(paths.live_binary()).unwrap(), new_bytes);
        assert_eq!(std::fs::read(paths.backup_binary()).unwrap(), old_bytes);
        assert!(paths.pending_marker.exists());

        let (_checkin_tx, checkin_rx) = watch::channel(false);
        let outcome = run_post_update_watchdog(
            paths.clone(),
            checkin_rx,
            Duration::from_millis(200),
        )
        .await
        .expect("watchdog completes cleanly");

        match outcome {
            Some(UpdateOutcome::RolledBack { version, reason }) => {
                assert_eq!(version, "0.2.0");
                assert!(!reason.is_empty());
            }
            other => panic!("expected RolledBack outcome, got {other:?}"),
        }

        assert_eq!(std::fs::read(paths.live_binary()).unwrap(), old_bytes);
        assert!(!paths.pending_marker.exists(), "pending marker must be cleared");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn updater_confirms_and_clears_marker_on_timely_checkin() {
        let (root, paths) = make_temp_paths();
        let old_bytes = b"known-good-v0.1.0";
        let new_bytes = b"healthy-v0.2.0";
        std::fs::write(paths.live_binary(), old_bytes).unwrap();

        let (sk, pk) = generate_keypair();
        let manifest = ReleaseManifest::signed(
            "0.2.0",
            sha256_hex(new_bytes),
            new_bytes.len() as u64,
            &sk,
        );
        apply_staged_update(
            &paths,
            &manifest,
            new_bytes,
            &pk,
            "0.1.0",
            Duration::from_secs(30),
        )
        .expect("stage valid update");

        let (checkin_tx, checkin_rx) = watch::channel(false);
        let notifier = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let _ = checkin_tx.send(true);
        });

        let outcome = run_post_update_watchdog(
            paths.clone(),
            checkin_rx,
            Duration::from_secs(5),
        )
        .await
        .expect("watchdog confirms update");
        notifier.await.unwrap();

        assert_eq!(
            outcome,
            Some(UpdateOutcome::Confirmed {
                version: "0.2.0".into(),
            })
        );
        assert_eq!(std::fs::read(paths.live_binary()).unwrap(), new_bytes);
        assert!(!paths.pending_marker.exists());
        assert!(!paths.old_binary().exists());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn updater_rolls_back_on_crash_loop_when_crash_count_reaches_two() {
        let (root, paths) = make_temp_paths();
        let old_bytes = b"known-good-v0.1.0";
        let new_bytes = b"crashing-v0.2.0";
        std::fs::write(paths.live_binary(), old_bytes).unwrap();

        let (sk, pk) = generate_keypair();
        let manifest = ReleaseManifest::signed(
            "0.2.0",
            sha256_hex(new_bytes),
            new_bytes.len() as u64,
            &sk,
        );
        apply_staged_update(
            &paths,
            &manifest,
            new_bytes,
            &pk,
            "0.1.0",
            Duration::from_secs(60),
        )
        .expect("stage valid update");

        // First boot drops checkin sender without confirming (simulated crash).
        {
            let (tx, rx) = watch::channel(false);
            drop(tx);
            let res = run_post_update_watchdog(paths.clone(), rx, Duration::from_secs(60))
                .await
                .expect("first boot watchdog");
            assert!(res.is_none());
            let marker: PendingUpdateMarker =
                serde_json::from_slice(&std::fs::read(&paths.pending_marker).unwrap()).unwrap();
            assert_eq!(marker.crash_count, 1);
            assert_eq!(std::fs::read(paths.live_binary()).unwrap(), new_bytes);
        }

        // Second boot increments crash_count to 2 and triggers immediate rollback.
        let (_tx, rx) = watch::channel(false);
        let outcome = run_post_update_watchdog(paths.clone(), rx, Duration::from_secs(60))
            .await
            .expect("second boot watchdog");
        match outcome {
            Some(UpdateOutcome::RolledBack { version, reason }) => {
                assert_eq!(version, "0.2.0");
                assert!(reason.contains("crash"), "expected crash reason, got {reason}");
            }
            other => panic!("expected crash-loop rollback, got {other:?}"),
        }
        assert_eq!(std::fs::read(paths.live_binary()).unwrap(), old_bytes);
        assert!(!paths.pending_marker.exists());

        // Expired deadline_epoch also triggers immediate rollback on startup.
        std::fs::write(paths.live_binary(), new_bytes).unwrap();
        std::fs::create_dir_all(&paths.backup_dir).unwrap();
        std::fs::write(paths.backup_binary(), old_bytes).unwrap();
        let expired = PendingUpdateMarker {
            from_version: "0.1.0".into(),
            to_version: "0.3.0".into(),
            deadline_epoch: Utc::now().timestamp() - 5,
            crash_count: 0,
            rolled_back: false,
        };
        std::fs::write(&paths.pending_marker, serde_json::to_vec(&expired).unwrap()).unwrap();
        let (_tx2, rx2) = watch::channel(false);
        let exp_outcome = run_post_update_watchdog(paths.clone(), rx2, Duration::from_secs(60))
            .await
            .expect("expired deadline watchdog");
        assert!(matches!(
            exp_outcome,
            Some(UpdateOutcome::RolledBack { ref version, .. }) if version == "0.3.0"
        ));
        assert_eq!(std::fs::read(paths.live_binary()).unwrap(), old_bytes);
        assert!(!paths.pending_marker.exists());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn updater_rejects_path_traversal_version() {
        assert!(validate_release_version("0.2.0").is_ok());
        assert!(validate_release_version("1.2.3-canary.1_x64").is_ok());
        for bad in ["", "../evil", "..", "1..2", "a/b", r"a\b", ".hidden", "-bad", "bad space"] {
            assert!(
                validate_release_version(bad).is_err(),
                "expected invalid version '{bad}' to be rejected"
            );
        }
        assert!(validate_release_version(&"1".repeat(65)).is_err());
    }
}
