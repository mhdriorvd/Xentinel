use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{LocalFree, BOOL, ERROR_SUCCESS, HLOCAL};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR,
};
use xentinel_protocol::auth::SigningKey;

pub const DEFAULT_DATA_DIR: &str = r"C:\ProgramData\Xentinel";
pub const CONFIG_FILE_NAME: &str = "config.json";
pub const KEY_FILE_NAME: &str = "device.key";
/// Protected DACL allowing Full Access solely to `LocalSystem` (SY) and
/// `Builtin Administrators` (BA), inherited by all child files and folders.
pub const DATA_DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    pub server_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrollment_token: Option<String>,
    #[serde(default)]
    pub device_id: Option<Uuid>,
    #[serde(default)]
    pub public_key_b64: Option<String>,
    #[serde(default)]
    pub hardware_fingerprint: Option<String>,
    #[serde(skip)]
    pub data_dir: PathBuf,
}

impl AgentConfig {
    pub fn default_path() -> PathBuf {
        PathBuf::from(DEFAULT_DATA_DIR)
    }

    pub fn config_file(&self) -> PathBuf {
        self.data_dir.join(CONFIG_FILE_NAME)
    }

    pub fn load_from_dir(dir: &Path) -> Result<Option<Self>> {
        let path = dir.join(CONFIG_FILE_NAME);
        if !path.exists() {
            return Ok(None);
        }
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("read {}", path.display()))?;
        let mut cfg: Self = serde_json::from_str(&raw)
            .with_context(|| format!("parse {}", path.display()))?;
        cfg.data_dir = dir.to_path_buf();
        Ok(Some(cfg))
    }

    pub fn save(&self) -> Result<()> {
        let json = serde_json::to_vec_pretty(self).context("serialize agent config")?;
        write_file_atomic(&self.config_file(), &json)
    }
}

/// Records the enrolled device identity, removes `enrollment_token` both in
/// memory and from `config.json`, and persists atomically.
pub fn save_and_strip_enrollment_token(
    config: &mut AgentConfig,
    device_id: Uuid,
    public_key_b64: String,
    hardware_fingerprint: String,
) -> Result<()> {
    config.device_id = Some(device_id);
    config.public_key_b64 = Some(public_key_b64);
    config.hardware_fingerprint = Some(hardware_fingerprint);
    config.enrollment_token = None;
    config.save()
}

pub fn save_signing_key(dir: &Path, signing_key: &SigningKey) -> Result<()> {
    let encoded = STANDARD.encode(signing_key.to_bytes());
    write_file_atomic(&dir.join(KEY_FILE_NAME), encoded.as_bytes())
}

pub fn load_signing_key(dir: &Path) -> Result<Option<SigningKey>> {
    let path = dir.join(KEY_FILE_NAME);
    if !path.exists() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(&path)
        .with_context(|| format!("read {}", path.display()))?;
    let bytes = STANDARD
        .decode(raw.trim())
        .context("decode device.key base64")?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("device.key must contain 32 bytes"))?;
    Ok(Some(SigningKey::from_bytes(&arr)))
}

/// Creates `dir` if missing and applies a protected DACL restricting access
/// exclusively to `SYSTEM` and `Administrators`.
pub fn apply_admin_only_dacl(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)
        .with_context(|| format!("create data dir {}", dir.display()))?;

    let sddl_wide = to_wide_null(DATA_DIR_SDDL);
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl_wide.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
    }
    .context("ConvertStringSecurityDescriptorToSecurityDescriptorW failed")?;
    let _sd_guard = LocalFreeGuard(HLOCAL(sd.0));

    let mut dacl_present = BOOL(0);
    let mut dacl_defaulted = BOOL(0);
    let mut dacl: *mut ACL = std::ptr::null_mut();
    unsafe {
        GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
    }
    .context("GetSecurityDescriptorDacl failed")?;
    if !dacl_present.as_bool() || dacl.is_null() {
        bail!("generated security descriptor missing DACL");
    }

    let dir_wide = to_wide_null(&dir.to_string_lossy());
    let status = unsafe {
        SetNamedSecurityInfoW(
            PCWSTR(dir_wide.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(dacl),
            None,
        )
    };
    if status != ERROR_SUCCESS {
        bail!(
            "SetNamedSecurityInfoW failed on {} with Win32 error {}",
            dir.display(),
            status.0
        );
    }
    Ok(())
}

fn write_file_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .context("target path has no parent directory")?;
    std::fs::create_dir_all(parent)
        .with_context(|| format!("create directory {}", parent.display()))?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config");
    let tmp = parent.join(format!(".{file_name}.{}.tmp", Uuid::new_v4()));
    std::fs::write(&tmp, data).with_context(|| format!("write temp file {}", tmp.display()))?;
    if let Err(err) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("rename {} -> {}", tmp.display(), path.display()));
    }
    Ok(())
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

struct LocalFreeGuard(HLOCAL);

impl Drop for LocalFreeGuard {
    fn drop(&mut self) {
        if !self.0 .0.is_null() {
            unsafe {
                let _ = LocalFree(self.0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xentinel_protocol::auth::generate_keypair;

    #[test]
    fn enrollment_deletes_token_from_local_config() {
        let dir = std::env::temp_dir().join(format!("xentinel-cfg-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = AgentConfig {
            server_url: "https://xentinel.example.com".into(),
            enrollment_token: Some("xtk_secret_token_once".into()),
            device_id: None,
            public_key_b64: None,
            hardware_fingerprint: None,
            data_dir: dir.clone(),
        };
        let dev_id = Uuid::new_v4();
        save_and_strip_enrollment_token(
            &mut cfg,
            dev_id,
            "AAAA".into(),
            "BIOS-1|GUID-1".into(),
        )
        .expect("strip token");

        assert!(cfg.enrollment_token.is_none());
        let raw = std::fs::read_to_string(dir.join("config.json")).expect("config.json exists");
        assert!(!raw.contains("xtk_secret_token_once"));
        assert!(!raw.contains("enrollment_token"));

        let loaded = AgentConfig::load_from_dir(&dir)
            .expect("load config")
            .expect("present");
        assert_eq!(loaded.device_id, Some(dev_id));
        assert!(loaded.enrollment_token.is_none());

        let (sk, _) = generate_keypair();
        save_signing_key(&dir, &sk).expect("save signing key");
        let loaded_sk = load_signing_key(&dir).expect("load key").expect("present");
        assert_eq!(loaded_sk.to_bytes(), sk.to_bytes());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
