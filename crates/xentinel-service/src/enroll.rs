use std::time::Duration;

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use uuid::Uuid;
use windows::core::PCWSTR;
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
    KEY_WOW64_64KEY, REG_DWORD, REG_SZ, REG_VALUE_TYPE,
};
use windows::Win32::System::SystemInformation::{GetSystemFirmwareTable, RSMB};
use xentinel_protocol::auth::{generate_keypair, SigningKey};
use xentinel_protocol::messages::{EnrollRequest, EnrollResponse};

use crate::config::{
    apply_admin_only_dacl, load_signing_key, save_and_strip_enrollment_token, save_signing_key,
    AgentConfig,
};

const ENROLL_TIMEOUT: Duration = Duration::from_secs(20);
const SMBIOS_HEADER_LEN: usize = 8;
const SMBIOS_TYPE_SYSTEM: u8 = 1;
const SMBIOS_TYPE_BASEBOARD: u8 = 2;
const SMBIOS_TYPE_END: u8 = 127;

pub fn compute_hardware_fingerprint(bios_serial: &str, machine_guid: &str) -> String {
    format!("{}|{}", bios_serial.trim(), machine_guid.trim())
}

pub fn read_machine_guid() -> Result<String> {
    let val = read_reg_sz(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Cryptography",
        "MachineGuid",
    )
    .context("read HKLM\\SOFTWARE\\Microsoft\\Cryptography\\MachineGuid")?;
    let trimmed = val.trim();
    if trimmed.is_empty() {
        bail!("Windows MachineGuid is empty");
    }
    Ok(trimmed.to_string())
}

pub fn read_bios_serial() -> String {
    for value_name in ["SystemSerialNumber", "BaseBoardSerialNumber"] {
        if let Ok(raw) = read_reg_sz(
            HKEY_LOCAL_MACHINE,
            r"HARDWARE\DESCRIPTION\System\BIOS",
            value_name,
        ) {
            if let Some(serial) = normalize_serial(&raw) {
                return serial;
            }
        }
    }

    if let Some(serial) = read_smbios_serial() {
        return serial;
    }

    "UNKNOWN".to_string()
}

pub fn build_hostname() -> String {
    std::env::var("COMPUTERNAME")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "UNKNOWN-HOST".to_string())
}

/// Ensures this endpoint is enrolled with `xentinel-server`, persists its
/// Ed25519 keypair + `device_id`, and deletes `enrollment_token` from disk.
pub async fn ensure_enrolled(
    config: &mut AgentConfig,
    apply_dacl: bool,
) -> Result<(Uuid, SigningKey)> {
    if apply_dacl {
        apply_admin_only_dacl(&config.data_dir)?;
    }

    if let Some(device_id) = config.device_id {
        if let Some(signing_key) = load_signing_key(&config.data_dir)? {
            return Ok((device_id, signing_key));
        }
    }

    let enrollment_token = config
        .enrollment_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("device is not enrolled and enrollment_token is missing")?
        .to_string();

    let machine_guid = read_machine_guid()?;
    let bios_serial = read_bios_serial();
    let fingerprint = compute_hardware_fingerprint(&bios_serial, &machine_guid);
    let hostname = build_hostname();

    let signing_key = match load_signing_key(&config.data_dir)? {
        Some(existing) => existing,
        None => {
            let (sk, _) = generate_keypair();
            save_signing_key(&config.data_dir, &sk)?;
            sk
        }
    };
    let public_key_b64 = STANDARD.encode(signing_key.verifying_key().to_bytes());

    let endpoint = format!(
        "{}/api/v1/agent/enroll",
        config.server_url.trim_end_matches('/')
    );
    let req = EnrollRequest {
        enrollment_token,
        hostname,
        public_key_b64: public_key_b64.clone(),
        hardware_fingerprint: fingerprint.clone(),
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        inventory: None,
    };

    let client = reqwest::Client::builder()
        .timeout(ENROLL_TIMEOUT)
        .build()
        .context("build HTTP client")?;
    let resp = client
        .post(&endpoint)
        .json(&req)
        .send()
        .await
        .with_context(|| format!("POST {endpoint}"))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        bail!("enrollment failed with HTTP {status}: {body}");
    }

    let enrolled: EnrollResponse = resp.json().await.context("parse EnrollResponse")?;
    save_and_strip_enrollment_token(config, enrolled.device_id, public_key_b64, fingerprint)?;
    Ok((enrolled.device_id, signing_key))
}

pub(crate) fn read_reg_sz(root: HKEY, subkey: &str, value_name: &str) -> Result<String> {
    let subkey_w = to_wide_null(subkey);
    let value_w = to_wide_null(value_name);
    let mut hkey = HKEY::default();

    let open_err = unsafe {
        RegOpenKeyExW(
            root,
            PCWSTR(subkey_w.as_ptr()),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut hkey,
        )
    };
    if open_err != ERROR_SUCCESS {
        bail!("RegOpenKeyExW failed with error {}", open_err.0);
    }
    let _guard = HkeyGuard(hkey);

    let mut reg_type = REG_VALUE_TYPE::default();
    let mut byte_len: u32 = 0;
    let size_err = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(value_w.as_ptr()),
            None,
            Some(&mut reg_type),
            None,
            Some(&mut byte_len),
        )
    };
    if size_err != ERROR_SUCCESS {
        bail!("RegQueryValueExW size query failed with error {}", size_err.0);
    }
    if reg_type != REG_SZ {
        bail!("registry value is not REG_SZ (type={})", reg_type.0);
    }

    let mut buf = vec![0u8; byte_len as usize];
    let read_err = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(value_w.as_ptr()),
            None,
            Some(&mut reg_type),
            Some(buf.as_mut_ptr()),
            Some(&mut byte_len),
        )
    };
    if read_err != ERROR_SUCCESS {
        bail!("RegQueryValueExW read failed with error {}", read_err.0);
    }

    let u16_slice: Vec<u16> = buf[..byte_len as usize]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[lo, hi]| u16::from_le_bytes([lo, hi]))
        .collect();
    let end = u16_slice.iter().position(|&c| c == 0).unwrap_or(u16_slice.len());
    Ok(String::from_utf16_lossy(&u16_slice[..end]))
}

pub(crate) fn read_reg_dword(root: HKEY, subkey: &str, value_name: &str) -> Result<u32> {
    let subkey_w = to_wide_null(subkey);
    let value_w = to_wide_null(value_name);
    let mut hkey = HKEY::default();

    let open_err = unsafe {
        RegOpenKeyExW(
            root,
            PCWSTR(subkey_w.as_ptr()),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut hkey,
        )
    };
    if open_err != ERROR_SUCCESS {
        bail!("RegOpenKeyExW failed with error {}", open_err.0);
    }
    let _guard = HkeyGuard(hkey);

    let mut reg_type = REG_VALUE_TYPE::default();
    let mut val = 0u32;
    let mut byte_len = std::mem::size_of::<u32>() as u32;
    let read_err = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(value_w.as_ptr()),
            None,
            Some(&mut reg_type),
            Some((&mut val as *mut u32).cast::<u8>()),
            Some(&mut byte_len),
        )
    };
    if read_err != ERROR_SUCCESS {
        bail!("RegQueryValueExW DWORD read failed with error {}", read_err.0);
    }
    if reg_type != REG_DWORD || byte_len != 4 {
        bail!("registry value is not REG_DWORD (type={})", reg_type.0);
    }
    Ok(val)
}

fn read_smbios_serial() -> Option<String> {
    let required = unsafe { GetSystemFirmwareTable(RSMB, 0, None) };
    if required <= SMBIOS_HEADER_LEN as u32 {
        return None;
    }
    let mut buf = vec![0u8; required as usize];
    let written = unsafe { GetSystemFirmwareTable(RSMB, 0, Some(buf.as_mut_slice())) };
    if written <= SMBIOS_HEADER_LEN as u32 {
        return None;
    }
    buf.truncate(written as usize);
    parse_smbios_serial(&buf)
}

fn parse_smbios_serial(raw: &[u8]) -> Option<String> {
    if raw.len() <= SMBIOS_HEADER_LEN {
        return None;
    }
    let table_len = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
    let end = SMBIOS_HEADER_LEN.saturating_add(table_len).min(raw.len());
    let data = &raw[SMBIOS_HEADER_LEN..end];

    let mut pos = 0usize;
    let mut baseboard_fallback: Option<String> = None;

    while pos + 4 <= data.len() {
        let struct_type = data[pos];
        let fmt_len = data[pos + 1] as usize;
        if fmt_len < 4 || pos + fmt_len > data.len() {
            break;
        }
        let strings_start = pos + fmt_len;
        let mut cursor = strings_start;
        let mut strings: Vec<&str> = Vec::new();

        while cursor < data.len() {
            if data[cursor] == 0 {
                if cursor == strings_start {
                    cursor += 1;
                }
                cursor += 1;
                break;
            }
            let nul = data[cursor..].iter().position(|&b| b == 0)?;
            let slice = &data[cursor..cursor + nul];
            strings.push(std::str::from_utf8(slice).unwrap_or(""));
            cursor += nul + 1;
            if cursor < data.len() && data[cursor] == 0 {
                cursor += 1;
                break;
            }
        }

        if struct_type == SMBIOS_TYPE_END {
            break;
        }
        if (struct_type == SMBIOS_TYPE_SYSTEM || struct_type == SMBIOS_TYPE_BASEBOARD)
            && fmt_len >= 8
        {
            let serial_idx = data[pos + 7] as usize;
            if serial_idx > 0 {
                if let Some(raw_serial) = strings.get(serial_idx - 1) {
                    if let Some(clean) = normalize_serial(raw_serial) {
                        if struct_type == SMBIOS_TYPE_SYSTEM {
                            return Some(clean);
                        }
                        if baseboard_fallback.is_none() {
                            baseboard_fallback = Some(clean);
                        }
                    }
                }
            }
        }
        pos = cursor;
    }

    baseboard_fallback
}

fn normalize_serial(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "0" | "none"
            | "n/a"
            | "default string"
            | "to be filled by o.e.m."
            | "system serial number"
            | "chassis serial number"
            | "base board serial number"
    ) {
        return None;
    }
    Some(trimmed.to_string())
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

struct HkeyGuard(HKEY);

impl Drop for HkeyGuard {
    fn drop(&mut self) {
        if !self.0 .0.is_null() {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_smbios_type1_serial_and_skips_placeholder() {
        let mut table = Vec::new();
        // Type 1 with placeholder serial index 1
        table.extend_from_slice(&[1, 8, 1, 0, 0, 0, 0, 1]);
        table.extend_from_slice(b"To be filled by O.E.M.\0\0");
        // Type 2 with valid serial index 1
        table.extend_from_slice(&[2, 8, 2, 0, 0, 0, 0, 1]);
        table.extend_from_slice(b"SN-HP-998877\0\0");
        // End-of-table
        table.extend_from_slice(&[127, 4, 3, 0, 0, 0]);

        let mut raw = vec![0u8; 4];
        raw.extend_from_slice(&(table.len() as u32).to_le_bytes());
        raw.extend_from_slice(&table);

        assert_eq!(parse_smbios_serial(&raw).as_deref(), Some("SN-HP-998877"));
        assert_eq!(
            compute_hardware_fingerprint("SN-HP-998877", "GUID-123"),
            "SN-HP-998877|GUID-123"
        );
    }
}
