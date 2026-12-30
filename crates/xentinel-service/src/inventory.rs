use std::ffi::c_void;
use std::net::IpAddr;

use sysinfo::{Disks, Networks, System};
use windows::core::PWSTR;
use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;
use windows::Win32::System::RemoteDesktop::{
    WTSFreeMemory, WTSGetActiveConsoleSessionId, WTSQuerySessionInformationW, WTSUserName,
    WTS_CURRENT_SERVER_HANDLE,
};
use xentinel_protocol::messages::{DiskInfo, HardwareInventory};

use crate::enroll::{
    build_hostname, compute_hardware_fingerprint, read_bios_serial, read_machine_guid,
    read_reg_dword, read_reg_sz,
};

const BYTES_PER_MIB: u64 = 1024 * 1024;
const BYTES_PER_GIB: f64 = 1024.0 * 1024.0 * 1024.0;
const INVALID_SESSION_ID: u32 = u32::MAX;
const WIN11_MIN_BUILD: u32 = 22_000;

pub fn collect_hardware_inventory() -> HardwareInventory {
    let mut sys = System::new();
    sys.refresh_memory();
    sys.refresh_cpu_list(sysinfo::CpuRefreshKind::everything());

    let hostname = build_hostname();
    let last_user = current_console_user();
    let (os_edition, os_build) = read_os_edition_and_build();
    let bios_serial = read_bios_serial();
    let machine_guid = read_machine_guid().unwrap_or_else(|_| "UNKNOWN".to_string());
    let hardware_fingerprint = compute_hardware_fingerprint(&bios_serial, &machine_guid);
    let (manufacturer, model) = read_manufacturer_and_model();

    let cpu = format_cpu_summary(&sys);
    let ram_mb = sys.total_memory() / BYTES_PER_MIB;
    let disks = collect_disks();
    let (ip_address, mac_address) = collect_primary_network();
    let uptime_seconds = System::uptime();

    HardwareInventory {
        hostname,
        last_user,
        os_edition,
        os_build,
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        bios_serial,
        hardware_fingerprint,
        manufacturer,
        model,
        cpu,
        ram_mb,
        disks,
        ip_address,
        mac_address,
        uptime_seconds,
    }
}

/// Returns the active interactive console username (excluding `SYSTEM` / machine account).
pub fn current_console_user() -> Option<String> {
    let session_id = unsafe { WTSGetActiveConsoleSessionId() };
    if session_id != INVALID_SESSION_ID {
        if let Some(name) = query_wts_username(session_id) {
            return Some(name);
        }
    }
    std::env::var("USERNAME")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("SYSTEM") && !s.ends_with('$'))
}

fn query_wts_username(session_id: u32) -> Option<String> {
    let mut buf: PWSTR = PWSTR::null();
    let mut bytes_returned = 0u32;
    let ok = unsafe {
        WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            session_id,
            WTSUserName,
            &mut buf,
            &mut bytes_returned,
        )
    };
    if ok.is_err() || buf.0.is_null() {
        return None;
    }
    let _guard = WtsMemoryGuard(buf.0.cast::<c_void>());
    let u16_len = (bytes_returned as usize) / 2;
    if u16_len == 0 {
        return None;
    }
    let slice = unsafe { std::slice::from_raw_parts(buf.0, u16_len) };
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    let name = String::from_utf16_lossy(&slice[..end]);
    let trimmed = name.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn read_os_edition_and_build() -> (String, String) {
    const CV_KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let product_name = read_reg_sz(HKEY_LOCAL_MACHINE, CV_KEY, "ProductName").ok();
    let edition_id = read_reg_sz(HKEY_LOCAL_MACHINE, CV_KEY, "EditionID").ok();
    let build_number = read_reg_sz(HKEY_LOCAL_MACHINE, CV_KEY, "CurrentBuildNumber").ok();
    let ubr = read_reg_dword(HKEY_LOCAL_MACHINE, CV_KEY, "UBR").ok();

    let edition = format_os_edition(
        product_name.as_deref(),
        edition_id.as_deref(),
        build_number.as_deref(),
    );
    let build = match (build_number.as_deref(), ubr) {
        (Some(b), Some(u)) if !b.trim().is_empty() => format!("{}.{u}", b.trim()),
        (Some(b), None) if !b.trim().is_empty() => b.trim().to_string(),
        _ => "unknown".to_string(),
    };
    (edition, build)
}

fn format_os_edition(
    product_name: Option<&str>,
    edition_id: Option<&str>,
    build_number: Option<&str>,
) -> String {
    let build_num = build_number
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0);
    let major = if build_num >= WIN11_MIN_BUILD {
        "Windows 11"
    } else {
        "Windows 10"
    };

    if let Some(prod) = product_name.map(str::trim).filter(|s| !s.is_empty()) {
        // Windows 11 keeps "Windows 10 ..." inside Registry ProductName.
        if build_num >= WIN11_MIN_BUILD && prod.starts_with("Windows 10") {
            return prod.replacen("Windows 10", "Windows 11", 1);
        }
        return prod.to_string();
    }

    let normalized_edition = edition_id.map(|s| s.trim().to_ascii_lowercase());
    let suffix = match normalized_edition.as_deref() {
        Some("core") | Some("coresinglelanguage") | Some("corecountryspecific") => "Home",
        Some("professional") | Some("professionalworkstation") => "Pro",
        Some("enterprise") | Some("enterpriseeval") => "Enterprise",
        Some("education") => "Education",
        Some(other) if !other.is_empty() => other,
        _ => "Unknown",
    };
    format!("{major} {suffix}")
}

fn read_manufacturer_and_model() -> (String, String) {
    const BIOS_KEY: &str = r"HARDWARE\DESCRIPTION\System\BIOS";
    let manufacturer = ["SystemManufacturer", "BaseBoardManufacturer"]
        .into_iter()
        .find_map(|name| {
            read_reg_sz(HKEY_LOCAL_MACHINE, BIOS_KEY, name)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "Unknown".to_string());

    let model = ["SystemProductName", "BaseBoardProduct"]
        .into_iter()
        .find_map(|name| {
            read_reg_sz(HKEY_LOCAL_MACHINE, BIOS_KEY, name)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "Unknown".to_string());

    (manufacturer, model)
}

fn format_cpu_summary(sys: &System) -> String {
    let cpus = sys.cpus();
    let cores = cpus.len();
    let brand = cpus
        .first()
        .map(|c| c.brand().trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Unknown CPU".to_string());
    if cores > 0 {
        format!("{brand} ({cores} cores)")
    } else {
        brand
    }
}

fn collect_disks() -> Vec<DiskInfo> {
    let disks = Disks::new_with_refreshed_list();
    disks
        .list()
        .iter()
        .filter(|d| d.total_space() > 0)
        .map(|d| {
            let mount = d
                .mount_point()
                .to_string_lossy()
                .trim_end_matches('\\')
                .to_string();
            let fs = d.file_system().to_string_lossy().trim().to_string();
            DiskInfo {
                mount: if mount.is_empty() {
                    d.mount_point().to_string_lossy().to_string()
                } else {
                    mount
                },
                total_gb: round_1_decimal(d.total_space() as f64 / BYTES_PER_GIB),
                free_gb: round_1_decimal(d.available_space() as f64 / BYTES_PER_GIB),
                filesystem: if fs.is_empty() { None } else { Some(fs) },
            }
        })
        .collect()
}

fn collect_primary_network() -> (Option<String>, Option<String>) {
    let networks = Networks::new_with_refreshed_list();
    let mut best: Option<(u8, String, Option<String>)> = None;

    for data in networks.values() {
        let mac = data.mac_address().to_string();
        let mac_opt = (!mac.is_empty() && mac != "00:00:00:00:00:00").then_some(mac);

        for net in data.ip_networks() {
            let IpAddr::V4(v4) = net.addr else {
                continue;
            };
            if v4.is_loopback() || v4.is_unspecified() {
                continue;
            }
            // Prefer RFC1918/routable IPv4 with traffic over APIPA 169.254.x.x.
            let score = if v4.is_link_local() {
                1
            } else if data.total_received() > 0 || data.total_transmitted() > 0 {
                3
            } else {
                2
            };
            let candidate = (score, v4.to_string(), mac_opt.clone());
            if best.as_ref().is_none_or(|b| candidate.0 > b.0) {
                best = Some(candidate);
            }
        }
    }

    match best {
        Some((_, ip, mac)) => (Some(ip), mac),
        None => (None, None),
    }
}

fn round_1_decimal(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

struct WtsMemoryGuard(*mut c_void);

impl Drop for WtsMemoryGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                WTSFreeMemory(self.0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collect_hardware_inventory_returns_valid_windows_fields() {
        let inv = collect_hardware_inventory();
        assert!(!inv.hostname.is_empty());
        assert!(
            inv.os_edition.contains("Windows"),
            "unexpected os_edition: {}",
            inv.os_edition
        );
        assert!(!inv.os_build.is_empty());
        assert!(inv.ram_mb > 0);
        assert!(!inv.cpu.is_empty());
        assert!(!inv.disks.is_empty());
        assert!(inv.disks.iter().any(|d| d.total_gb > 0.0));
        assert!(inv.uptime_seconds > 0);
    }

    #[test]
    fn format_os_edition_fixes_windows_11_product_name_and_fallback() {
        assert_eq!(
            format_os_edition(Some("Windows 10 Home"), Some("Core"), Some("22631")),
            "Windows 11 Home"
        );
        assert_eq!(
            format_os_edition(Some("Windows 10 Pro"), Some("Professional"), Some("26100")),
            "Windows 11 Pro"
        );
        assert_eq!(
            format_os_edition(Some("Windows 10 Pro"), Some("Professional"), Some("19045")),
            "Windows 10 Pro"
        );
        assert_eq!(
            format_os_edition(None, Some("CoreSingleLanguage"), Some("22631")),
            "Windows 11 Home"
        );
    }
}
