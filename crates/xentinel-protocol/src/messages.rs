use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::ReleaseManifest;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteMode {
    LiveView,
    RemoteControl,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QualityPreset {
    Auto,
    HighText,
    LowBandwidth,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum SpecialKey {
    CtrlAltDel = 1,
    Win = 2,
    AltTab = 3,
    TaskManager = 4,
    LockScreen = 5,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShellKind {
    PowerShell,
    Cmd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateState {
    Pending,
    Downloading,
    Updated,
    RolledBack,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskInfo {
    pub mount: String,
    pub total_gb: f64,
    pub free_gb: f64,
    #[serde(default)]
    pub filesystem: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HardwareInventory {
    pub hostname: String,
    #[serde(default)]
    pub last_user: Option<String>,
    pub os_edition: String,
    pub os_build: String,
    pub agent_version: String,
    pub bios_serial: String,
    pub hardware_fingerprint: String,
    pub manufacturer: String,
    pub model: String,
    pub cpu: String,
    pub ram_mb: u64,
    pub disks: Vec<DiskInfo>,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub mac_address: Option<String>,
    pub uptime_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnrollRequest {
    pub enrollment_token: String,
    pub hostname: String,
    pub public_key_b64: String,
    pub hardware_fingerprint: String,
    pub agent_version: String,
    #[serde(default)]
    pub inventory: Option<HardwareInventory>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollResponse {
    pub device_id: Uuid,
    pub rotated_existing: bool,
    pub heartbeat_interval_secs: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonitorInfo {
    pub id: u8,
    pub left: i32,
    pub top: i32,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellResult {
    pub job_id: Uuid,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub truncated: bool,
    pub completed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateStatus {
    pub version: String,
    pub state: UpdateState,
    #[serde(default)]
    pub detail: Option<String>,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentMessage {
    AuthResponse {
        device_id: Uuid,
        signature_b64: String,
    },
    Heartbeat {
        agent_version: String,
        active_user: Option<String>,
        screen_locked: bool,
        idle_seconds: u64,
        uptime_seconds: u64,
        timestamp: DateTime<Utc>,
    },
    Inventory(Box<HardwareInventory>),
    ShellOutputChunk {
        job_id: Uuid,
        is_stderr: bool,
        chunk: String,
    },
    ShellCompleted(ShellResult),
    UpdateStatus(UpdateStatus),
    CaptureStopped {
        session_id: Uuid,
        reason: String,
    },
    Monitors {
        monitors: Vec<MonitorInfo>,
    },
    Error {
        code: String,
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMessage {
    AuthChallenge {
        nonce: String,
    },
    AuthOk {
        heartbeat_interval_secs: u32,
    },
    StartCapture {
        session_id: Uuid,
        mode: RemoteMode,
        quality: QualityPreset,
        monitor_id: u8,
    },
    StopCapture {
        session_id: Uuid,
    },
    SetRemoteMode {
        session_id: Uuid,
        mode: RemoteMode,
    },
    SetQuality {
        session_id: Uuid,
        quality: QualityPreset,
    },
    SelectMonitor {
        session_id: Uuid,
        monitor_id: u8,
    },
    RunShell {
        job_id: Uuid,
        shell: ShellKind,
        command: String,
        timeout_secs: u32,
    },
    TriggerUpdate {
        manifest: ReleaseManifest,
        download_url: String,
    },
    RequestInventory,
    Revoke {
        reason: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_messages_json_roundtrip() {
        let msg = AgentMessage::Heartbeat {
            agent_version: "0.1.0".into(),
            active_user: Some("budi".into()),
            screen_locked: false,
            idle_seconds: 12,
            uptime_seconds: 3600,
            timestamp: Utc::now(),
        };
        let json = serde_json::to_string(&msg).unwrap();
        assert!(json.contains("\"type\":\"heartbeat\""));
        let decoded: AgentMessage = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, msg);

        let srv = ServerMessage::StartCapture {
            session_id: Uuid::new_v4(),
            mode: RemoteMode::LiveView,
            quality: QualityPreset::Auto,
            monitor_id: 0,
        };
        let srv_json = serde_json::to_string(&srv).unwrap();
        assert!(srv_json.contains("\"type\":\"start_capture\""));
        let srv_decoded: ServerMessage = serde_json::from_str(&srv_json).unwrap();
        assert_eq!(srv_decoded, srv);

        let enroll = EnrollRequest {
            enrollment_token: "tok-123".into(),
            hostname: "LAPTOP-FIN-01".into(),
            public_key_b64: "AAAA".into(),
            hardware_fingerprint: "deadbeef".into(),
            agent_version: "0.1.0".into(),
            inventory: Some(HardwareInventory {
                hostname: "LAPTOP-FIN-01".into(),
                last_user: Some("siti".into()),
                os_edition: "Windows 11 Home".into(),
                os_build: "22631".into(),
                agent_version: "0.1.0".into(),
                bios_serial: "SN-999".into(),
                hardware_fingerprint: "deadbeef".into(),
                manufacturer: "Lenovo".into(),
                model: "IdeaPad 3".into(),
                cpu: "i5-1235U".into(),
                ram_mb: 16384,
                disks: vec![DiskInfo {
                    mount: "C:".into(),
                    total_gb: 512.0,
                    free_gb: 210.5,
                    filesystem: Some("NTFS".into()),
                }],
                ip_address: Some("192.168.1.42".into()),
                mac_address: Some("00:11:22:33:44:55".into()),
                uptime_seconds: 7200,
            }),
        };
        let enroll_json = serde_json::to_string(&enroll).unwrap();
        assert_eq!(serde_json::from_str::<EnrollRequest>(&enroll_json).unwrap(), enroll);

        let inv_msg = AgentMessage::Inventory(Box::new(enroll.inventory.clone().unwrap()));
        let inv_json = serde_json::to_string(&inv_msg).unwrap();
        assert!(inv_json.contains("\"type\":\"inventory\""));
        assert_eq!(serde_json::from_str::<AgentMessage>(&inv_json).unwrap(), inv_msg);

        let upd = AgentMessage::UpdateStatus(UpdateStatus {
            version: "0.2.0".into(),
            state: UpdateState::RolledBack,
            detail: Some("health check timeout".into()),
            timestamp: Utc::now(),
        });
        let upd_json = serde_json::to_string(&upd).unwrap();
        assert!(upd_json.contains("\"rolled_back\""));
        assert_eq!(serde_json::from_str::<AgentMessage>(&upd_json).unwrap(), upd);

        let mons = AgentMessage::Monitors {
            monitors: vec![
                MonitorInfo {
                    id: 0,
                    left: 0,
                    top: 0,
                    width: 1920,
                    height: 1080,
                },
                MonitorInfo {
                    id: 1,
                    left: 1920,
                    top: 0,
                    width: 1280,
                    height: 720,
                },
            ],
        };
        let mons_json = serde_json::to_string(&mons).unwrap();
        assert!(mons_json.contains("\"type\":\"monitors\""));
        assert!(mons_json.contains("\"left\":1920"));
        assert_eq!(serde_json::from_str::<AgentMessage>(&mons_json).unwrap(), mons);
    }
}
