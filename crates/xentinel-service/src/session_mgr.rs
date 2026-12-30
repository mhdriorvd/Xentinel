use std::ffi::c_void;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows::core::{PCSTR, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, FreeLibrary, LocalFree, BOOL, HANDLE, HLOCAL, HMODULE,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    DuplicateTokenEx, GetTokenInformation, IsWellKnownSid, SecurityIdentification,
    SetTokenInformation, TokenPrimary, TokenSessionId, TokenUser, WinLocalSystemSid,
    PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_ACCESS_MASK, TOKEN_ASSIGN_PRIMARY,
    TOKEN_DUPLICATE, TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::System::RemoteDesktop::WTSGetActiveConsoleSessionId;
use windows::Win32::System::StationsAndDesktops::{
    CloseDesktop, GetUserObjectInformationW, OpenInputDesktop, DESKTOP_CONTROL_FLAGS,
    DESKTOP_READOBJECTS, HDESK, UOI_NAME,
};
use windows::Win32::System::Threading::{
    CreateProcessAsUserW, GetCurrentProcess, GetExitCodeProcess, OpenProcessToken,
    TerminateProcess, WaitForSingleObject, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT,
    PROCESS_INFORMATION, STARTUPINFOW,
};
use xentinel_protocol::frames::{
    decode_input_event, encode_input_event, RemoteInputEvent, PACKET_TAG_INPUT_EVENT,
    PACKET_TAG_TILE_FRAME,
};
use xentinel_protocol::messages::{QualityPreset, RemoteMode, SpecialKey};

pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\xentinel-ipc";
pub const MAX_IPC_FRAME_SIZE: usize = 8 * 1024 * 1024;
pub const IPC_TAG_TILE_FRAME: u8 = PACKET_TAG_TILE_FRAME;
pub const IPC_TAG_INPUT_EVENT: u8 = PACKET_TAG_INPUT_EVENT;
pub const IPC_TAG_CONTROL: u8 = 0x10;

const PIPE_SECURITY_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)";
const INVALID_SESSION_ID: u32 = u32::MAX;
const STILL_ACTIVE_CODE: u32 = 259;
const MAXIMUM_ALLOWED_MASK: u32 = 0x0200_0000;
const HELPER_SHUTDOWN_GRACE: Duration = Duration::from_secs(2);
const HELPER_SEND_SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonitorInfo {
    pub id: u8,
    pub left: i32,
    pub top: i32,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HelperCommand {
    StartCapture {
        monitor_id: u8,
        mode: RemoteMode,
        quality: QualityPreset,
    },
    StopCapture,
    SetMode {
        mode: RemoteMode,
    },
    SetQuality {
        quality: QualityPreset,
    },
    SetMonitor {
        monitor_id: u8,
    },
    InjectInput(RemoteInputEvent),
    Ping,
    Shutdown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HelperEvent {
    TileFrame(Vec<u8>),
    Monitors { monitors: Vec<MonitorInfo> },
    CaptureStopped { reason: String },
    Pong,
    Error { message: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeMode {
    ConsoleDev,
    SystemService,
}

/// Returns the SDDL restricting the IPC Named Pipe exclusively to
/// `LocalSystem` (`SY`) and `Builtin Administrators` (`BA`).
pub fn build_pipe_security_sddl() -> &'static str {
    PIPE_SECURITY_SDDL
}

/// Dynamically loads `sas.dll` and invokes `SendSAS(FALSE)` to trigger the
/// Secure Attention Sequence (`Ctrl+Alt+Del`).
///
/// Requires running as `LocalSystem` with the `SoftwareSASGeneration` policy
/// configured on Windows.
pub fn send_sas() -> Result<()> {
    if !is_running_as_system() {
        bail!(
            "SendSAS(FALSE) requires running as LocalSystem service with SoftwareSASGeneration policy enabled"
        );
    }

    let dll_name = to_wide_null("sas.dll");
    let hmod = unsafe { LoadLibraryW(PCWSTR(dll_name.as_ptr())) }
        .context("failed to load sas.dll (SendSAS unavailable)")?;
    let _guard = HmoduleGuard(hmod);

    let proc = unsafe { GetProcAddress(hmod, PCSTR(c"SendSAS".as_ptr().cast::<u8>())) }
        .context("SendSAS export not found in sas.dll")?;

    // Win32 signature: VOID WINAPI SendSAS(BOOL AsUser)
    let send_sas_fn: unsafe extern "system" fn(BOOL) = unsafe { std::mem::transmute(proc) };
    unsafe { send_sas_fn(BOOL(0)) };
    Ok(())
}

pub fn encode_helper_command(cmd: &HelperCommand) -> Result<Vec<u8>> {
    let out = match cmd {
        HelperCommand::InjectInput(ev) => encode_input_event(ev).context("encode input event")?,
        other => {
            let mut buf = vec![IPC_TAG_CONTROL];
            let json = serde_json::to_vec(other).context("serialize helper command")?;
            buf.extend_from_slice(&json);
            buf
        }
    };
    validate_frame_len(out.len())?;
    Ok(out)
}

pub fn decode_helper_command(payload: &[u8]) -> Result<HelperCommand> {
    validate_frame_len(payload.len())?;
    match payload[0] {
        IPC_TAG_INPUT_EVENT => Ok(HelperCommand::InjectInput(
            decode_input_event(payload).context("decode input event")?,
        )),
        IPC_TAG_CONTROL => {
            serde_json::from_slice(&payload[1..]).context("deserialize helper command")
        }
        other => bail!("unexpected helper command tag: {other:#04x}"),
    }
}

pub fn encode_helper_event(ev: &HelperEvent) -> Result<Vec<u8>> {
    let out = match ev {
        HelperEvent::TileFrame(raw) => {
            validate_frame_len(raw.len())?;
            if raw[0] != IPC_TAG_TILE_FRAME {
                bail!("raw TileFrame payload has invalid tag: {:#04x}", raw[0]);
            }
            raw.clone()
        }
        other => {
            let mut buf = vec![IPC_TAG_CONTROL];
            let json = serde_json::to_vec(other).context("serialize helper event")?;
            buf.extend_from_slice(&json);
            buf
        }
    };
    validate_frame_len(out.len())?;
    Ok(out)
}

pub fn decode_helper_event(payload: &[u8]) -> Result<HelperEvent> {
    validate_frame_len(payload.len())?;
    match payload[0] {
        IPC_TAG_TILE_FRAME => Ok(HelperEvent::TileFrame(payload.to_vec())),
        IPC_TAG_CONTROL => {
            serde_json::from_slice(&payload[1..]).context("deserialize helper event")
        }
        other => bail!("unexpected helper event tag: {other:#04x}"),
    }
}

pub async fn write_ipc_frame<W: AsyncWrite + Unpin>(writer: &mut W, payload: &[u8]) -> Result<()> {
    validate_frame_len(payload.len())?;
    let len = u32::try_from(payload.len()).context("IPC frame length exceeds u32")?;
    writer
        .write_all(&len.to_le_bytes())
        .await
        .context("write IPC frame length")?;
    writer
        .write_all(payload)
        .await
        .context("write IPC frame payload")?;
    writer.flush().await.context("flush IPC frame")?;
    Ok(())
}

pub async fn read_ipc_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .context("read IPC frame length")?;
    let len = u32::from_le_bytes(len_buf) as usize;
    // Validate frame bounds strictly before allocation to prevent OOM.
    validate_frame_len(len)?;

    let mut payload = vec![0u8; len];
    reader
        .read_exact(&mut payload)
        .await
        .context("read IPC frame payload")?;
    Ok(payload)
}

fn validate_frame_len(len: usize) -> Result<()> {
    if len == 0 {
        bail!("empty IPC frame rejected");
    }
    if len > MAX_IPC_FRAME_SIZE {
        bail!("IPC frame size {len} exceeds maximum {MAX_IPC_FRAME_SIZE} bytes");
    }
    Ok(())
}

pub fn create_secured_pipe_server(pipe_name: &str, use_system_acl: bool) -> Result<NamedPipeServer> {
    let mut opts = ServerOptions::new();
    opts.first_pipe_instance(true).reject_remote_clients(true);

    if use_system_acl {
        let sd = parse_sddl_security_descriptor(build_pipe_security_sddl())?;
        let mut sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0 .0,
            bInheritHandle: BOOL(0),
        };
        let server = unsafe {
            opts.create_with_security_attributes_raw(pipe_name, &mut sa as *mut _ as *mut c_void)
        }
        .with_context(|| format!("create ACL Named Pipe server '{pipe_name}'"))?;
        Ok(server)
    } else {
        opts.create(pipe_name)
            .with_context(|| format!("create dev Named Pipe server '{pipe_name}'"))
    }
}

pub fn is_running_as_system() -> bool {
    let mut token = HANDLE::default();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
        return false;
    }
    let token = HandleGuard(token);

    let mut needed = 0u32;
    let _ = unsafe { GetTokenInformation(token.0, TokenUser, None, 0, &mut needed) };
    if needed == 0 {
        return false;
    }

    // Allocate in u64 units so the buffer satisfies TOKEN_USER alignment.
    let words = (needed as usize).div_ceil(size_of::<u64>());
    let mut buf = vec![0u64; words];
    let ok = unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            Some(buf.as_mut_ptr() as *mut c_void),
            needed,
            &mut needed,
        )
    };
    if ok.is_err() {
        return false;
    }

    let token_user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    unsafe { IsWellKnownSid(token_user.User.Sid, WinLocalSystemSid) }.as_bool()
}

pub fn active_console_session_id() -> Result<u32> {
    let session_id = unsafe { WTSGetActiveConsoleSessionId() };
    if session_id == INVALID_SESSION_ID {
        bail!("no active console session attached");
    }
    Ok(session_id)
}

pub fn detect_input_desktop_name() -> Result<String> {
    let hdesk = unsafe { OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_READOBJECTS) }
        .context("OpenInputDesktop failed")?;
    let _guard = DesktopGuard(hdesk);

    let mut needed = 0u32;
    let _ = unsafe {
        GetUserObjectInformationW(HANDLE(hdesk.0), UOI_NAME, None, 0, Some(&mut needed))
    };
    if needed == 0 {
        bail!("GetUserObjectInformationW(UOI_NAME) returned empty size");
    }

    let units = (needed as usize).div_ceil(size_of::<u16>());
    let mut wide = vec![0u16; units];
    unsafe {
        GetUserObjectInformationW(
            HANDLE(hdesk.0),
            UOI_NAME,
            Some(wide.as_mut_ptr() as *mut c_void),
            (wide.len() * size_of::<u16>()) as u32,
            Some(&mut needed),
        )
    }
    .context("GetUserObjectInformationW(UOI_NAME) failed")?;

    let end = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
    Ok(String::from_utf16_lossy(&wide[..end]))
}

fn resolve_target_desktop() -> String {
    match detect_input_desktop_name() {
        Ok(name) if name.eq_ignore_ascii_case("Winlogon") => "Winlogon".to_string(),
        Ok(_) | Err(_) => "Default".to_string(),
    }
}

pub struct HelperBridge {
    pipe_name: String,
    mode: BridgeMode,
    helper_exe: PathBuf,
    pipe: Option<NamedPipeServer>,
    child: Option<HelperProcess>,
    active_session_id: Option<u32>,
    active_desktop: Option<String>,
}

impl HelperBridge {
    pub fn new(pipe_name: impl Into<String>, mode: BridgeMode, helper_exe: PathBuf) -> Self {
        Self {
            pipe_name: pipe_name.into(),
            mode,
            helper_exe,
            pipe: None,
            child: None,
            active_session_id: None,
            active_desktop: None,
        }
    }

    pub fn default_console() -> Result<Self> {
        Ok(Self::new(
            DEFAULT_PIPE_NAME,
            BridgeMode::ConsoleDev,
            sibling_helper_exe()?,
        ))
    }

    pub fn default_service() -> Result<Self> {
        Ok(Self::new(
            DEFAULT_PIPE_NAME,
            BridgeMode::SystemService,
            sibling_helper_exe()?,
        ))
    }

    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    pub fn active_session(&self) -> Option<u32> {
        self.active_session_id
    }

    pub fn active_desktop(&self) -> Option<&str> {
        self.active_desktop.as_deref()
    }

    pub async fn start_and_connect(&mut self, timeout: Duration) -> Result<()> {
        if self.pipe.is_some() || self.child.is_some() {
            self.shutdown().await;
        }
        if !self.helper_exe.is_file() {
            bail!("xentinel-helper binary not found at {}", self.helper_exe.display());
        }

        // Create pipe server before spawning helper to eliminate connect races.
        let use_system_acl = matches!(self.mode, BridgeMode::SystemService);
        let server = create_secured_pipe_server(&self.pipe_name, use_system_acl)?;

        let (child, session_id, desktop) = match self.mode {
            BridgeMode::ConsoleDev => {
                let child = spawn_helper_console(&self.helper_exe, &self.pipe_name)?;
                (child, None, None)
            }
            BridgeMode::SystemService => {
                let session_id = active_console_session_id()?;
                let desktop = resolve_target_desktop();
                let child = spawn_helper_in_active_session(
                    &self.helper_exe,
                    &self.pipe_name,
                    session_id,
                    &desktop,
                )?;
                (child, Some(session_id), Some(desktop))
            }
        };

        self.child = Some(child);
        self.pipe = Some(server);
        self.active_session_id = session_id;
        self.active_desktop = desktop;

        let pipe = self.pipe.as_mut().expect("pipe just initialized");
        let connect_res = tokio::time::timeout(timeout, pipe.connect()).await;
        match connect_res {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => {
                self.cleanup_immediate();
                Err(err).context("Named Pipe server connect failed")
            }
            Err(_) => {
                self.cleanup_immediate();
                bail!(
                    "timed out waiting for xentinel-helper to connect to '{}'",
                    self.pipe_name
                );
            }
        }
    }

    pub async fn send_command(&mut self, cmd: &HelperCommand) -> Result<()> {
        if matches!(
            cmd,
            HelperCommand::InjectInput(RemoteInputEvent::SpecialKey(SpecialKey::CtrlAltDel))
        ) {
            return send_sas();
        }
        let pipe = self
            .pipe
            .as_mut()
            .context("HelperBridge is not connected")?;
        let payload = encode_helper_command(cmd)?;
        write_ipc_frame(pipe, &payload).await
    }

    pub async fn recv_event(&mut self) -> Result<HelperEvent> {
        let pipe = self
            .pipe
            .as_mut()
            .context("HelperBridge is not connected")?;
        let payload = read_ipc_frame(pipe).await?;
        decode_helper_event(&payload)
    }

    /// In `SystemService` mode, detects console session or `Winlogon`/`Default`
    /// desktop transitions and restarts the helper inside the active desktop.
    /// Returns `Ok(true)` if the helper was respawned.
    pub async fn ensure_active_desktop(&mut self, connect_timeout: Duration) -> Result<bool> {
        if self.mode != BridgeMode::SystemService {
            return Ok(false);
        }
        let session_id = active_console_session_id()?;
        let desktop = resolve_target_desktop();
        let helper_alive = self.child.as_mut().is_some_and(|c| c.is_running());

        if helper_alive
            && self.pipe.is_some()
            && self.active_session_id == Some(session_id)
            && self.active_desktop.as_deref() == Some(desktop.as_str())
        {
            return Ok(false);
        }

        self.shutdown().await;
        self.start_and_connect(connect_timeout).await?;
        Ok(true)
    }

    pub async fn shutdown(&mut self) {
        if let Some(pipe) = self.pipe.as_mut() {
            if let Ok(payload) = encode_helper_command(&HelperCommand::Shutdown) {
                let _ = tokio::time::timeout(
                    HELPER_SEND_SHUTDOWN_TIMEOUT,
                    write_ipc_frame(pipe, &payload),
                )
                .await;
            }
        }
        // Drop pipe handle so the helper also observes EOF if it missed Shutdown.
        self.pipe = None;

        if let Some(mut child) = self.child.take() {
            let deadline = Instant::now() + HELPER_SHUTDOWN_GRACE;
            while child.is_running() && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            if child.is_running() {
                child.force_kill();
            }
        }
        self.active_session_id = None;
        self.active_desktop = None;
    }

    fn cleanup_immediate(&mut self) {
        self.pipe = None;
        if let Some(mut child) = self.child.take() {
            child.force_kill();
        }
        self.active_session_id = None;
        self.active_desktop = None;
    }
}

impl Drop for HelperBridge {
    fn drop(&mut self) {
        self.cleanup_immediate();
    }
}

pub fn sibling_helper_exe() -> Result<PathBuf> {
    let exe = std::env::current_exe().context("resolve current executable path")?;
    let dir = exe
        .parent()
        .context("current executable has no parent directory")?;
    Ok(dir.join("xentinel-helper.exe"))
}

enum HelperProcess {
    Console(Child),
    System(HandleGuard),
}

impl HelperProcess {
    fn is_running(&mut self) -> bool {
        match self {
            Self::Console(child) => matches!(child.try_wait(), Ok(None)),
            Self::System(handle) => {
                let mut code = 0u32;
                let ok = unsafe { GetExitCodeProcess(handle.0, &mut code) }.is_ok();
                ok && code == STILL_ACTIVE_CODE
            }
        }
    }

    fn force_kill(&mut self) {
        match self {
            Self::Console(child) => {
                let _ = child.kill();
                let _ = child.wait();
            }
            Self::System(handle) => unsafe {
                let _ = TerminateProcess(handle.0, 1);
                let _ = WaitForSingleObject(handle.0, 1000);
            },
        }
    }
}

fn spawn_helper_console(helper_exe: &Path, pipe_name: &str) -> Result<HelperProcess> {
    let child = Command::new(helper_exe)
        .args(["--pipe", pipe_name])
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| format!("spawn helper '{}'", helper_exe.display()))?;
    Ok(HelperProcess::Console(child))
}

fn spawn_helper_in_active_session(
    helper_exe: &Path,
    pipe_name: &str,
    session_id: u32,
    desktop_name: &str,
) -> Result<HelperProcess> {
    let mut proc_token = HANDLE::default();
    unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY,
            &mut proc_token,
        )
    }
    .context("OpenProcessToken failed")?;
    let proc_token = HandleGuard(proc_token);

    let mut dup_token = HANDLE::default();
    unsafe {
        DuplicateTokenEx(
            proc_token.0,
            TOKEN_ACCESS_MASK(MAXIMUM_ALLOWED_MASK),
            None,
            SecurityIdentification,
            TokenPrimary,
            &mut dup_token,
        )
    }
    .context("DuplicateTokenEx failed")?;
    let dup_token = HandleGuard(dup_token);

    unsafe {
        SetTokenInformation(
            dup_token.0,
            TokenSessionId,
            &session_id as *const u32 as *const c_void,
            size_of::<u32>() as u32,
        )
    }
    .with_context(|| format!("SetTokenInformation(TokenSessionId={session_id}) failed"))?;

    let mut env_ptr: *mut c_void = std::ptr::null_mut();
    let env_guard = if unsafe { CreateEnvironmentBlock(&mut env_ptr, dup_token.0, false) }.is_ok()
        && !env_ptr.is_null()
    {
        Some(EnvBlockGuard(env_ptr))
    } else {
        None
    };

    let app_wide = to_wide_null(&helper_exe.to_string_lossy());
    let mut cmd_wide = to_wide_null(&format!(
        "\"{}\" --pipe \"{}\"",
        helper_exe.display(),
        pipe_name
    ));
    let mut desktop_wide = to_wide_null(&format!(r"winsta0\{desktop_name}"));

    let startup = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        lpDesktop: PWSTR(desktop_wide.as_mut_ptr()),
        ..Default::default()
    };
    let mut proc_info = PROCESS_INFORMATION::default();
    let mut flags = CREATE_NO_WINDOW;
    if env_guard.is_some() {
        flags |= CREATE_UNICODE_ENVIRONMENT;
    }

    unsafe {
        CreateProcessAsUserW(
            dup_token.0,
            PCWSTR(app_wide.as_ptr()),
            PWSTR(cmd_wide.as_mut_ptr()),
            None,
            None,
            false,
            flags,
            env_guard.as_ref().map(|g| g.0 as *const c_void),
            None,
            &startup,
            &mut proc_info,
        )
    }
    .with_context(|| {
        format!(
            "CreateProcessAsUserW failed for session={session_id} desktop=winsta0\\{desktop_name}"
        )
    })?;

    let _thread_guard = HandleGuard(proc_info.hThread);
    Ok(HelperProcess::System(HandleGuard(proc_info.hProcess)))
}

fn parse_sddl_security_descriptor(sddl: &str) -> Result<SecurityDescriptorGuard> {
    let wide = to_wide_null(sddl);
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(wide.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
    }
    .with_context(|| format!("invalid pipe SDDL '{sddl}'"))?;
    Ok(SecurityDescriptorGuard(sd))
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

struct SecurityDescriptorGuard(PSECURITY_DESCRIPTOR);

impl Drop for SecurityDescriptorGuard {
    fn drop(&mut self) {
        if !self.0 .0.is_null() {
            unsafe {
                let _ = LocalFree(HLOCAL(self.0 .0));
            }
        }
    }
}

struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0 .0.is_null() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct DesktopGuard(HDESK);

impl Drop for DesktopGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0 .0.is_null() {
            unsafe {
                let _ = CloseDesktop(self.0);
            }
        }
    }
}

struct HmoduleGuard(HMODULE);

impl Drop for HmoduleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0 .0.is_null() {
            unsafe {
                let _ = FreeLibrary(self.0);
            }
        }
    }
}

struct EnvBlockGuard(*mut c_void);

impl Drop for EnvBlockGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = DestroyEnvironmentBlock(self.0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::windows::named_pipe::ClientOptions;
    use xentinel_protocol::frames::{
        decode_tile_frame, encode_tile_frame, DirtyTile, MouseButtonKind, TileEncoding, TileFrame,
    };

    #[test]
    fn pipe_sddl_restricts_access_to_system_and_admins() {
        let sddl = build_pipe_security_sddl();
        assert!(sddl.contains("SY"));
        assert!(sddl.contains("BA"));
        assert!(!sddl.contains("WD"));
        assert!(!sddl.contains("AU"));
        assert!(!sddl.contains("BU"));
        // Verify Windows security API parses the SDDL cleanly.
        let sd = parse_sddl_security_descriptor(sddl).expect("parse SDDL");
        assert!(!sd.0 .0.is_null());
    }

    #[test]
    fn helper_command_and_event_tag_routing_matches_protocol() {
        let move_cmd = HelperCommand::InjectInput(RemoteInputEvent::MouseMove {
            norm_x: 1000,
            norm_y: 2000,
            monitor_id: 1,
        });
        let encoded_move = encode_helper_command(&move_cmd).unwrap();
        assert_eq!(encoded_move[0], IPC_TAG_INPUT_EVENT);
        assert_eq!(decode_helper_command(&encoded_move).unwrap(), move_cmd);

        let start_cmd = HelperCommand::StartCapture {
            monitor_id: 0,
            mode: RemoteMode::LiveView,
            quality: QualityPreset::HighText,
        };
        let encoded_start = encode_helper_command(&start_cmd).unwrap();
        assert_eq!(encoded_start[0], IPC_TAG_CONTROL);
        assert_eq!(decode_helper_command(&encoded_start).unwrap(), start_cmd);

        let raw_tile = encode_tile_frame(&TileFrame {
            seq: 1,
            monitor_id: 0,
            screen_w: 1280,
            screen_h: 720,
            encoding: TileEncoding::Jpeg,
            tiles: vec![],
        })
        .unwrap();
        let encoded_tile = encode_helper_event(&HelperEvent::TileFrame(raw_tile.clone())).unwrap();
        assert_eq!(encoded_tile, raw_tile);
        assert_eq!(
            decode_helper_event(&encoded_tile).unwrap(),
            HelperEvent::TileFrame(raw_tile)
        );

        assert!(encode_helper_event(&HelperEvent::TileFrame(vec![0x99, 0x01])).is_err());
        assert!(decode_helper_command(&[0x77, 0x01]).is_err());
        assert!(decode_helper_event(&[0x77, 0x01]).is_err());
    }

    #[tokio::test]
    async fn named_pipe_bridge_transfers_tile_frames_and_input_events() {
        let pipe = format!(r"\\.\pipe\xentinel-test-{}", uuid::Uuid::new_v4());
        let mut server = create_secured_pipe_server(&pipe, false).expect("create pipe server");

        let client_pipe = pipe.clone();
        let client_task = tokio::spawn(async move {
            let mut client = ClientOptions::new()
                .open(&client_pipe)
                .expect("open pipe client");

            let monitors = HelperEvent::Monitors {
                monitors: vec![MonitorInfo {
                    id: 0,
                    left: 0,
                    top: 0,
                    width: 1920,
                    height: 1080,
                }],
            };
            write_ipc_frame(&mut client, &encode_helper_event(&monitors).unwrap())
                .await
                .unwrap();

            let cmd_bytes = read_ipc_frame(&mut client).await.unwrap();
            assert_eq!(cmd_bytes[0], IPC_TAG_CONTROL);
            assert_eq!(
                decode_helper_command(&cmd_bytes).unwrap(),
                HelperCommand::StartCapture {
                    monitor_id: 0,
                    mode: RemoteMode::RemoteControl,
                    quality: QualityPreset::Auto,
                }
            );

            let frame = TileFrame {
                seq: 7,
                monitor_id: 0,
                screen_w: 1920,
                screen_h: 1080,
                encoding: TileEncoding::Jpeg,
                tiles: vec![DirtyTile {
                    x: 64,
                    y: 128,
                    w: 64,
                    h: 64,
                    data: vec![0xFF, 0xD8, 0x01, 0x02, 0xFF, 0xD9],
                }],
            };
            let raw_frame = encode_tile_frame(&frame).unwrap();
            write_ipc_frame(&mut client, &raw_frame).await.unwrap();

            let input_bytes = read_ipc_frame(&mut client).await.unwrap();
            assert_eq!(input_bytes[0], IPC_TAG_INPUT_EVENT);
            assert_eq!(
                decode_helper_command(&input_bytes).unwrap(),
                HelperCommand::InjectInput(RemoteInputEvent::MouseButton {
                    button: MouseButtonKind::Left,
                    pressed: true,
                })
            );

            let bad_len = ((MAX_IPC_FRAME_SIZE + 1) as u32).to_le_bytes();
            client.write_all(&bad_len).await.unwrap();
            client.flush().await.unwrap();
        });

        tokio::time::timeout(Duration::from_secs(5), server.connect())
            .await
            .expect("connect timeout")
            .expect("server connect");

        let mon_bytes = read_ipc_frame(&mut server).await.unwrap();
        assert!(matches!(
            decode_helper_event(&mon_bytes).unwrap(),
            HelperEvent::Monitors { monitors } if monitors.len() == 1
        ));

        let start = encode_helper_command(&HelperCommand::StartCapture {
            monitor_id: 0,
            mode: RemoteMode::RemoteControl,
            quality: QualityPreset::Auto,
        })
        .unwrap();
        write_ipc_frame(&mut server, &start).await.unwrap();

        let tile_bytes = read_ipc_frame(&mut server).await.unwrap();
        assert_eq!(tile_bytes[0], IPC_TAG_TILE_FRAME);
        match decode_helper_event(&tile_bytes).unwrap() {
            HelperEvent::TileFrame(raw) => {
                let decoded = decode_tile_frame(&raw).unwrap();
                assert_eq!(decoded.seq, 7);
                assert_eq!(decoded.tiles.len(), 1);
            }
            other => panic!("expected TileFrame, got {other:?}"),
        }

        let ev = encode_helper_command(&HelperCommand::InjectInput(
            RemoteInputEvent::MouseButton {
                button: MouseButtonKind::Left,
                pressed: true,
            },
        ))
        .unwrap();
        write_ipc_frame(&mut server, &ev).await.unwrap();

        let err = read_ipc_frame(&mut server).await.unwrap_err();
        assert!(
            err.to_string().contains("exceeds maximum"),
            "unexpected error: {err:#}"
        );

        client_task.await.unwrap();
    }

    #[tokio::test]
    async fn zero_length_and_oversized_writes_are_rejected() {
        let mut sink = Vec::new();
        assert!(write_ipc_frame(&mut sink, &[]).await.is_err());

        let mut reader = &0u32.to_le_bytes()[..];
        let err = read_ipc_frame(&mut reader).await.unwrap_err();
        assert!(err.to_string().contains("empty"), "unexpected error: {err:#}");

        let too_big = ((MAX_IPC_FRAME_SIZE + 1024) as u32).to_le_bytes();
        let mut big_reader = &too_big[..];
        let err = read_ipc_frame(&mut big_reader).await.unwrap_err();
        assert!(
            err.to_string().contains("exceeds maximum"),
            "unexpected error: {err:#}"
        );
    }
}
