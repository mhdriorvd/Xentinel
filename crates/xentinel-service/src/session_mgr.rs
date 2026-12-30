use std::ffi::c_void;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use windows::core::{PCSTR, PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, FreeLibrary, LocalFree, BOOL, HANDLE, HLOCAL, HMODULE};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    DuplicateTokenEx, GetTokenInformation, IsWellKnownSid, SecurityIdentification,
    SetTokenInformation, TokenPrimary, TokenSessionId, TokenUser, WinLocalSystemSid,
    PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_ACCESS_MASK, TOKEN_ASSIGN_PRIMARY,
    TOKEN_DUPLICATE, TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::System::RemoteDesktop::{
    WTSFreeMemory, WTSGetActiveConsoleSessionId, WTSQuerySessionInformationW, WTSSessionInfoEx,
    WTSINFOEXW, WTS_CURRENT_SERVER_HANDLE, WTS_SESSIONSTATE_LOCK, WTS_SESSIONSTATE_UNLOCK,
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
const HELPER_IO_JOIN_TIMEOUT: Duration = Duration::from_millis(500);
const CMD_CHANNEL_CAP: usize = 64;
const EVENT_CHANNEL_CAP: usize = 16;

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
    DesktopSwitched { desktop: String },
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

/// Returns an SDDL restricting the `--console` dev pipe to the current user
/// SID, `LocalSystem` (`SY`), and `Builtin Administrators` (`BA`).
pub fn build_console_dev_pipe_sddl() -> Result<String> {
    let sid = current_process_user_sid()?;
    Ok(format!("D:(A;;GA;;;{sid})(A;;GA;;;SY)(A;;GA;;;BA)"))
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

/// Cancel-safe incremental length-prefixed IPC frame reader.
pub struct IpcFrameReader {
    header: [u8; 4],
    header_read: usize,
    body: Vec<u8>,
    body_read: usize,
    body_len: usize,
}

impl Default for IpcFrameReader {
    fn default() -> Self {
        Self::new()
    }
}

impl IpcFrameReader {
    pub fn new() -> Self {
        Self {
            header: [0u8; 4],
            header_read: 0,
            body: Vec::new(),
            body_read: 0,
            body_len: 0,
        }
    }

    pub async fn read_frame<R: AsyncRead + Unpin>(&mut self, reader: &mut R) -> Result<Vec<u8>> {
        while self.header_read < 4 {
            let n = reader
                .read(&mut self.header[self.header_read..])
                .await
                .context("read IPC frame length")?;
            if n == 0 {
                bail!("IPC pipe closed");
            }
            self.header_read += n;
        }

        if self.body_len == 0 {
            let len = u32::from_le_bytes(self.header) as usize;
            // Validate frame bounds strictly before allocation to prevent OOM.
            validate_frame_len(len)?;
            self.body = vec![0u8; len];
            self.body_len = len;
            self.body_read = 0;
        }

        while self.body_read < self.body_len {
            let n = reader
                .read(&mut self.body[self.body_read..])
                .await
                .context("read IPC frame payload")?;
            if n == 0 {
                bail!("IPC pipe closed mid-frame");
            }
            self.body_read += n;
        }

        let payload = std::mem::take(&mut self.body);
        self.header_read = 0;
        self.body_read = 0;
        self.body_len = 0;
        Ok(payload)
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

    let sddl = if use_system_acl {
        build_pipe_security_sddl().to_string()
    } else {
        build_console_dev_pipe_sddl()?
    };
    let sd = parse_sddl_security_descriptor(&sddl)?;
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
}

pub fn is_running_as_system() -> bool {
    let Some(buf) = query_current_token_user() else {
        return false;
    };
    let token_user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    unsafe { IsWellKnownSid(token_user.User.Sid, WinLocalSystemSid) }.as_bool()
}

fn current_process_user_sid() -> Result<String> {
    let buf = query_current_token_user().context("query current process token user SID")?;
    let token_user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    let mut sid_pwstr = PWSTR::null();
    unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_pwstr) }
        .context("ConvertSidToStringSidW failed")?;
    let _guard = LocalFreeGuard(sid_pwstr.0 as *mut c_void);
    if sid_pwstr.0.is_null() {
        bail!("ConvertSidToStringSidW returned null pointer");
    }
    let mut len = 0usize;
    unsafe {
        while *sid_pwstr.0.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(sid_pwstr.0, len);
        Ok(String::from_utf16_lossy(slice))
    }
}

fn query_current_token_user() -> Option<Vec<u64>> {
    let mut token = HANDLE::default();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
        return None;
    }
    let token = HandleGuard(token);

    let mut needed = 0u32;
    let _ = unsafe { GetTokenInformation(token.0, TokenUser, None, 0, &mut needed) };
    if needed == 0 {
        return None;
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
        return None;
    }
    Some(buf)
}

pub fn active_console_session_id() -> Result<u32> {
    let session_id = unsafe { WTSGetActiveConsoleSessionId() };
    if session_id == INVALID_SESSION_ID {
        bail!("no active console session attached");
    }
    Ok(session_id)
}

/// Queries whether the given console session is locked via
/// `WTSQuerySessionInformationW(WTSSessionInfoEx)`.
/// Works reliably from Session 0 (`LocalSystem`).
pub fn query_session_locked(session_id: u32) -> Option<bool> {
    let mut buf: PWSTR = PWSTR::null();
    let mut bytes_returned = 0u32;
    let ok = unsafe {
        WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            session_id,
            WTSSessionInfoEx,
            &mut buf,
            &mut bytes_returned,
        )
    };
    if ok.is_err() || buf.0.is_null() {
        return None;
    }
    let _guard = WtsMemoryGuard(buf.0 as *mut c_void);

    if (bytes_returned as usize) < size_of::<WTSINFOEXW>() {
        return None;
    }
    let info = unsafe { &*(buf.0 as *const WTSINFOEXW) };
    if info.Level != 1 {
        return None;
    }
    let flags = unsafe { info.Data.WTSInfoExLevel1.SessionFlags } as u32;
    match flags {
        WTS_SESSIONSTATE_LOCK => Some(true),
        WTS_SESSIONSTATE_UNLOCK => Some(false),
        _ => None,
    }
}

/// Decides which interactive desktop (`"Default"` vs `"Winlogon"`) the helper
/// should run on by combining Session 0 `WTSSessionInfoEx` lock state with the
/// desktop transition reported by the console `xentinel-helper`.
pub fn resolve_desktop_for_session_state(
    session_locked: Option<bool>,
    reported_desktop: Option<&str>,
) -> &'static str {
    if session_locked == Some(true) {
        return "Winlogon";
    }
    if reported_desktop.is_some_and(|d| d.eq_ignore_ascii_case("Winlogon")) {
        return "Winlogon";
    }
    "Default"
}

struct PipeIo {
    cmd_tx: Option<mpsc::Sender<Vec<u8>>>,
    event_rx: mpsc::Receiver<HelperEvent>,
    reader_task: JoinHandle<()>,
    writer_task: JoinHandle<()>,
}

fn spawn_pipe_io_tasks<S>(stream: S, reported_desktop: Arc<Mutex<Option<String>>>) -> PipeIo
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<Vec<u8>>(CMD_CHANNEL_CAP);
    let (event_tx, event_rx) = mpsc::channel::<HelperEvent>(EVENT_CHANNEL_CAP);

    let writer_task = tokio::spawn(async move {
        while let Some(payload) = cmd_rx.recv().await {
            if write_ipc_frame(&mut writer, &payload).await.is_err() {
                break;
            }
        }
    });

    let reader_task = tokio::spawn(async move {
        let mut frame_reader = IpcFrameReader::new();
        loop {
            let payload = match frame_reader.read_frame(&mut reader).await {
                Ok(p) => p,
                Err(_) => break,
            };
            let ev = match decode_helper_event(&payload) {
                Ok(ev) => ev,
                Err(err) => HelperEvent::Error {
                    message: format!("invalid helper event: {err:#}"),
                },
            };
            if let HelperEvent::DesktopSwitched { ref desktop } = ev {
                if let Ok(mut slot) = reported_desktop.lock() {
                    *slot = Some(desktop.clone());
                }
            }
            match ev {
                // Drop stale frames under backpressure so reader never deadlocks the pipe.
                HelperEvent::TileFrame(_) => {
                    let _ = event_tx.try_send(ev);
                }
                control => {
                    if event_tx.send(control).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    PipeIo {
        cmd_tx: Some(cmd_tx),
        event_rx,
        reader_task,
        writer_task,
    }
}

pub struct HelperBridge {
    pipe_name: String,
    mode: BridgeMode,
    helper_exe: PathBuf,
    io: Option<PipeIo>,
    child: Option<HelperProcess>,
    active_session_id: Option<u32>,
    active_desktop: Option<String>,
    last_session_locked: Option<bool>,
    reported_desktop: Arc<Mutex<Option<String>>>,
}

impl HelperBridge {
    pub fn new(pipe_name: impl Into<String>, mode: BridgeMode, helper_exe: PathBuf) -> Self {
        Self {
            pipe_name: pipe_name.into(),
            mode,
            helper_exe,
            io: None,
            child: None,
            active_session_id: None,
            active_desktop: None,
            last_session_locked: None,
            reported_desktop: Arc::new(Mutex::new(None)),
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

    pub fn is_connected(&self) -> bool {
        self.io
            .as_ref()
            .is_some_and(|io| !io.reader_task.is_finished() && !io.writer_task.is_finished())
    }

    pub async fn start_and_connect(&mut self, timeout: Duration) -> Result<()> {
        if self.io.is_some() || self.child.is_some() {
            self.shutdown().await;
        }
        if !self.helper_exe.is_file() {
            bail!("xentinel-helper binary not found at {}", self.helper_exe.display());
        }

        // Create pipe server before spawning helper to eliminate connect races.
        let use_system_acl = matches!(self.mode, BridgeMode::SystemService);
        let server = create_secured_pipe_server(&self.pipe_name, use_system_acl)?;

        let (child, session_id, desktop, locked) = match self.mode {
            BridgeMode::ConsoleDev => {
                let child = spawn_helper_console(&self.helper_exe, &self.pipe_name)?;
                (child, None, None, None)
            }
            BridgeMode::SystemService => {
                let session_id = active_console_session_id()?;
                let locked = query_session_locked(session_id);
                let reported = self
                    .reported_desktop
                    .lock()
                    .ok()
                    .and_then(|g| g.clone());
                let desktop = resolve_desktop_for_session_state(locked, reported.as_deref())
                    .to_string();
                let child = spawn_helper_in_active_session(
                    &self.helper_exe,
                    &self.pipe_name,
                    session_id,
                    &desktop,
                )?;
                if let Ok(mut slot) = self.reported_desktop.lock() {
                    *slot = Some(desktop.clone());
                }
                (child, Some(session_id), Some(desktop), locked)
            }
        };

        self.child = Some(child);
        self.active_session_id = session_id;
        self.active_desktop = desktop;
        self.last_session_locked = locked;

        let connect_res = tokio::time::timeout(timeout, server.connect()).await;
        match connect_res {
            Ok(Ok(())) => {
                self.io = Some(spawn_pipe_io_tasks(server, Arc::clone(&self.reported_desktop)));
                Ok(())
            }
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
        let tx = self
            .io
            .as_ref()
            .and_then(|io| io.cmd_tx.as_ref())
            .context("HelperBridge is not connected")?
            .clone();
        let payload = encode_helper_command(cmd)?;
        tx.send(payload)
            .await
            .map_err(|_| anyhow::anyhow!("HelperBridge command channel closed"))
    }

    /// Receives the next event from the helper. Cancel-safe inside `tokio::select!`.
    pub async fn recv_event(&mut self) -> Result<HelperEvent> {
        let io = self.io.as_mut().context("HelperBridge is not connected")?;
        io.event_rx
            .recv()
            .await
            .context("HelperBridge event channel closed")
    }

    /// In `SystemService` mode, checks active console session, `WTSSessionInfoEx`
    /// lock state, and helper-reported desktop switches, respawning the helper on
    /// `winsta0\Default` or `winsta0\Winlogon` as needed.
    /// Returns `Ok(true)` if the helper was respawned.
    pub async fn ensure_active_desktop(&mut self, connect_timeout: Duration) -> Result<bool> {
        if self.mode != BridgeMode::SystemService {
            return Ok(false);
        }
        let session_id = active_console_session_id()?;
        let locked = query_session_locked(session_id);

        // When a session unlocks, clear any sticky Winlogon hint from before unlock.
        if self.last_session_locked == Some(true) && locked == Some(false) {
            if let Ok(mut slot) = self.reported_desktop.lock() {
                *slot = None;
            }
        }
        self.last_session_locked = locked;

        let reported = self.reported_desktop.lock().ok().and_then(|g| g.clone());
        let target_desktop = resolve_desktop_for_session_state(locked, reported.as_deref());
        let helper_alive = self.child.as_mut().is_some_and(|c| c.is_running());

        if helper_alive
            && self.is_connected()
            && self.active_session_id == Some(session_id)
            && self.active_desktop.as_deref() == Some(target_desktop)
        {
            return Ok(false);
        }

        self.shutdown().await;
        self.start_and_connect(connect_timeout).await?;
        Ok(true)
    }

    pub async fn shutdown(&mut self) {
        if let Some(mut io) = self.io.take() {
            if let Some(cmd_tx) = io.cmd_tx.take() {
                if let Ok(payload) = encode_helper_command(&HelperCommand::Shutdown) {
                    let _ = tokio::time::timeout(
                        HELPER_SEND_SHUTDOWN_TIMEOUT,
                        cmd_tx.send(payload),
                    )
                    .await;
                }
                // Drop cmd_tx so the writer task flushes Shutdown and exits cleanly.
                drop(cmd_tx);
            }
            let _ = tokio::time::timeout(HELPER_IO_JOIN_TIMEOUT, &mut io.writer_task).await;
            io.writer_task.abort();
            io.reader_task.abort();
            let _ = tokio::time::timeout(Duration::from_millis(100), &mut io.reader_task).await;
        }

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
        if let Some(io) = self.io.take() {
            io.writer_task.abort();
            io.reader_task.abort();
        }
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

struct LocalFreeGuard(*mut c_void);

impl Drop for LocalFreeGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = LocalFree(HLOCAL(self.0));
            }
        }
    }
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
    fn console_dev_pipe_sddl_restricts_access_to_current_user_system_and_admins() {
        let sddl = build_console_dev_pipe_sddl().expect("build console dev SDDL");
        assert!(sddl.starts_with("D:"), "unexpected SDDL: {sddl}");
        assert!(sddl.contains("S-1-5-"), "missing user SID: {sddl}");
        assert!(sddl.contains("SY"));
        assert!(sddl.contains("BA"));
        assert!(!sddl.contains("WD"));
        assert!(!sddl.contains("AU"));
        assert!(!sddl.contains("BU"));
        let sd = parse_sddl_security_descriptor(&sddl).expect("parse console dev SDDL");
        assert!(!sd.0 .0.is_null());
    }

    #[test]
    fn desktop_transition_resolution_combines_lock_state_and_helper_report() {
        assert_eq!(resolve_desktop_for_session_state(Some(true), None), "Winlogon");
        assert_eq!(
            resolve_desktop_for_session_state(Some(true), Some("Default")),
            "Winlogon"
        );
        // Unlocked session with UAC prompt reported by helper -> Winlogon
        assert_eq!(
            resolve_desktop_for_session_state(Some(false), Some("Winlogon")),
            "Winlogon"
        );
        assert_eq!(
            resolve_desktop_for_session_state(Some(false), Some("winlogon")),
            "Winlogon"
        );
        assert_eq!(
            resolve_desktop_for_session_state(Some(false), Some("Default")),
            "Default"
        );
        assert_eq!(resolve_desktop_for_session_state(None, None), "Default");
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

        let switch_ev = HelperEvent::DesktopSwitched {
            desktop: "Winlogon".into(),
        };
        let encoded_switch = encode_helper_event(&switch_ev).unwrap();
        assert_eq!(encoded_switch[0], IPC_TAG_CONTROL);
        assert_eq!(decode_helper_event(&encoded_switch).unwrap(), switch_ev);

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
    async fn bidirectional_pipe_traffic_and_cancel_safe_recv_do_not_deadlock() {
        let pipe = format!(r"\\.\pipe\xentinel-duplex-{}", uuid::Uuid::new_v4());
        let server = create_secured_pipe_server(&pipe, false).expect("create pipe server");

        let large_frame_count = 8usize;
        let burst_cmds = 40usize;
        let client_pipe = pipe.clone();

        let client_task = tokio::spawn(async move {
            let client = ClientOptions::new()
                .open(&client_pipe)
                .expect("open pipe client");
            let (mut r, mut w) = tokio::io::split(client);

            let writer = tokio::spawn(async move {
                for seq in 0..large_frame_count {
                    let tile = TileFrame {
                        seq: seq as u64,
                        monitor_id: 0,
                        screen_w: 1920,
                        screen_h: 1080,
                        encoding: TileEncoding::Jpeg,
                        tiles: vec![DirtyTile {
                            x: 0,
                            y: 0,
                            w: 64,
                            h: 64,
                            // Exceeds the 64 KiB Named Pipe kernel buffer per frame.
                            data: vec![0xAB; 256 * 1024],
                        }],
                    };
                    let encoded = encode_tile_frame(&tile).unwrap();
                    write_ipc_frame(&mut w, &encoded).await.unwrap();
                }
                let switched = encode_helper_event(&HelperEvent::DesktopSwitched {
                    desktop: "Winlogon".into(),
                })
                .unwrap();
                write_ipc_frame(&mut w, &switched).await.unwrap();
                let pong = encode_helper_event(&HelperEvent::Pong).unwrap();
                write_ipc_frame(&mut w, &pong).await.unwrap();
            });

            let reader = tokio::spawn(async move {
                let mut fr = IpcFrameReader::new();
                for i in 0..burst_cmds {
                    let raw = fr.read_frame(&mut r).await.unwrap();
                    assert_eq!(
                        decode_helper_command(&raw).unwrap(),
                        HelperCommand::InjectInput(RemoteInputEvent::MouseMove {
                            norm_x: i as u16,
                            norm_y: (i * 2) as u16,
                            monitor_id: 0,
                        })
                    );
                }
            });

            writer.await.unwrap();
            reader.await.unwrap();
        });

        tokio::time::timeout(Duration::from_secs(5), server.connect())
            .await
            .expect("connect timeout")
            .expect("server connect");

        let reported = Arc::new(Mutex::new(None));
        let mut io = spawn_pipe_io_tasks(server, Arc::clone(&reported));
        let cmd_tx = io.cmd_tx.take().unwrap();

        let sender = tokio::spawn(async move {
            for i in 0..burst_cmds {
                let cmd = encode_helper_command(&HelperCommand::InjectInput(
                    RemoteInputEvent::MouseMove {
                        norm_x: i as u16,
                        norm_y: (i * 2) as u16,
                        monitor_id: 0,
                    },
                ))
                .unwrap();
                cmd_tx.send(cmd).await.unwrap();
            }
            drop(cmd_tx);
        });

        // Prove event_rx.recv() is cancel-safe across tokio::select! timeouts.
        let mut saw_switched = false;
        let mut saw_pong = false;
        let mut frames_seen = 0usize;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !(saw_switched && saw_pong) {
            assert!(tokio::time::Instant::now() < deadline, "duplex test timed out");
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(1)) => {
                    // Intentionally cancel event_rx.recv() repeatedly.
                }
                ev = io.event_rx.recv() => {
                    match ev.expect("event channel unexpectedly closed") {
                        HelperEvent::TileFrame(raw) => {
                            let decoded = decode_tile_frame(&raw).unwrap();
                            assert_eq!(decoded.tiles[0].data.len(), 256 * 1024);
                            frames_seen += 1;
                        }
                        HelperEvent::DesktopSwitched { desktop } => {
                            assert_eq!(desktop, "Winlogon");
                            saw_switched = true;
                        }
                        HelperEvent::Pong => saw_pong = true,
                        other => panic!("unexpected event: {other:?}"),
                    }
                }
            }
        }
        assert!(frames_seen >= 1);
        assert_eq!(reported.lock().unwrap().as_deref(), Some("Winlogon"));

        sender.await.unwrap();
        client_task.await.unwrap();
        io.writer_task.abort();
        io.reader_task.abort();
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
