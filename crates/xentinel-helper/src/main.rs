use std::ffi::c_void;
use std::mem::size_of;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::StationsAndDesktops::{
    CloseDesktop, GetThreadDesktop, GetUserObjectInformationW, OpenInputDesktop,
    DESKTOP_CONTROL_FLAGS, DESKTOP_READOBJECTS, HDESK, UOI_NAME,
};
use windows::Win32::System::Threading::GetCurrentThreadId;
use xentinel_helper::capture::{enable_dpi_awareness, enumerate_monitors, MonitorRect, ScreenCapturer};
use xentinel_helper::input::{inject_input, virtual_desktop_bounds};
use xentinel_protocol::frames::{
    decode_input_event, encode_tile_frame, RemoteInputEvent, PACKET_TAG_INPUT_EVENT,
    PACKET_TAG_TILE_FRAME,
};
use xentinel_protocol::messages::{MonitorInfo, QualityPreset, RemoteMode, SpecialKey};

const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\xentinel-ipc";
const MAX_IPC_FRAME_SIZE: usize = 8 * 1024 * 1024;
const IPC_TAG_TILE_FRAME: u8 = PACKET_TAG_TILE_FRAME;
const IPC_TAG_INPUT_EVENT: u8 = PACKET_TAG_INPUT_EVENT;
const IPC_TAG_CONTROL: u8 = 0x10;
const ERROR_PIPE_BUSY: i32 = 231;
const ERROR_FILE_NOT_FOUND: i32 = 2;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const LIVE_VIEW_INTERVAL: Duration = Duration::from_millis(500);
const REMOTE_CONTROL_INTERVAL: Duration = Duration::from_millis(66);
const DESKTOP_POLL_ACTIVE: Duration = Duration::from_millis(250);
const DESKTOP_POLL_IDLE: Duration = Duration::from_secs(1);
const CMD_CHANNEL_CAP: usize = 64;
const CTRL_CHANNEL_CAP: usize = 32;
const FRAME_CHANNEL_CAP: usize = 2;

fn monitor_info_from_rect(m: MonitorRect) -> MonitorInfo {
    MonitorInfo {
        id: m.id,
        left: m.left,
        top: m.top,
        width: m.width,
        height: m.height,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum HelperCommand {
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
enum HelperEvent {
    Monitors { monitors: Vec<MonitorInfo> },
    CaptureStopped { reason: String },
    DesktopSwitched { desktop: String },
    Pong,
    Error { message: String },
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

fn read_desktop_name(hdesk: HDESK) -> Result<String> {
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

fn detect_thread_desktop_name() -> Option<&'static str> {
    let hdesk = unsafe { GetThreadDesktop(GetCurrentThreadId()) }.ok()?;
    let name = read_desktop_name(hdesk).ok()?;
    normalize_desktop_name(&name)
}

fn detect_input_desktop_name() -> Option<&'static str> {
    let hdesk = unsafe { OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_READOBJECTS) }
        .ok()?;
    let _guard = DesktopGuard(hdesk);
    let name = read_desktop_name(hdesk).ok()?;
    normalize_desktop_name(&name)
}

fn normalize_desktop_name(name: &str) -> Option<&'static str> {
    if name.eq_ignore_ascii_case("Winlogon") {
        Some("Winlogon")
    } else if name.eq_ignore_ascii_case("Default") {
        Some("Default")
    } else {
        None
    }
}

// Cancel-safe incremental frame reader so tokio::select! never loses bytes mid-frame.
struct IpcFrameReader {
    header: [u8; 4],
    header_read: usize,
    body: Vec<u8>,
    body_read: usize,
    body_len: usize,
}

impl IpcFrameReader {
    fn new() -> Self {
        Self {
            header: [0u8; 4],
            header_read: 0,
            body: Vec::new(),
            body_read: 0,
            body_len: 0,
        }
    }

    async fn read_frame<R: AsyncRead + Unpin>(&mut self, reader: &mut R) -> Result<Vec<u8>> {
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
            if len == 0 {
                bail!("empty IPC frame rejected");
            }
            if len > MAX_IPC_FRAME_SIZE {
                bail!("IPC frame size {len} exceeds maximum {MAX_IPC_FRAME_SIZE} bytes");
            }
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

async fn write_ipc_frame<W: AsyncWrite + Unpin>(writer: &mut W, payload: &[u8]) -> Result<()> {
    if payload.is_empty() {
        bail!("empty IPC frame rejected");
    }
    if payload.len() > MAX_IPC_FRAME_SIZE {
        bail!(
            "IPC frame size {} exceeds maximum {MAX_IPC_FRAME_SIZE} bytes",
            payload.len()
        );
    }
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

fn encode_event(ev: &HelperEvent) -> Result<Vec<u8>> {
    let mut payload = vec![IPC_TAG_CONTROL];
    payload.extend_from_slice(&serde_json::to_vec(ev).context("serialize helper event")?);
    Ok(payload)
}

async fn send_ctrl_event(ctrl_tx: &mpsc::Sender<Vec<u8>>, ev: &HelperEvent) -> Result<()> {
    let payload = encode_event(ev)?;
    ctrl_tx
        .send(payload)
        .await
        .map_err(|_| anyhow::anyhow!("control outbound channel closed"))
}

fn decode_command(payload: &[u8]) -> Result<HelperCommand> {
    if payload.is_empty() {
        bail!("empty IPC command");
    }
    match payload[0] {
        IPC_TAG_INPUT_EVENT => Ok(HelperCommand::InjectInput(
            decode_input_event(payload).context("decode input event")?,
        )),
        IPC_TAG_CONTROL => {
            serde_json::from_slice(&payload[1..]).context("deserialize helper command")
        }
        other => bail!("unexpected IPC command tag: {other:#04x}"),
    }
}

async fn connect_pipe_with_retry(pipe_name: &str, timeout: Duration) -> Result<NamedPipeClient> {
    let deadline = Instant::now() + timeout;
    loop {
        match ClientOptions::new().open(pipe_name) {
            Ok(client) => return Ok(client),
            Err(err)
                if matches!(
                    err.raw_os_error(),
                    Some(ERROR_PIPE_BUSY) | Some(ERROR_FILE_NOT_FOUND)
                ) && Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(err) => {
                return Err(err).with_context(|| format!("open Named Pipe '{pipe_name}'"));
            }
        }
    }
}

fn capture_interval(mode: RemoteMode) -> Duration {
    match mode {
        RemoteMode::LiveView => LIVE_VIEW_INTERVAL,
        RemoteMode::RemoteControl => REMOTE_CONTROL_INTERVAL,
    }
}

fn select_monitor(monitors: &[MonitorRect], monitor_id: u8) -> Option<MonitorRect> {
    monitors
        .iter()
        .copied()
        .find(|m| m.id == monitor_id)
        .or_else(|| monitors.first().copied())
}

fn main() -> Result<()> {
    enable_dpi_awareness();

    let mut args = std::env::args().skip(1);
    let mut selftest_capture = false;
    let mut pipe_name = DEFAULT_PIPE_NAME.to_string();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--selftest-capture" => selftest_capture = true,
            "--pipe" => {
                pipe_name = args
                    .next()
                    .context("missing value for --pipe <pipe_name>")?;
            }
            other => bail!(
                "unknown argument '{other}'. Usage: xentinel-helper [--selftest-capture | --pipe <pipe_name>]"
            ),
        }
    }

    if selftest_capture {
        let monitors = enumerate_monitors()?;
        if monitors.is_empty() {
            bail!("no display monitors enumerated");
        }

        println!("monitors ({}):", monitors.len());
        for m in &monitors {
            println!(
                "  id={} origin=({}, {}) size={}x{}",
                m.id, m.left, m.top, m.width, m.height
            );
        }

        let primary = monitors
            .iter()
            .copied()
            .find(|m| m.id == 0)
            .unwrap_or(monitors[0]);

        let mut capturer = ScreenCapturer::new(primary, QualityPreset::Auto);
        let frame = capturer.capture_frame()?;
        let encoded = encode_tile_frame(&frame)?;

        println!(
            "selftest: backend={:?} monitor={} resolution={}x{} dirty_tiles={} encoded_bytes={}",
            capturer.last_backend(),
            frame.monitor_id,
            frame.screen_w,
            frame.screen_h,
            frame.tiles.len(),
            encoded.len()
        );
        if let Some(reason) = capturer.last_fallback_reason() {
            println!("selftest: dxgi_fallback_reason={reason}");
        }
        return Ok(());
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .context("init helper tokio runtime")?;
    rt.block_on(run_pipe_client(&pipe_name))
}

struct CaptureOutcome {
    gen: u64,
    capturer: ScreenCapturer,
    encoded: Result<Option<Vec<u8>>>,
}

struct HelperState {
    monitors: Vec<MonitorRect>,
    active_monitor: Option<MonitorRect>,
    mode: RemoteMode,
    quality: QualityPreset,
    capturing: bool,
    capture_gen: u64,
    capturer: Option<ScreenCapturer>,
    in_flight: Option<JoinHandle<CaptureOutcome>>,
    ticker: Option<tokio::time::Interval>,
    sent_initial_frame: bool,
    current_desktop: &'static str,
    last_reported_desktop: Option<&'static str>,
}

impl HelperState {
    fn new(monitors: Vec<MonitorRect>, current_desktop: &'static str) -> Self {
        Self {
            monitors,
            active_monitor: None,
            mode: RemoteMode::LiveView,
            quality: QualityPreset::Auto,
            capturing: false,
            capture_gen: 0,
            capturer: None,
            in_flight: None,
            ticker: None,
            sent_initial_frame: false,
            current_desktop,
            last_reported_desktop: None,
        }
    }

    fn is_capturing(&self) -> bool {
        self.capturing
    }

    fn reset_ticker(&mut self) {
        let mut interval = tokio::time::interval(capture_interval(self.mode));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        self.ticker = Some(interval);
    }

    fn stop_capture(&mut self) {
        self.capturing = false;
        self.active_monitor = None;
        self.capture_gen = self.capture_gen.wrapping_add(1);
        self.capturer = None;
        self.ticker = None;
        self.sent_initial_frame = false;
    }

    fn set_active_monitor(&mut self, mon: MonitorRect) {
        self.active_monitor = Some(mon);
        self.capture_gen = self.capture_gen.wrapping_add(1);
        self.sent_initial_frame = false;
        if let Some(cap) = self.capturer.as_mut() {
            cap.set_monitor(mon);
        }
    }

    async fn check_desktop_switch(&mut self, ctrl_tx: &mpsc::Sender<Vec<u8>>) -> Result<()> {
        let Some(input_desktop) = detect_input_desktop_name() else {
            return Ok(());
        };
        if input_desktop != self.current_desktop && self.last_reported_desktop != Some(input_desktop)
        {
            self.last_reported_desktop = Some(input_desktop);
            send_ctrl_event(
                ctrl_tx,
                &HelperEvent::DesktopSwitched {
                    desktop: input_desktop.to_string(),
                },
            )
            .await?;
        } else if input_desktop == self.current_desktop {
            self.last_reported_desktop = None;
        }
        Ok(())
    }

    async fn handle_command(
        &mut self,
        ctrl_tx: &mpsc::Sender<Vec<u8>>,
        cmd: HelperCommand,
    ) -> Result<bool> {
        match cmd {
            HelperCommand::StartCapture {
                monitor_id,
                mode,
                quality,
            } => {
                if let Ok(fresh) = enumerate_monitors() {
                    if !fresh.is_empty() {
                        self.monitors = fresh;
                    }
                }
                send_ctrl_event(
                    ctrl_tx,
                    &HelperEvent::Monitors {
                        monitors: self
                            .monitors
                            .iter()
                            .copied()
                            .map(monitor_info_from_rect)
                            .collect(),
                    },
                )
                .await?;
                let Some(mon) = select_monitor(&self.monitors, monitor_id) else {
                    send_ctrl_event(
                        ctrl_tx,
                        &HelperEvent::Error {
                            message: "no display monitors available".into(),
                        },
                    )
                    .await?;
                    return Ok(false);
                };
                self.mode = mode;
                self.quality = quality;
                self.active_monitor = Some(mon);
                self.capturing = true;
                self.capture_gen = self.capture_gen.wrapping_add(1);
                self.sent_initial_frame = false;
                self.capturer = Some(ScreenCapturer::new(mon, quality));
                self.reset_ticker();
            }
            HelperCommand::StopCapture => {
                self.stop_capture();
                send_ctrl_event(
                    ctrl_tx,
                    &HelperEvent::CaptureStopped {
                        reason: "stopped".into(),
                    },
                )
                .await?;
            }
            HelperCommand::SetMode { mode } => {
                self.mode = mode;
                if self.is_capturing() {
                    self.reset_ticker();
                }
            }
            HelperCommand::SetQuality { quality } => {
                self.quality = quality;
                if let Some(cap) = self.capturer.as_mut() {
                    cap.set_quality(quality);
                }
            }
            HelperCommand::SetMonitor { monitor_id } => {
                if let Ok(fresh) = enumerate_monitors() {
                    if !fresh.is_empty() {
                        self.monitors = fresh;
                    }
                }
                if let Some(mon) = select_monitor(&self.monitors, monitor_id) {
                    self.set_active_monitor(mon);
                } else {
                    send_ctrl_event(
                        ctrl_tx,
                        &HelperEvent::Error {
                            message: format!("monitor id {monitor_id} not found"),
                        },
                    )
                    .await?;
                }
            }
            HelperCommand::InjectInput(ev) => {
                if !self.is_capturing() || self.mode != RemoteMode::RemoteControl {
                    send_ctrl_event(
                        ctrl_tx,
                        &HelperEvent::Error {
                            message: "input ignored outside active RemoteControl mode".into(),
                        },
                    )
                    .await?;
                    return Ok(false);
                }
                if matches!(ev, RemoteInputEvent::SpecialKey(SpecialKey::CtrlAltDel)) {
                    send_ctrl_event(
                        ctrl_tx,
                        &HelperEvent::Error {
                            message: "Ctrl+Alt+Del must be sent via SendSAS".into(),
                        },
                    )
                    .await?;
                    return Ok(false);
                }
                if let Err(err) = inject_input(&ev, &self.monitors, virtual_desktop_bounds()) {
                    send_ctrl_event(
                        ctrl_tx,
                        &HelperEvent::Error {
                            message: format!("inject input failed: {err:#}"),
                        },
                    )
                    .await?;
                }
            }
            HelperCommand::Ping => {
                send_ctrl_event(ctrl_tx, &HelperEvent::Pong).await?;
            }
            HelperCommand::Shutdown => {
                self.stop_capture();
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn spawn_capture_if_ready(&mut self) {
        if !self.capturing || self.in_flight.is_some() {
            return;
        }
        let Some(mut cap) = self.capturer.take() else {
            return;
        };
        let sent_initial = self.sent_initial_frame;
        let gen = self.capture_gen;
        self.in_flight = Some(tokio::task::spawn_blocking(move || {
            let encoded = match cap.capture_frame() {
                Ok(frame) => {
                    if frame.tiles.is_empty() && sent_initial {
                        Ok(None)
                    } else {
                        encode_tile_frame(&frame)
                            .context("encode captured TileFrame")
                            .and_then(|bytes| {
                                if bytes.first().copied() != Some(IPC_TAG_TILE_FRAME) {
                                    bail!("encoded frame missing tile tag");
                                }
                                Ok(Some(bytes))
                            })
                    }
                }
                Err(err) => Err(err),
            };
            CaptureOutcome {
                gen,
                capturer: cap,
                encoded,
            }
        }));
    }

    async fn finish_capture(
        &mut self,
        outcome: CaptureOutcome,
        ctrl_tx: &mpsc::Sender<Vec<u8>>,
        frame_tx: &mpsc::Sender<Vec<u8>>,
    ) -> Result<()> {
        if !self.capturing {
            // Capture was stopped while in flight; drop both frame and capturer.
            return Ok(());
        }

        // Always restore the capturer while active so SetMonitor/SetQuality during an
        // in-flight capture never leaves self.capturer == None and stalls future ticks.
        if self.capturer.is_none() {
            let mut cap = outcome.capturer;
            cap.set_quality(self.quality);
            if let Some(mon) = self.active_monitor {
                cap.set_monitor(mon);
            }
            self.capturer = Some(cap);
        }

        if outcome.gen != self.capture_gen {
            // Discard stale frame bytes from before the restart/monitor change.
            return Ok(());
        }

        match outcome.encoded {
            Ok(Some(bytes)) => {
                // Drop stale frames under backpressure instead of stalling commands/control.
                let _ = frame_tx.try_send(bytes);
                self.sent_initial_frame = true;
            }
            Ok(None) => {}
            Err(err) => {
                let _ = send_ctrl_event(
                    ctrl_tx,
                    &HelperEvent::Error {
                        message: format!("capture failed: {err:#}"),
                    },
                )
                .await;
                self.check_desktop_switch(ctrl_tx).await?;
            }
        }
        Ok(())
    }
}

async fn run_pipe_client(pipe_name: &str) -> Result<()> {
    let pipe = connect_pipe_with_retry(pipe_name, CONNECT_TIMEOUT).await?;
    let (mut reader, mut writer) = tokio::io::split(pipe);

    let (cmd_tx, mut cmd_rx) = mpsc::channel::<HelperCommand>(CMD_CHANNEL_CAP);
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<Vec<u8>>(CTRL_CHANNEL_CAP);
    let (frame_tx, mut frame_rx) = mpsc::channel::<Vec<u8>>(FRAME_CHANNEL_CAP);

    let reader_task = tokio::spawn(async move {
        let mut frame_reader = IpcFrameReader::new();
        loop {
            let payload = match frame_reader.read_frame(&mut reader).await {
                Ok(p) => p,
                Err(_) => break,
            };
            let Ok(cmd) = decode_command(&payload) else {
                break;
            };
            if cmd_tx.send(cmd).await.is_err() {
                break;
            }
        }
    });

    let writer_task = tokio::spawn(async move {
        loop {
            // Prioritize control events over video frames so acks and desktop switches never starve.
            let next = tokio::select! {
                biased;
                ctrl = ctrl_rx.recv() => match ctrl {
                    Some(p) => Some(p),
                    None => break,
                },
                frame = frame_rx.recv() => match frame {
                    Some(p) => Some(p),
                    None => {
                        match ctrl_rx.recv().await {
                            Some(p) => Some(p),
                            None => break,
                        }
                    }
                },
            };
            let Some(payload) = next else { break };
            if write_ipc_frame(&mut writer, &payload).await.is_err() {
                break;
            }
        }
    });

    let monitors = enumerate_monitors().unwrap_or_default();
    let current_desktop = detect_thread_desktop_name().unwrap_or("Default");
    let mut state = HelperState::new(monitors, current_desktop);

    send_ctrl_event(
        &ctrl_tx,
        &HelperEvent::Monitors {
            monitors: state
                .monitors
                .iter()
                .copied()
                .map(monitor_info_from_rect)
                .collect(),
        },
    )
    .await?;

    let mut desktop_poll_idle = tokio::time::interval(DESKTOP_POLL_IDLE);
    desktop_poll_idle.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut desktop_poll_active = tokio::time::interval(DESKTOP_POLL_ACTIVE);
    desktop_poll_active.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        if !state.is_capturing() {
            tokio::select! {
                maybe_cmd = cmd_rx.recv() => {
                    let Some(cmd) = maybe_cmd else { break };
                    if state.handle_command(&ctrl_tx, cmd).await? {
                        break;
                    }
                }
                _ = desktop_poll_idle.tick() => {
                    if state.check_desktop_switch(&ctrl_tx).await.is_err() {
                        break;
                    }
                }
                Some(join_res) = async {
                    match state.in_flight.as_mut() {
                        Some(handle) => Some(handle.await),
                        None => std::future::pending().await,
                    }
                } => {
                    state.in_flight = None;
                    let _ = join_res;
                }
            }
            continue;
        }

        let ticker = state.ticker.as_mut().expect("ticker active while capturing");
        tokio::select! {
            maybe_cmd = cmd_rx.recv() => {
                let Some(cmd) = maybe_cmd else {
                    state.stop_capture();
                    break;
                };
                if state.handle_command(&ctrl_tx, cmd).await? {
                    break;
                }
            }
            _ = ticker.tick() => {
                state.spawn_capture_if_ready();
            }
            _ = desktop_poll_active.tick() => {
                if state.check_desktop_switch(&ctrl_tx).await.is_err() {
                    state.stop_capture();
                    break;
                }
            }
            Some(join_res) = async {
                match state.in_flight.as_mut() {
                    Some(handle) => Some(handle.await),
                    None => std::future::pending().await,
                }
            } => {
                state.in_flight = None;
                if let Ok(outcome) = join_res {
                    if state.finish_capture(outcome, &ctrl_tx, &frame_tx).await.is_err() {
                        state.stop_capture();
                        break;
                    }
                }
            }
        }
    }

    drop(ctrl_tx);
    drop(frame_tx);
    let _ = tokio::time::timeout(Duration::from_millis(250), writer_task).await;
    reader_task.abort();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::pin::Pin;
    use std::task::{Context as TaskContext, Poll};
    use tokio::io::ReadBuf;

    struct OneByteReader {
        data: Vec<u8>,
        pos: usize,
        yield_every_byte: bool,
        should_yield: bool,
    }

    impl OneByteReader {
        fn new(data: Vec<u8>) -> Self {
            Self {
                data,
                pos: 0,
                yield_every_byte: true,
                should_yield: false,
            }
        }
    }

    impl AsyncRead for OneByteReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.yield_every_byte && self.should_yield {
                self.should_yield = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            if self.pos >= self.data.len() {
                return Poll::Ready(Ok(()));
            }
            buf.put_slice(&self.data[self.pos..self.pos + 1]);
            self.pos += 1;
            if self.yield_every_byte {
                self.should_yield = true;
            }
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn normalize_desktop_name_maps_default_and_winlogon() {
        assert_eq!(normalize_desktop_name("Winlogon"), Some("Winlogon"));
        assert_eq!(normalize_desktop_name("winlogon"), Some("Winlogon"));
        assert_eq!(normalize_desktop_name("Default"), Some("Default"));
        assert_eq!(normalize_desktop_name("default"), Some("Default"));
        assert_eq!(normalize_desktop_name("Screen-saver"), None);
    }

    #[tokio::test]
    async fn ipc_frame_reader_handles_fragmented_reads_and_select_cancellation() {
        let payload1 = b"hello-split-frame".to_vec();
        let payload2 = b"second-frame".to_vec();
        let mut wire = Vec::new();
        wire.extend_from_slice(&(payload1.len() as u32).to_le_bytes());
        wire.extend_from_slice(&payload1);
        wire.extend_from_slice(&(payload2.len() as u32).to_le_bytes());
        wire.extend_from_slice(&payload2);

        let mut reader = OneByteReader::new(wire);
        let mut frame_reader = IpcFrameReader::new();

        let mut got = Vec::new();
        while got.len() < 2 {
            tokio::select! {
                _ = tokio::task::yield_now() => {
                    // Repeatedly cancel read_frame mid-header and mid-body.
                }
                res = frame_reader.read_frame(&mut reader) => {
                    got.push(res.unwrap());
                }
            }
        }
        assert_eq!(got, vec![payload1, payload2]);

        // Zero-length rejected.
        let mut zero_reader = OneByteReader::new(0u32.to_le_bytes().to_vec());
        let mut fr_zero = IpcFrameReader::new();
        let err = fr_zero.read_frame(&mut zero_reader).await.unwrap_err();
        assert!(err.to_string().contains("empty"), "unexpected: {err:#}");

        // Oversized (> 8 MiB) rejected before allocation.
        let mut big_reader =
            OneByteReader::new(((MAX_IPC_FRAME_SIZE + 1) as u32).to_le_bytes().to_vec());
        let mut fr_big = IpcFrameReader::new();
        let err = fr_big.read_frame(&mut big_reader).await.unwrap_err();
        assert!(
            err.to_string().contains("exceeds maximum"),
            "unexpected: {err:#}"
        );
    }

    #[tokio::test]
    async fn inject_input_is_gated_to_active_remote_control_mode() {
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<Vec<u8>>(8);
        let monitors = vec![MonitorRect {
            id: 0,
            left: 0,
            top: 0,
            width: 1920,
            height: 1080,
        }];
        let mut state = HelperState::new(monitors, "Default");

        // 1. Idle mode rejects input.
        let noop_wheel = RemoteInputEvent::MouseWheel {
            delta_x: 0,
            delta_y: 0,
        };
        state
            .handle_command(&ctrl_tx, HelperCommand::InjectInput(noop_wheel))
            .await
            .unwrap();
        let ev: HelperEvent = serde_json::from_slice(&ctrl_rx.recv().await.unwrap()[1..]).unwrap();
        assert!(matches!(ev, HelperEvent::Error { message } if message.contains("RemoteControl")));

        // 2. Active LiveView mode rejects input.
        state.capturing = true;
        state.mode = RemoteMode::LiveView;
        state
            .handle_command(&ctrl_tx, HelperCommand::InjectInput(noop_wheel))
            .await
            .unwrap();
        let ev: HelperEvent = serde_json::from_slice(&ctrl_rx.recv().await.unwrap()[1..]).unwrap();
        assert!(matches!(ev, HelperEvent::Error { message } if message.contains("RemoteControl")));

        // 3. Active RemoteControl refuses Ctrl+Alt+Del (must use SendSAS).
        state.mode = RemoteMode::RemoteControl;
        state
            .handle_command(
                &ctrl_tx,
                HelperCommand::InjectInput(RemoteInputEvent::SpecialKey(SpecialKey::CtrlAltDel)),
            )
            .await
            .unwrap();
        let ev: HelperEvent = serde_json::from_slice(&ctrl_rx.recv().await.unwrap()[1..]).unwrap();
        assert!(matches!(ev, HelperEvent::Error { message } if message.contains("SendSAS")));

        // 4. Active RemoteControl permits zero-delta wheel (no OS input side effects).
        state
            .handle_command(&ctrl_tx, HelperCommand::InjectInput(noop_wheel))
            .await
            .unwrap();
        assert!(ctrl_rx.try_recv().is_err(), "expected no error in RemoteControl");
    }

    #[tokio::test]
    async fn set_monitor_and_set_quality_during_in_flight_capture_restore_capturer_and_drop_stale_frame() {
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<Vec<u8>>(8);
        let (frame_tx, mut frame_rx) = mpsc::channel::<Vec<u8>>(2);
        let mon0 = MonitorRect {
            id: 0,
            left: 0,
            top: 0,
            width: 1920,
            height: 1080,
        };
        let mon1 = MonitorRect {
            id: 1,
            left: -1920,
            top: 0,
            width: 1920,
            height: 1080,
        };
        let mut state = HelperState::new(vec![mon0, mon1], "Default");
        state.capturing = true;
        state.active_monitor = Some(mon0);
        state.quality = QualityPreset::Auto;
        state.capture_gen = 1;
        state.sent_initial_frame = true;

        // Simulate spawn_capture_if_ready() having moved the capturer into spawn_blocking.
        let stale_gen = state.capture_gen;
        let stale_capturer = ScreenCapturer::new(mon0, QualityPreset::Auto);
        state.capturer = None;

        // Switch monitor and quality while capture is in flight.
        state.set_active_monitor(mon1);
        state
            .handle_command(
                &ctrl_tx,
                HelperCommand::SetQuality {
                    quality: QualityPreset::HighText,
                },
            )
            .await
            .unwrap();
        assert!(state.capture_gen > stale_gen);
        assert_eq!(state.active_monitor, Some(mon1));
        assert_eq!(state.quality, QualityPreset::HighText);
        assert!(!state.sent_initial_frame);
        assert!(state.capturer.is_none());

        // Returning stale outcome must discard its frame while restoring the capturer.
        state
            .finish_capture(
                CaptureOutcome {
                    gen: stale_gen,
                    capturer: stale_capturer,
                    encoded: Ok(Some(vec![IPC_TAG_TILE_FRAME, 0x01])),
                },
                &ctrl_tx,
                &frame_tx,
            )
            .await
            .unwrap();
        assert!(frame_rx.try_recv().is_err(), "stale frame must be dropped");
        assert!(ctrl_rx.try_recv().is_err(), "expected no error event");
        assert!(state.capturer.is_some(), "capturer must be restored");
        assert!(!state.sent_initial_frame);
        assert!(state.capturing);

        // Next in-flight capture with current generation emits frame cleanly.
        let fresh_gen = state.capture_gen;
        let fresh_capturer = state.capturer.take().unwrap();
        state
            .finish_capture(
                CaptureOutcome {
                    gen: fresh_gen,
                    capturer: fresh_capturer,
                    encoded: Ok(Some(vec![IPC_TAG_TILE_FRAME, 0x02])),
                },
                &ctrl_tx,
                &frame_tx,
            )
            .await
            .unwrap();
        assert_eq!(frame_rx.try_recv().unwrap(), vec![IPC_TAG_TILE_FRAME, 0x02]);
        assert!(state.sent_initial_frame);
        assert!(state.capturer.is_some());

        // Stopping capture while in flight must drop both frame and capturer.
        let stopped_gen = state.capture_gen;
        let stopped_capturer = state.capturer.take().unwrap();
        state.stop_capture();
        state
            .finish_capture(
                CaptureOutcome {
                    gen: stopped_gen,
                    capturer: stopped_capturer,
                    encoded: Ok(Some(vec![IPC_TAG_TILE_FRAME, 0x03])),
                },
                &ctrl_tx,
                &frame_tx,
            )
            .await
            .unwrap();
        assert!(frame_rx.try_recv().is_err());
        assert!(state.capturer.is_none());
    }
}
