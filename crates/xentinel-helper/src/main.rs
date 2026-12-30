use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};
use xentinel_helper::capture::{enable_dpi_awareness, enumerate_monitors, MonitorRect, ScreenCapturer};
use xentinel_helper::input::{inject_input, virtual_desktop_bounds};
use xentinel_protocol::frames::{
    decode_input_event, encode_tile_frame, RemoteInputEvent, PACKET_TAG_INPUT_EVENT,
    PACKET_TAG_TILE_FRAME,
};
use xentinel_protocol::messages::{QualityPreset, RemoteMode, SpecialKey};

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct MonitorInfo {
    id: u8,
    left: i32,
    top: i32,
    width: u32,
    height: u32,
}

impl From<MonitorRect> for MonitorInfo {
    fn from(m: MonitorRect) -> Self {
        Self {
            id: m.id,
            left: m.left,
            top: m.top,
            width: m.width,
            height: m.height,
        }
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
    Pong,
    Error { message: String },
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

async fn send_event<W: AsyncWrite + Unpin>(writer: &mut W, ev: &HelperEvent) -> Result<()> {
    let mut payload = vec![IPC_TAG_CONTROL];
    payload.extend_from_slice(&serde_json::to_vec(ev).context("serialize helper event")?);
    write_ipc_frame(writer, &payload).await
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

struct HelperState {
    monitors: Vec<MonitorRect>,
    mode: RemoteMode,
    quality: QualityPreset,
    capturer: Option<ScreenCapturer>,
    ticker: Option<tokio::time::Interval>,
    sent_initial_frame: bool,
}

impl HelperState {
    fn new(monitors: Vec<MonitorRect>) -> Self {
        Self {
            monitors,
            mode: RemoteMode::LiveView,
            quality: QualityPreset::Auto,
            capturer: None,
            ticker: None,
            sent_initial_frame: false,
        }
    }

    fn is_capturing(&self) -> bool {
        self.capturer.is_some()
    }

    fn reset_ticker(&mut self) {
        let mut interval = tokio::time::interval(capture_interval(self.mode));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        self.ticker = Some(interval);
    }

    fn stop_capture(&mut self) {
        self.capturer = None;
        self.ticker = None;
        self.sent_initial_frame = false;
    }

    async fn handle_command(
        &mut self,
        pipe: &mut NamedPipeClient,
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
                let Some(mon) = select_monitor(&self.monitors, monitor_id) else {
                    send_event(
                        pipe,
                        &HelperEvent::Error {
                            message: "no display monitors available".into(),
                        },
                    )
                    .await?;
                    return Ok(false);
                };
                self.mode = mode;
                self.quality = quality;
                self.capturer = Some(ScreenCapturer::new(mon, quality));
                self.sent_initial_frame = false;
                self.reset_ticker();
            }
            HelperCommand::StopCapture => {
                self.stop_capture();
                send_event(
                    pipe,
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
                    if let Some(cap) = self.capturer.as_mut() {
                        cap.set_monitor(mon);
                        self.sent_initial_frame = false;
                    }
                } else {
                    send_event(
                        pipe,
                        &HelperEvent::Error {
                            message: format!("monitor id {monitor_id} not found"),
                        },
                    )
                    .await?;
                }
            }
            HelperCommand::InjectInput(ev) => {
                if !self.is_capturing() || self.mode != RemoteMode::RemoteControl {
                    send_event(
                        pipe,
                        &HelperEvent::Error {
                            message: "input ignored outside active RemoteControl mode".into(),
                        },
                    )
                    .await?;
                    return Ok(false);
                }
                if matches!(ev, RemoteInputEvent::SpecialKey(SpecialKey::CtrlAltDel)) {
                    send_event(
                        pipe,
                        &HelperEvent::Error {
                            message: "Ctrl+Alt+Del must be sent via SendSAS".into(),
                        },
                    )
                    .await?;
                    return Ok(false);
                }
                if let Err(err) = inject_input(&ev, &self.monitors, virtual_desktop_bounds()) {
                    send_event(
                        pipe,
                        &HelperEvent::Error {
                            message: format!("inject input failed: {err:#}"),
                        },
                    )
                    .await?;
                }
            }
            HelperCommand::Ping => {
                send_event(pipe, &HelperEvent::Pong).await?;
            }
            HelperCommand::Shutdown => {
                self.stop_capture();
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn capture_and_send(&mut self, pipe: &mut NamedPipeClient) -> Result<()> {
        let Some(cap) = self.capturer.as_mut() else {
            return Ok(());
        };
        let frame = match cap.capture_frame() {
            Ok(f) => f,
            Err(err) => {
                let _ = send_event(
                    pipe,
                    &HelperEvent::Error {
                        message: format!("capture failed: {err:#}"),
                    },
                )
                .await;
                return Ok(());
            }
        };
        if frame.tiles.is_empty() && self.sent_initial_frame {
            return Ok(());
        }
        let encoded = encode_tile_frame(&frame).context("encode captured TileFrame")?;
        if encoded.first().copied() != Some(IPC_TAG_TILE_FRAME) {
            bail!("encoded frame missing tile tag");
        }
        write_ipc_frame(pipe, &encoded).await?;
        self.sent_initial_frame = true;
        Ok(())
    }
}

async fn run_pipe_client(pipe_name: &str) -> Result<()> {
    let mut pipe = connect_pipe_with_retry(pipe_name, CONNECT_TIMEOUT).await?;
    let monitors = enumerate_monitors().unwrap_or_default();
    let mut state = HelperState::new(monitors);

    send_event(
        &mut pipe,
        &HelperEvent::Monitors {
            monitors: state.monitors.iter().copied().map(MonitorInfo::from).collect(),
        },
    )
    .await?;

    let mut frame_reader = IpcFrameReader::new();
    loop {
        if !state.is_capturing() {
            // Wait directly on pipe reads when idle so capture CPU remains 0%.
            let payload = match frame_reader.read_frame(&mut pipe).await {
                Ok(p) => p,
                Err(_) => break,
            };
            let cmd = decode_command(&payload)?;
            if state.handle_command(&mut pipe, cmd).await? {
                break;
            }
            continue;
        }

        let ticker = state.ticker.as_mut().expect("ticker active while capturing");
        tokio::select! {
            res = frame_reader.read_frame(&mut pipe) => {
                let payload = match res {
                    Ok(p) => p,
                    Err(_) => {
                        state.stop_capture();
                        break;
                    }
                };
                let cmd = decode_command(&payload)?;
                if state.handle_command(&mut pipe, cmd).await? {
                    break;
                }
            }
            _ = ticker.tick() => {
                if state.capture_and_send(&mut pipe).await.is_err() {
                    state.stop_capture();
                    break;
                }
            }
        }
    }

    Ok(())
}
