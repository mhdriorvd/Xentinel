use std::ffi::OsString;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tokio::sync::mpsc;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};
use xentinel_protocol::frames::decode_tile_frame;
use xentinel_protocol::messages::{QualityPreset, RemoteMode};
use xentinel_service::session_mgr::{
    build_pipe_security_sddl, sibling_helper_exe, BridgeMode, HelperBridge, HelperCommand,
    HelperEvent,
};

const SERVICE_NAME: &str = "XentinelService";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const FRAME_WAIT_TIMEOUT: Duration = Duration::from_secs(10);
const DESKTOP_POLL_INTERVAL: Duration = Duration::from_secs(2);

define_windows_service!(ffi_service_main, service_main);

fn main() -> Result<()> {
    let mut console_mode = false;
    let mut spike_smoke = false;

    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--console" => console_mode = true,
            "--spike-smoke" => spike_smoke = true,
            other => bail!(
                "unknown argument '{other}'. Usage: xentinel-service [--console] [--spike-smoke]"
            ),
        }
    }

    if spike_smoke {
        let rt = tokio::runtime::Runtime::new().context("init tokio runtime")?;
        return rt.block_on(run_spike_smoke());
    }

    if console_mode {
        let rt = tokio::runtime::Runtime::new().context("init tokio runtime")?;
        return rt.block_on(run_console());
    }

    service_dispatcher::start(SERVICE_NAME, ffi_service_main).context(
        "failed to connect to Windows Service Control Manager (use --console for dev mode)",
    )
}

async fn run_spike_smoke() -> Result<()> {
    let pipe_name = format!(r"\\.\pipe\xentinel-spike-{}", uuid::Uuid::new_v4());
    let helper_exe = sibling_helper_exe()?;
    let mut bridge = HelperBridge::new(&pipe_name, BridgeMode::ConsoleDev, helper_exe);

    println!(
        "spike-smoke: pipe={} sddl={}",
        pipe_name,
        build_pipe_security_sddl()
    );
    bridge.start_and_connect(CONNECT_TIMEOUT).await?;

    let initial = tokio::time::timeout(FRAME_WAIT_TIMEOUT, bridge.recv_event())
        .await
        .context("timed out waiting for initial monitor list")??;
    let monitor_count = match initial {
        HelperEvent::Monitors { monitors } => monitors.len(),
        other => bail!("expected initial Monitors event, got {other:?}"),
    };
    println!("spike-smoke: helper connected, monitors={monitor_count}");

    bridge.send_command(&HelperCommand::Ping).await?;
    let pong = tokio::time::timeout(FRAME_WAIT_TIMEOUT, bridge.recv_event())
        .await
        .context("timed out waiting for Pong")??;
    if pong != HelperEvent::Pong {
        bail!("expected Pong, got {pong:?}");
    }

    bridge
        .send_command(&HelperCommand::StartCapture {
            monitor_id: 0,
            mode: RemoteMode::LiveView,
            quality: QualityPreset::Auto,
        })
        .await?;

    let deadline = tokio::time::Instant::now() + FRAME_WAIT_TIMEOUT;
    let (seq, screen_w, screen_h, tile_count, encoded_bytes) = loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            bridge.shutdown().await;
            bail!("timed out waiting for first TileFrame");
        }
        let ev = tokio::time::timeout(remaining, bridge.recv_event())
            .await
            .context("timed out waiting for TileFrame")??;
        match ev {
            HelperEvent::TileFrame(raw) => {
                let frame = decode_tile_frame(&raw).context("decode received TileFrame")?;
                if frame.screen_w > 0 && frame.screen_h > 0 && !frame.tiles.is_empty() {
                    break (
                        frame.seq,
                        frame.screen_w,
                        frame.screen_h,
                        frame.tiles.len(),
                        raw.len(),
                    );
                }
            }
            HelperEvent::Error { message } => {
                bridge.shutdown().await;
                bail!("helper error during capture: {message}");
            }
            _ => {}
        }
    };

    println!(
        "spike-smoke: received frame seq={seq} resolution={screen_w}x{screen_h} dirty_tiles={tile_count} encoded_bytes={encoded_bytes}"
    );

    bridge.send_command(&HelperCommand::StopCapture).await?;
    let stop_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut stopped = false;
    while tokio::time::Instant::now() < stop_deadline {
        let remaining = stop_deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(remaining, bridge.recv_event()).await {
            Ok(Ok(HelperEvent::CaptureStopped { reason })) => {
                println!("spike-smoke: capture stopped ({reason})");
                stopped = true;
                break;
            }
            Ok(Ok(_)) => continue,
            Ok(Err(err)) => {
                bridge.shutdown().await;
                return Err(err);
            }
            Err(_) => break,
        }
    }
    if !stopped {
        bridge.shutdown().await;
        bail!("did not receive CaptureStopped acknowledgement");
    }
    bridge.send_command(&HelperCommand::Ping).await?;
    let pong = tokio::time::timeout(FRAME_WAIT_TIMEOUT, bridge.recv_event())
        .await
        .context("timed out waiting for idle Pong after StopCapture")??;
    if pong != HelperEvent::Pong {
        bridge.shutdown().await;
        bail!("expected idle Pong after StopCapture, got {pong:?}");
    }
    bridge.shutdown().await;
    println!("spike-smoke: OK");
    Ok(())
}

async fn run_console() -> Result<()> {
    let mut bridge = HelperBridge::default_console()?;
    bridge.start_and_connect(CONNECT_TIMEOUT).await?;
    println!(
        "xentinel-service console mode running on {} (Ctrl+C to exit)",
        bridge.pipe_name()
    );
    tokio::signal::ctrl_c()
        .await
        .context("wait for Ctrl+C signal")?;
    bridge.shutdown().await;
    Ok(())
}

fn service_main(_args: Vec<OsString>) {
    if let Err(err) = run_windows_service() {
        eprintln!("xentinel-service failed: {err:#}");
    }
}

fn run_windows_service() -> Result<()> {
    let (stop_tx, mut stop_rx) = mpsc::channel::<()>(1);
    let status_handle = service_control_handler::register(SERVICE_NAME, move |control_event| {
        match control_event {
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = stop_tx.try_send(());
                ServiceControlHandlerResult::NoError
            }
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    })
    .context("register service control handler")?;

    let set_state = |current_state: ServiceState, controls_accepted: ServiceControlAccept| {
        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state,
            controls_accepted,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::from_secs(10),
            process_id: None,
        });
    };

    set_state(
        ServiceState::Running,
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
    );

    let rt = tokio::runtime::Runtime::new().context("init tokio runtime")?;
    rt.block_on(async {
        let mut bridge = match HelperBridge::default_service() {
            Ok(b) => b,
            Err(err) => {
                eprintln!("xentinel-service init HelperBridge failed: {err:#}");
                return;
            }
        };
        let _ = bridge.start_and_connect(CONNECT_TIMEOUT).await;

        let mut desktop_poll = tokio::time::interval(DESKTOP_POLL_INTERVAL);
        desktop_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = stop_rx.recv() => break,
                _ = desktop_poll.tick() => {
                    let _ = bridge.ensure_active_desktop(CONNECT_TIMEOUT).await;
                }
                ev = bridge.recv_event(), if bridge.is_connected() => {
                    if let Ok(HelperEvent::DesktopSwitched { .. }) = ev {
                        let _ = bridge.ensure_active_desktop(CONNECT_TIMEOUT).await;
                    }
                }
            }
        }

        set_state(ServiceState::StopPending, ServiceControlAccept::empty());
        bridge.shutdown().await;
    });

    set_state(ServiceState::Stopped, ServiceControlAccept::empty());
    Ok(())
}
