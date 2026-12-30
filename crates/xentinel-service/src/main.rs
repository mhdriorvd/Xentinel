use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tokio::sync::{mpsc, watch};
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};
use xentinel_protocol::frames::decode_tile_frame;
use xentinel_protocol::messages::{QualityPreset, RemoteMode};
use xentinel_service::config::AgentConfig;
use xentinel_service::enroll::ensure_enrolled;
use xentinel_service::session_mgr::{
    build_pipe_security_sddl, sibling_helper_exe, BridgeMode, HelperBridge, HelperCommand,
    HelperEvent,
};
use xentinel_service::updater::UpdatePaths;
use xentinel_service::ws_client::{
    run_agent_runtime, RuntimeExit, WsLoopConfig, DEFAULT_OFFLINE_QUEUE_MAX_BYTES,
};

const SERVICE_NAME: &str = "XentinelService";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const FRAME_WAIT_TIMEOUT: Duration = Duration::from_secs(10);
const DESKTOP_POLL_INTERVAL: Duration = Duration::from_secs(2);
const ENROLL_BACKOFF_STEPS_SECS: [u64; 4] = [5, 10, 20, 60];

fn enroll_backoff_delay(attempt: usize) -> Duration {
    let idx = attempt.min(ENROLL_BACKOFF_STEPS_SECS.len() - 1);
    Duration::from_secs(ENROLL_BACKOFF_STEPS_SECS[idx])
}

fn config_has_enrollment_material(cfg: &AgentConfig) -> bool {
    cfg.device_id.is_some()
        || cfg
            .enrollment_token
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
}

async fn retry_until_ready<T, F, Fut, B>(
    mut attempt_fn: F,
    mut delay_fn: B,
    stop_rx: &mut watch::Receiver<bool>,
) -> Option<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
    B: FnMut(usize) -> Duration,
{
    let mut attempt = 0usize;
    loop {
        if *stop_rx.borrow() {
            return None;
        }
        match attempt_fn().await {
            Ok(val) => return Some(val),
            Err(err) => {
                eprintln!("xentinel-service enrollment attempt {} failed: {err:#}", attempt + 1);
            }
        }
        let sleep = tokio::time::sleep(delay_fn(attempt));
        tokio::pin!(sleep);
        attempt = attempt.saturating_add(1);
        tokio::select! {
            _ = &mut sleep => {}
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    return None;
                }
            }
        }
    }
}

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

async fn wait_for_ws_config(
    data_dir: PathBuf,
    apply_dacl: bool,
    stop_rx: &mut watch::Receiver<bool>,
) -> Option<WsLoopConfig> {
    let initial = match AgentConfig::load_from_dir(&data_dir) {
        Ok(Some(c)) => c,
        Ok(None) => return None,
        Err(err) => {
            eprintln!("xentinel-service config load failed: {err:#}");
            return None;
        }
    };
    if !config_has_enrollment_material(&initial) {
        return None;
    }

    retry_until_ready(
        || {
            let dir = data_dir.clone();
            async move {
                let mut cfg = AgentConfig::load_from_dir(&dir)?
                    .context("config.json disappeared during enrollment retry")?;
                let (device_id, signing_key) = ensure_enrolled(&mut cfg, apply_dacl).await?;
                let install_dir = std::env::var_os("XENTINEL_INSTALL_DIR")
                    .map(PathBuf::from)
                    .or_else(|| {
                        std::env::current_exe()
                            .ok()
                            .and_then(|p| p.parent().map(PathBuf::from))
                    })
                    .unwrap_or_else(|| PathBuf::from(xentinel_service::updater::DEFAULT_INSTALL_DIR));
                let update_paths = UpdatePaths::from_dirs(install_dir, &dir);
                Ok(WsLoopConfig {
                    server_url: cfg.server_url,
                    device_id,
                    signing_key,
                    agent_version: env!("CARGO_PKG_VERSION").to_string(),
                    queue_dir: dir.join("queue"),
                    queue_max_bytes: DEFAULT_OFFLINE_QUEUE_MAX_BYTES,
                    update_paths,
                })
            }
        },
        enroll_backoff_delay,
        stop_rx,
    )
    .await
}

async fn run_console() -> Result<()> {
    let mut bridge = HelperBridge::default_console()?;
    bridge.start_and_connect(CONNECT_TIMEOUT).await?;
    println!(
        "xentinel-service console mode running on {} (Ctrl+C to exit)",
        bridge.pipe_name()
    );

    let data_dir = std::env::var_os("XENTINEL_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(AgentConfig::default_path);
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let ctrl_c = tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = shutdown_tx.send(true);
    });

    if let Some(ws_cfg) = wait_for_ws_config(data_dir, false, &mut shutdown_rx).await {
        println!(
            "xentinel-service connected runtime enabled for device {}",
            ws_cfg.device_id
        );
        let res = run_agent_runtime(ws_cfg, &mut bridge, shutdown_rx).await;
        ctrl_c.abort();
        if matches!(res, Ok(RuntimeExit::RestartForUpdate)) {
            eprintln!("xentinel-service exiting with code 1 to complete staged update/rollback restart");
            std::process::exit(1);
        }
        return res.map(|_| ());
    }

    if !*shutdown_rx.borrow() {
        println!("xentinel-service config.json not found; running local helper idle mode");
        let _ = shutdown_rx.changed().await;
    }
    ctrl_c.abort();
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

        let data_dir = AgentConfig::default_path();
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let stopper = tokio::spawn(async move {
            let _ = stop_rx.recv().await;
            let _ = shutdown_tx.send(true);
        });

        let mut restart_for_update = false;
        let ws_cfg = wait_for_ws_config(data_dir, true, &mut shutdown_rx).await;
        if let Some(ws_cfg) = ws_cfg {
            if matches!(
                run_agent_runtime(ws_cfg, &mut bridge, shutdown_rx).await,
                Ok(RuntimeExit::RestartForUpdate)
            ) {
                restart_for_update = true;
            }
        } else {
            let mut desktop_poll = tokio::time::interval(DESKTOP_POLL_INTERVAL);
            desktop_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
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
            bridge.shutdown().await;
        }
        stopper.abort();

        if restart_for_update {
            // Non-zero exit triggers Windows SCM Failure Restart into the swapped or restored binary.
            std::process::exit(1);
        }
        set_state(ServiceState::StopPending, ServiceControlAccept::empty());
    });

    set_state(ServiceState::Stopped, ServiceControlAccept::empty());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[test]
    fn enroll_backoff_progresses_5_10_20_60_cap() {
        let secs: Vec<u64> = (0..6).map(|i| enroll_backoff_delay(i).as_secs()).collect();
        assert_eq!(secs, vec![5, 10, 20, 60, 60, 60]);
    }

    #[tokio::test]
    async fn enroll_retry_backoff_succeeds_and_exits_on_stop() {
        let (_stop_tx, mut stop_rx) = watch::channel(false);
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&calls);
        let res = retry_until_ready(
            move || {
                let n = calls_clone.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n < 2 {
                        bail!("transient network error {n}");
                    }
                    Ok(42usize)
                }
            },
            |_| Duration::from_millis(5),
            &mut stop_rx,
        )
        .await;
        assert_eq!(res, Some(42));
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        let (stop_tx, mut stop_rx) = watch::channel(false);
        let stopper = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            let _ = stop_tx.send(true);
        });
        let cancelled: Option<usize> = retry_until_ready(
            || async { bail!("still offline") },
            |_| Duration::from_secs(60),
            &mut stop_rx,
        )
        .await;
        assert_eq!(cancelled, None);
        stopper.await.unwrap();
    }
}
