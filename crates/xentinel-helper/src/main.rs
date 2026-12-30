use anyhow::{bail, Context, Result};
use xentinel_helper::capture::{enable_dpi_awareness, enumerate_monitors, ScreenCapturer};
use xentinel_protocol::frames::encode_tile_frame;
use xentinel_protocol::messages::QualityPreset;

const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\xentinel-ipc";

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

    // Named Pipe IPC loop is wired in Task 3 alongside xentinel-service session manager.
    bail!("xentinel-helper Named Pipe IPC mode is not yet wired (pipe: {pipe_name})");
}
