use std::mem::size_of;

use anyhow::{bail, Context, Result};
use windows::Win32::System::Shutdown::LockWorkStation;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_EXTENDEDKEY,
    KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_HWHEEL,
    MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP,
    MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_VIRTUALDESK,
    MOUSEEVENTF_WHEEL, MOUSEEVENTF_XDOWN, MOUSEEVENTF_XUP, MOUSEINPUT, VIRTUAL_KEY,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
};

// Win32 mouseData flags for MOUSEEVENTF_XDOWN / MOUSEEVENTF_XUP (WinUser.h).
const XBUTTON1: u32 = 0x0001;
const XBUTTON2: u32 = 0x0002;
use xentinel_protocol::frames::{MouseButtonKind, RemoteInputEvent};
use xentinel_protocol::messages::SpecialKey;

use crate::capture::MonitorRect;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtualDesktopBounds {
    pub left: i32,
    pub top: i32,
    pub width: u32,
    pub height: u32,
}

pub fn virtual_desktop_bounds() -> VirtualDesktopBounds {
    unsafe {
        VirtualDesktopBounds {
            left: GetSystemMetrics(SM_XVIRTUALSCREEN),
            top: GetSystemMetrics(SM_YVIRTUALSCREEN),
            width: GetSystemMetrics(SM_CXVIRTUALSCREEN).max(0) as u32,
            height: GetSystemMetrics(SM_CYVIRTUALSCREEN).max(0) as u32,
        }
    }
}

pub fn map_to_virtual_desktop(
    monitor: MonitorRect,
    virtual_bounds: VirtualDesktopBounds,
    norm_x: u16,
    norm_y: u16,
) -> (i32, i32) {
    let vx = map_axis(
        monitor.left,
        monitor.width,
        virtual_bounds.left,
        virtual_bounds.width,
        norm_x,
    );
    let vy = map_axis(
        monitor.top,
        monitor.height,
        virtual_bounds.top,
        virtual_bounds.height,
        norm_y,
    );
    (vx, vy)
}

fn map_axis(
    mon_origin: i32,
    mon_size: u32,
    virt_origin: i32,
    virt_size: u32,
    norm: u16,
) -> i32 {
    if mon_size == 0 || virt_size == 0 {
        return 0;
    }
    let mon_pos = mon_origin as f64 + (norm as f64 / 65535.0) * mon_size as f64;
    let virt_frac = (mon_pos - virt_origin as f64) / virt_size as f64;
    (virt_frac * 65535.0).round().clamp(0.0, 65535.0) as i32
}

pub fn inject_input(
    ev: &RemoteInputEvent,
    monitors: &[MonitorRect],
    bounds: VirtualDesktopBounds,
) -> Result<()> {
    match *ev {
        RemoteInputEvent::MouseMove {
            norm_x,
            norm_y,
            monitor_id,
        } => {
            let monitor = monitors
                .iter()
                .copied()
                .find(|m| m.id == monitor_id)
                .with_context(|| format!("monitor id {monitor_id} not found"))?;
            let (dx, dy) = map_to_virtual_desktop(monitor, bounds, norm_x, norm_y);
            send_inputs(&[mouse_input(
                dx,
                dy,
                0,
                MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
            )])
        }
        RemoteInputEvent::MouseButton { button, pressed } => {
            let (flags, data) = match (button, pressed) {
                (MouseButtonKind::Left, true) => (MOUSEEVENTF_LEFTDOWN, 0),
                (MouseButtonKind::Left, false) => (MOUSEEVENTF_LEFTUP, 0),
                (MouseButtonKind::Right, true) => (MOUSEEVENTF_RIGHTDOWN, 0),
                (MouseButtonKind::Right, false) => (MOUSEEVENTF_RIGHTUP, 0),
                (MouseButtonKind::Middle, true) => (MOUSEEVENTF_MIDDLEDOWN, 0),
                (MouseButtonKind::Middle, false) => (MOUSEEVENTF_MIDDLEUP, 0),
                (MouseButtonKind::X1, true) => (MOUSEEVENTF_XDOWN, XBUTTON1),
                (MouseButtonKind::X1, false) => (MOUSEEVENTF_XUP, XBUTTON1),
                (MouseButtonKind::X2, true) => (MOUSEEVENTF_XDOWN, XBUTTON2),
                (MouseButtonKind::X2, false) => (MOUSEEVENTF_XUP, XBUTTON2),
            };
            send_inputs(&[mouse_input(0, 0, data, flags)])
        }
        RemoteInputEvent::MouseWheel { delta_x, delta_y } => {
            let mut inputs = Vec::with_capacity(2);
            if delta_y != 0 {
                inputs.push(mouse_input(0, 0, delta_y as i32 as u32, MOUSEEVENTF_WHEEL));
            }
            if delta_x != 0 {
                inputs.push(mouse_input(0, 0, delta_x as i32 as u32, MOUSEEVENTF_HWHEEL));
            }
            if inputs.is_empty() {
                return Ok(());
            }
            send_inputs(&inputs)
        }
        RemoteInputEvent::Key {
            scancode,
            extended,
            pressed,
        } => send_inputs(&[key_input(scancode, extended, pressed)]),
        RemoteInputEvent::SpecialKey(key) => match key {
            SpecialKey::CtrlAltDel => {
                bail!("Ctrl+Alt+Del must be triggered via SendSAS in xentinel-service")
            }
            SpecialKey::Win => send_inputs(&[
                key_input(0x5B, true, true),
                key_input(0x5B, true, false),
            ]),
            SpecialKey::AltTab => send_inputs(&[
                key_input(0x38, false, true),
                key_input(0x0F, false, true),
                key_input(0x0F, false, false),
                key_input(0x38, false, false),
            ]),
            SpecialKey::TaskManager => send_inputs(&[
                key_input(0x1D, false, true),
                key_input(0x2A, false, true),
                key_input(0x01, false, true),
                key_input(0x01, false, false),
                key_input(0x2A, false, false),
                key_input(0x1D, false, false),
            ]),
            SpecialKey::LockScreen => {
                unsafe { LockWorkStation().context("LockWorkStation failed")? };
                Ok(())
            }
        },
    }
}

fn mouse_input(
    dx: i32,
    dy: i32,
    mouse_data: u32,
    flags: windows::Win32::UI::Input::KeyboardAndMouse::MOUSE_EVENT_FLAGS,
) -> INPUT {
    INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx,
                dy,
                mouseData: mouse_data,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

fn key_input(scancode: u16, extended: bool, pressed: bool) -> INPUT {
    let mut flags = KEYEVENTF_SCANCODE;
    if extended {
        flags |= KEYEVENTF_EXTENDEDKEY;
    }
    if !pressed {
        flags |= KEYEVENTF_KEYUP;
    }
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: VIRTUAL_KEY(0),
                wScan: scancode,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

fn send_inputs(inputs: &[INPUT]) -> Result<()> {
    let sent = unsafe { SendInput(inputs, size_of::<INPUT>() as i32) };
    if sent != inputs.len() as u32 {
        bail!(
            "SendInput sent {sent}/{} events: {}",
            inputs.len(),
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_to_virtual_desktop_handles_negative_secondary_monitor_and_dpi() {
        // Secondary monitor to the left of primary: x = -1920..0, y = 0..1080
        // Virtual desktop spans x = -1920..1920 (w=3840), y = 0..1080 (h=1080)
        let secondary = MonitorRect {
            id: 1,
            left: -1920,
            top: 0,
            width: 1920,
            height: 1080,
        };
        let vbounds = VirtualDesktopBounds {
            left: -1920,
            top: 0,
            width: 3840,
            height: 1080,
        };
        // Center of secondary monitor (norm_x=32768, norm_y=32768) => virtual x=-960 => 25% of 65535 ~= 16384
        let (vx, vy) = map_to_virtual_desktop(secondary, vbounds, 32768, 32768);
        assert!((vx - 16384).abs() <= 2);
        assert!((vy - 32768).abs() <= 2);
        // Top-left edge clamps cleanly to 0, never underflows
        assert_eq!(map_to_virtual_desktop(secondary, vbounds, 0, 0), (0, 0));
    }

    #[test]
    fn map_to_virtual_desktop_clamps_out_of_bounds_and_avoids_div_by_zero() {
        // Negative Y monitor above primary, plus out-of-bounds origin clamp.
        let top = MonitorRect {
            id: 2,
            left: 0,
            top: -1440,
            width: 2560,
            height: 1440,
        };
        let vbounds = VirtualDesktopBounds {
            left: 0,
            top: -1440,
            width: 2560,
            height: 2520,
        };
        assert_eq!(map_to_virtual_desktop(top, vbounds, 65535, 0), (65535, 0));
        let (vx, vy) = map_to_virtual_desktop(top, vbounds, 0, 65535);
        assert_eq!(vx, 0);
        // 1440 / 2520 * 65535 = 37448.57 -> 37449
        assert!((vy - 37449).abs() <= 2);

        let outside = MonitorRect {
            id: 3,
            left: -4000,
            top: -2000,
            width: 1920,
            height: 1080,
        };
        assert_eq!(map_to_virtual_desktop(outside, vbounds, 0, 0), (0, 0));
        assert_eq!(
            map_to_virtual_desktop(
                MonitorRect {
                    id: 4,
                    left: 5000,
                    top: 5000,
                    width: 1920,
                    height: 1080,
                },
                vbounds,
                65535,
                65535,
            ),
            (65535, 65535)
        );

        // Zero-width/height guards never panic or produce NaN.
        let zero_mon = MonitorRect {
            id: 5,
            left: -100,
            top: -100,
            width: 0,
            height: 0,
        };
        let zero_vbounds = VirtualDesktopBounds {
            left: 0,
            top: 0,
            width: 0,
            height: 0,
        };
        assert_eq!(map_to_virtual_desktop(zero_mon, vbounds, 32768, 32768), (0, 0));
        assert_eq!(
            map_to_virtual_desktop(top, zero_vbounds, 32768, 32768),
            (0, 0)
        );
    }
}
