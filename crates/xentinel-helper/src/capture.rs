use std::ffi::c_void;
use std::mem::size_of;

use anyhow::{bail, Context, Result};
use image::codecs::jpeg::JpegEncoder;
use image::ExtendedColorType;
use windows::core::Interface;
use windows::Win32::Foundation::{BOOL, HANDLE, HMODULE, HWND, LPARAM, RECT};
use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_UNKNOWN;
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D,
    D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAPPED_SUBRESOURCE,
    D3D11_MAP_READ, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
};
use windows::Win32::Graphics::Dxgi::Common::{
    DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_MODE_ROTATION_IDENTITY, DXGI_SAMPLE_DESC,
};
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, IDXGIFactory1, IDXGIOutput1, IDXGIOutputDuplication, IDXGIResource,
    DXGI_ERROR_ACCESS_LOST, DXGI_ERROR_NOT_FOUND, DXGI_ERROR_WAIT_TIMEOUT,
    DXGI_OUTDUPL_FRAME_INFO,
};
use windows::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, EnumDisplayMonitors,
    GdiFlush, GetDC, GetMonitorInfoW, ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER,
    BI_RGB, CAPTUREBLT, DIB_RGB_COLORS, HBITMAP, HDC, HGDIOBJ, HMONITOR, MONITORINFO, SRCCOPY,
};
use windows::Win32::UI::HiDpi::{
    SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use xentinel_protocol::frames::{DirtyTile, TileEncoding, TileFrame};
use xentinel_protocol::messages::QualityPreset;

pub const DEFAULT_TILE_SIZE: u32 = 64;
const DXGI_RETRY_COOLDOWN_FRAMES: u32 = 30;
const DXGI_ACQUIRE_TIMEOUT_MS: u32 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonitorRect {
    pub id: u8,
    pub left: i32,
    pub top: i32,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureBackend {
    Dxgi,
    Gdi,
}

pub fn enable_dpi_awareness() {
    // Best-effort: fails if already configured by the caller or app manifest.
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }
}

pub fn enumerate_monitors() -> Result<Vec<MonitorRect>> {
    let mut monitors: Vec<MonitorRect> = Vec::new();
    let ok = unsafe {
        EnumDisplayMonitors(
            HDC::default(),
            None,
            Some(enum_monitors_proc),
            LPARAM((&mut monitors as *mut Vec<MonitorRect>) as isize),
        )
    };
    if !ok.as_bool() {
        bail!("EnumDisplayMonitors failed: {}", std::io::Error::last_os_error());
    }

    // Keep primary display (origin 0,0) as id 0, then deterministic spatial order.
    monitors.sort_by_key(|m| (!(m.left == 0 && m.top == 0), m.left, m.top));
    for (idx, m) in monitors.iter_mut().enumerate() {
        m.id = idx as u8;
    }
    Ok(monitors)
}

unsafe extern "system" fn enum_monitors_proc(
    hmonitor: HMONITOR,
    _hdc: HDC,
    _rect: *mut RECT,
    data: LPARAM,
) -> BOOL {
    if data.0 == 0 {
        return BOOL(0);
    }
    let monitors = &mut *(data.0 as *mut Vec<MonitorRect>);
    if monitors.len() >= u8::MAX as usize {
        return BOOL(0);
    }

    let mut info = MONITORINFO {
        cbSize: size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    if GetMonitorInfoW(hmonitor, &mut info).as_bool() {
        let rc = info.rcMonitor;
        let width = rc.right.saturating_sub(rc.left).max(0) as u32;
        let height = rc.bottom.saturating_sub(rc.top).max(0) as u32;
        if width > 0 && height > 0 {
            monitors.push(MonitorRect {
                id: 0,
                left: rc.left,
                top: rc.top,
                width,
                height,
            });
        }
    }
    BOOL(1)
}

pub fn diff_dirty_tiles(
    prev: &[u8],
    curr: &[u8],
    width: u32,
    height: u32,
    tile_size: u32,
) -> Vec<(u16, u16, u16, u16)> {
    if width == 0 || height == 0 || tile_size == 0 {
        return Vec::new();
    }
    if width > u16::MAX as u32 || height > u16::MAX as u32 {
        return Vec::new();
    }

    let Some(expected_len) = (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(4))
    else {
        return Vec::new();
    };
    if curr.len() < expected_len {
        return Vec::new();
    }

    let full_refresh = prev.len() != curr.len() || prev.len() < expected_len;
    let stride = (width as usize) * 4;
    let mut dirty = Vec::new();

    let mut y = 0u32;
    while y < height {
        let tile_h = (height - y).min(tile_size);
        let mut x = 0u32;
        while x < width {
            let tile_w = (width - x).min(tile_size);
            let changed = if full_refresh {
                true
            } else {
                let row_bytes = (tile_w as usize) * 4;
                let mut diff = false;
                for dy in 0..tile_h {
                    let offset = (y + dy) as usize * stride + (x as usize) * 4;
                    if prev[offset..offset + row_bytes] != curr[offset..offset + row_bytes] {
                        diff = true;
                        break;
                    }
                }
                diff
            };
            if changed {
                dirty.push((x as u16, y as u16, tile_w as u16, tile_h as u16));
            }
            x += tile_size;
        }
        y += tile_size;
    }

    dirty
}

pub fn jpeg_quality_for_preset(preset: QualityPreset) -> u8 {
    match preset {
        QualityPreset::LowBandwidth => 55,
        QualityPreset::Auto => 75,
        QualityPreset::HighText => 88,
    }
}

// shortcut: JPEG dirty-tiles for Phase 1, upgrade to WebP/H.264 in Phase 2 if WAN bandwidth exceeds 600 KB/s
#[allow(clippy::too_many_arguments)]
pub fn encode_bgra_tile_jpeg(
    bgra: &[u8],
    frame_w: u32,
    frame_h: u32,
    x: u16,
    y: u16,
    w: u16,
    h: u16,
    quality: u8,
) -> Result<Vec<u8>> {
    let x_u = x as u32;
    let y_u = y as u32;
    let w_u = w as u32;
    let h_u = h as u32;

    if w_u == 0 || h_u == 0 {
        bail!("cannot encode empty tile ({w_u}x{h_u})");
    }
    if x_u.saturating_add(w_u) > frame_w || y_u.saturating_add(h_u) > frame_h {
        bail!("tile ({x_u},{y_u} {w_u}x{h_u}) exceeds frame bounds ({frame_w}x{frame_h})");
    }
    let expected = (frame_w as usize)
        .checked_mul(frame_h as usize)
        .and_then(|px| px.checked_mul(4))
        .context("frame byte size overflow")?;
    if bgra.len() < expected {
        bail!("frame buffer too small: got {}, expected {expected}", bgra.len());
    }

    let mut rgb = Vec::with_capacity((w_u * h_u * 3) as usize);
    let stride = (frame_w as usize) * 4;
    for dy in 0..h_u {
        let row_start = (y_u + dy) as usize * stride + (x_u as usize) * 4;
        let row = &bgra[row_start..row_start + (w_u as usize) * 4];
        for px in row.as_chunks::<4>().0 {
            rgb.push(px[2]);
            rgb.push(px[1]);
            rgb.push(px[0]);
        }
    }

    let mut out = Vec::with_capacity(rgb.len() / 6);
    let mut encoder = JpegEncoder::new_with_quality(&mut out, quality.clamp(1, 100));
    encoder
        .encode(&rgb, w_u, h_u, ExtendedColorType::Rgb8)
        .context("JPEG tile encode failed")?;
    Ok(out)
}

pub struct ScreenCapturer {
    monitor: MonitorRect,
    quality: QualityPreset,
    tile_size: u32,
    seq: u64,
    prev_bgra: Vec<u8>,
    prev_dims: (u32, u32),
    dxgi: Option<DxgiCapturer>,
    dxgi_cooldown: u32,
    last_backend: CaptureBackend,
    last_fallback_reason: Option<String>,
}

impl ScreenCapturer {
    pub fn new(monitor: MonitorRect, quality: QualityPreset) -> Self {
        Self {
            monitor,
            quality,
            tile_size: DEFAULT_TILE_SIZE,
            seq: 0,
            prev_bgra: Vec::new(),
            prev_dims: (0, 0),
            dxgi: None,
            dxgi_cooldown: 0,
            last_backend: CaptureBackend::Gdi,
            last_fallback_reason: None,
        }
    }

    pub fn set_quality(&mut self, quality: QualityPreset) {
        self.quality = quality;
    }

    pub fn set_monitor(&mut self, monitor: MonitorRect) {
        if self.monitor != monitor {
            self.monitor = monitor;
            self.prev_bgra.clear();
            self.prev_dims = (0, 0);
            self.dxgi = None;
            self.dxgi_cooldown = 0;
            self.last_fallback_reason = None;
        }
    }

    pub fn last_backend(&self) -> CaptureBackend {
        self.last_backend
    }

    pub fn last_fallback_reason(&self) -> Option<&str> {
        self.last_fallback_reason.as_deref()
    }

    pub fn capture_frame(&mut self) -> Result<TileFrame> {
        let has_prev = !self.prev_bgra.is_empty();
        let (width, height, bgra) = match self.try_capture_dxgi(has_prev) {
            DxgiCaptureResult::Frame {
                width,
                height,
                bgra,
            } => {
                self.last_backend = CaptureBackend::Dxgi;
                (width, height, bgra)
            }
            DxgiCaptureResult::Unchanged => {
                self.last_backend = CaptureBackend::Dxgi;
                return Ok(TileFrame {
                    seq: self.seq,
                    monitor_id: self.monitor.id,
                    screen_w: self.prev_dims.0 as u16,
                    screen_h: self.prev_dims.1 as u16,
                    encoding: TileEncoding::Jpeg,
                    tiles: Vec::new(),
                });
            }
            DxgiCaptureResult::FallbackToGdi => {
                self.last_backend = CaptureBackend::Gdi;
                capture_monitor_gdi(self.monitor)?
            }
        };

        if width > u16::MAX as u32 || height > u16::MAX as u32 {
            bail!("captured dimensions {width}x{height} exceed protocol u16 limit");
        }

        let dims_changed = self.prev_dims != (width, height);
        let prev_slice: &[u8] = if dims_changed { &[] } else { &self.prev_bgra };
        let dirty_rects = diff_dirty_tiles(prev_slice, &bgra, width, height, self.tile_size);

        let jpeg_quality = jpeg_quality_for_preset(self.quality);
        let mut tiles = Vec::with_capacity(dirty_rects.len());
        for (x, y, w, h) in dirty_rects {
            let data = encode_bgra_tile_jpeg(&bgra, width, height, x, y, w, h, jpeg_quality)?;
            tiles.push(DirtyTile { x, y, w, h, data });
        }

        self.prev_bgra = bgra;
        self.prev_dims = (width, height);
        self.seq = self.seq.wrapping_add(1);

        Ok(TileFrame {
            seq: self.seq,
            monitor_id: self.monitor.id,
            screen_w: width as u16,
            screen_h: height as u16,
            encoding: TileEncoding::Jpeg,
            tiles,
        })
    }

    fn try_capture_dxgi(&mut self, has_prev: bool) -> DxgiCaptureResult {
        if self.dxgi.is_none() {
            if self.dxgi_cooldown > 0 {
                self.dxgi_cooldown -= 1;
                return DxgiCaptureResult::FallbackToGdi;
            }
            match DxgiCapturer::new(self.monitor) {
                Ok(cap) => self.dxgi = Some(cap),
                Err(err) => {
                    self.last_fallback_reason = Some(format!("init: {err:#}"));
                    self.dxgi_cooldown = DXGI_RETRY_COOLDOWN_FRAMES;
                    return DxgiCaptureResult::FallbackToGdi;
                }
            }
        }

        let Some(cap) = self.dxgi.as_mut() else {
            return DxgiCaptureResult::FallbackToGdi;
        };

        match cap.capture(DXGI_ACQUIRE_TIMEOUT_MS) {
            Ok(DxgiOutcome::Frame {
                width,
                height,
                bgra,
            }) => {
                self.last_fallback_reason = None;
                DxgiCaptureResult::Frame {
                    width,
                    height,
                    bgra,
                }
            }
            Ok(DxgiOutcome::Timeout) => {
                if has_prev {
                    self.last_fallback_reason = None;
                    DxgiCaptureResult::Unchanged
                } else {
                    self.last_fallback_reason = Some("initial frame timeout / unchanged desktop".into());
                    DxgiCaptureResult::FallbackToGdi
                }
            }
            Err(err) => {
                // Drop duplication on access loss or format/GPU failures so next retry re-inits cleanly.
                self.last_fallback_reason = Some(format!("acquire: {err:#}"));
                self.dxgi = None;
                self.dxgi_cooldown = DXGI_RETRY_COOLDOWN_FRAMES;
                DxgiCaptureResult::FallbackToGdi
            }
        }
    }
}

enum DxgiCaptureResult {
    Frame {
        width: u32,
        height: u32,
        bgra: Vec<u8>,
    },
    Unchanged,
    FallbackToGdi,
}

enum DxgiOutcome {
    Frame {
        width: u32,
        height: u32,
        bgra: Vec<u8>,
    },
    Timeout,
}

struct DxgiCapturer {
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    duplication: IDXGIOutputDuplication,
    staging: Option<(ID3D11Texture2D, u32, u32)>,
}

impl DxgiCapturer {
    fn new(monitor: MonitorRect) -> Result<Self> {
        let factory: IDXGIFactory1 = unsafe { CreateDXGIFactory1()? };
        let mut adapter_idx = 0u32;

        loop {
            let adapter = match unsafe { factory.EnumAdapters1(adapter_idx) } {
                Ok(a) => a,
                Err(e) if e.code() == DXGI_ERROR_NOT_FOUND => {
                    bail!("no DXGI output matched monitor {:?}", monitor);
                }
                Err(e) => return Err(e.into()),
            };
            adapter_idx += 1;

            let mut output_idx = 0u32;
            loop {
                let output = match unsafe { adapter.EnumOutputs(output_idx) } {
                    Ok(o) => o,
                    Err(e) if e.code() == DXGI_ERROR_NOT_FOUND => break,
                    Err(e) => return Err(e.into()),
                };
                output_idx += 1;

                let desc = unsafe { output.GetDesc()? };
                let rc = desc.DesktopCoordinates;
                let w = rc.right.saturating_sub(rc.left).max(0) as u32;
                let h = rc.bottom.saturating_sub(rc.top).max(0) as u32;

                if rc.left == monitor.left
                    && rc.top == monitor.top
                    && w == monitor.width
                    && h == monitor.height
                {
                    if desc.Rotation != DXGI_MODE_ROTATION_IDENTITY {
                        bail!("rotated DXGI output {:?}; falling back to GDI", desc.Rotation);
                    }

                    let mut device: Option<ID3D11Device> = None;
                    let mut context: Option<ID3D11DeviceContext> = None;
                    unsafe {
                        D3D11CreateDevice(
                            &adapter,
                            D3D_DRIVER_TYPE_UNKNOWN,
                            HMODULE::default(),
                            D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                            None,
                            D3D11_SDK_VERSION,
                            Some(&mut device),
                            None,
                            Some(&mut context),
                        )?;
                    }
                    let device = device.context("D3D11CreateDevice returned null device")?;
                    let context = context.context("D3D11CreateDevice returned null context")?;
                    let output1: IDXGIOutput1 = output.cast()?;
                    let duplication = unsafe { output1.DuplicateOutput(&device)? };

                    return Ok(Self {
                        device,
                        context,
                        duplication,
                        staging: None,
                    });
                }
            }
        }
    }

    fn capture(&mut self, timeout_ms: u32) -> Result<DxgiOutcome> {
        let mut frame_info = DXGI_OUTDUPL_FRAME_INFO::default();
        let mut resource: Option<IDXGIResource> = None;

        match unsafe {
            self.duplication
                .AcquireNextFrame(timeout_ms, &mut frame_info, &mut resource)
        } {
            Ok(()) => {}
            Err(e) if e.code() == DXGI_ERROR_WAIT_TIMEOUT => return Ok(DxgiOutcome::Timeout),
            Err(e) if e.code() == DXGI_ERROR_ACCESS_LOST => {
                bail!("DXGI_ERROR_ACCESS_LOST");
            }
            Err(e) => return Err(e.into()),
        }
        let _release_guard = AcquiredFrameGuard(&self.duplication);

        // Cursor-only or metadata update with no newly presented desktop image.
        if frame_info.LastPresentTime == 0 {
            return Ok(DxgiOutcome::Timeout);
        }

        let resource = resource.context("AcquireNextFrame returned null resource")?;
        let texture: ID3D11Texture2D = resource.cast()?;
        let mut desc = D3D11_TEXTURE2D_DESC::default();
        unsafe { texture.GetDesc(&mut desc) };

        if desc.Format != DXGI_FORMAT_B8G8R8A8_UNORM {
            bail!("unsupported DXGI texture format {:?}; falling back to GDI", desc.Format);
        }

        let staging = match &self.staging {
            Some((tex, w, h)) if *w == desc.Width && *h == desc.Height => tex.clone(),
            _ => {
                let staging_desc = D3D11_TEXTURE2D_DESC {
                    Width: desc.Width,
                    Height: desc.Height,
                    MipLevels: 1,
                    ArraySize: 1,
                    Format: desc.Format,
                    SampleDesc: DXGI_SAMPLE_DESC {
                        Count: 1,
                        Quality: 0,
                    },
                    Usage: D3D11_USAGE_STAGING,
                    BindFlags: 0,
                    CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                    MiscFlags: 0,
                };
                let mut tex: Option<ID3D11Texture2D> = None;
                unsafe { self.device.CreateTexture2D(&staging_desc, None, Some(&mut tex))? };
                let tex = tex.context("CreateTexture2D returned null staging texture")?;
                self.staging = Some((tex.clone(), desc.Width, desc.Height));
                tex
            }
        };

        unsafe { self.context.CopyResource(&staging, &texture) };

        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
        unsafe {
            self.context
                .Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))?;
        }
        let _unmap_guard = MappedTextureGuard {
            context: &self.context,
            texture: &staging,
        };

        let row_bytes = (desc.Width as usize)
            .checked_mul(4)
            .context("DXGI row width overflow")?;
        if mapped.pData.is_null() || (mapped.RowPitch as usize) < row_bytes {
            bail!("invalid DXGI mapped subresource pitch");
        }

        let total_bytes = row_bytes
            .checked_mul(desc.Height as usize)
            .context("DXGI frame size overflow")?;
        let mut bgra = Vec::with_capacity(total_bytes);
        let src_base = mapped.pData as *const u8;
        let pitch = mapped.RowPitch as usize;
        for row in 0..desc.Height as usize {
            let src_row = unsafe { std::slice::from_raw_parts(src_base.add(row * pitch), row_bytes) };
            bgra.extend_from_slice(src_row);
        }

        Ok(DxgiOutcome::Frame {
            width: desc.Width,
            height: desc.Height,
            bgra,
        })
    }
}

struct AcquiredFrameGuard<'a>(&'a IDXGIOutputDuplication);

impl Drop for AcquiredFrameGuard<'_> {
    fn drop(&mut self) {
        unsafe {
            let _ = self.0.ReleaseFrame();
        }
    }
}

struct MappedTextureGuard<'a> {
    context: &'a ID3D11DeviceContext,
    texture: &'a ID3D11Texture2D,
}

impl Drop for MappedTextureGuard<'_> {
    fn drop(&mut self) {
        unsafe {
            self.context.Unmap(self.texture, 0);
        }
    }
}

struct ScreenDcGuard(HDC);

impl Drop for ScreenDcGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = ReleaseDC(HWND::default(), self.0);
        }
    }
}

struct MemoryDcGuard(HDC);

impl Drop for MemoryDcGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = DeleteDC(self.0);
        }
    }
}

struct BitmapGuard(HBITMAP);

impl Drop for BitmapGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = DeleteObject(HGDIOBJ(self.0 .0));
        }
    }
}

struct SelectedObjectGuard {
    hdc: HDC,
    prev: HGDIOBJ,
}

impl Drop for SelectedObjectGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = SelectObject(self.hdc, self.prev);
        }
    }
}

fn capture_monitor_gdi(monitor: MonitorRect) -> Result<(u32, u32, Vec<u8>)> {
    if monitor.width == 0 || monitor.height == 0 {
        bail!("cannot capture zero-sized monitor {:?}", monitor);
    }

    let screen_dc = unsafe { GetDC(HWND::default()) };
    if screen_dc.is_invalid() {
        bail!("GetDC(NULL) failed: {}", std::io::Error::last_os_error());
    }
    let screen_dc = ScreenDcGuard(screen_dc);

    let mem_dc = unsafe { CreateCompatibleDC(screen_dc.0) };
    if mem_dc.is_invalid() {
        bail!("CreateCompatibleDC failed: {}", std::io::Error::last_os_error());
    }
    let mem_dc = MemoryDcGuard(mem_dc);

    let bmi = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: monitor.width as i32,
            // Negative height creates a top-down DIB matching row-major BGRA order.
            biHeight: -(monitor.height as i32),
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            ..Default::default()
        },
        ..Default::default()
    };

    let mut bits_ptr: *mut c_void = std::ptr::null_mut();
    let bitmap = unsafe {
        CreateDIBSection(
            mem_dc.0,
            &bmi,
            DIB_RGB_COLORS,
            &mut bits_ptr,
            HANDLE::default(),
            0,
        )?
    };
    let bitmap = BitmapGuard(bitmap);
    if bitmap.0.is_invalid() || bits_ptr.is_null() {
        bail!("CreateDIBSection returned invalid handle or null buffer");
    }

    let prev_obj = unsafe { SelectObject(mem_dc.0, HGDIOBJ(bitmap.0 .0)) };
    if prev_obj.is_invalid() {
        bail!("SelectObject failed: {}", std::io::Error::last_os_error());
    }
    // Declared after `bitmap` and `mem_dc` so Rust restores `prev_obj` first on drop.
    let _selected = SelectedObjectGuard {
        hdc: mem_dc.0,
        prev: prev_obj,
    };

    let blt_res = unsafe {
        BitBlt(
            mem_dc.0,
            0,
            0,
            monitor.width as i32,
            monitor.height as i32,
            screen_dc.0,
            monitor.left,
            monitor.top,
            SRCCOPY | CAPTUREBLT,
        )
    };
    if blt_res.is_err() {
        unsafe {
            BitBlt(
                mem_dc.0,
                0,
                0,
                monitor.width as i32,
                monitor.height as i32,
                screen_dc.0,
                monitor.left,
                monitor.top,
                SRCCOPY,
            )
            .context("GDI BitBlt fallback failed")?;
        }
    }

    let _ = unsafe { GdiFlush() };

    let total_bytes = (monitor.width as usize)
        .checked_mul(monitor.height as usize)
        .and_then(|px| px.checked_mul(4))
        .context("GDI buffer size overflow")?;
    let slice = unsafe { std::slice::from_raw_parts(bits_ptr as *const u8, total_bytes) };
    Ok((monitor.width, monitor.height, slice.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dirty_tile_diff_only_emits_changed_64px_blocks() {
        let prev = vec![0u8; 128 * 128 * 4];
        let mut curr = prev.clone();
        // Mutate one pixel inside tile (64, 64)
        let idx = ((70 * 128) + 70) * 4;
        curr[idx] = 255;
        let dirty = diff_dirty_tiles(&prev, &curr, 128, 128, 64);
        assert_eq!(dirty, vec![(64, 64, 64, 64)]);
    }

    #[test]
    fn dirty_tile_diff_handles_non_multiple_of_64_edges() {
        // 130x130 has edge widths/heights of 2px on the 3rd row/column.
        let prev = vec![0u8; 130 * 130 * 4];
        let mut curr = prev.clone();
        // Mutate bottom-right corner pixel (129, 129) -> tile (128, 128, 2, 2).
        let idx = ((129 * 130) + 129) * 4;
        curr[idx] = 200;
        let dirty = diff_dirty_tiles(&prev, &curr, 130, 130, 64);
        assert_eq!(dirty, vec![(128, 128, 2, 2)]);

        // 1920x1080 has 1080 % 64 == 56 on the bottom row.
        let prev_hd = vec![0u8; 1920 * 1080 * 4];
        let mut curr_hd = prev_hd.clone();
        let hd_idx = ((1079 * 1920) + 1919) * 4;
        curr_hd[hd_idx] = 42;
        let dirty_hd = diff_dirty_tiles(&prev_hd, &curr_hd, 1920, 1080, 64);
        assert_eq!(dirty_hd, vec![(1856, 1024, 64, 56)]);

        // Empty prev emits full clipped tile grid.
        let full = diff_dirty_tiles(&[], &prev, 130, 130, 64);
        assert_eq!(full.len(), 9);
        assert!(full.contains(&(128, 0, 2, 64)));
        assert!(full.contains(&(0, 128, 64, 2)));
        assert!(full.contains(&(128, 128, 2, 2)));

        // Zero-sized inputs never panic.
        assert!(diff_dirty_tiles(&[], &[], 0, 100, 64).is_empty());
        assert!(diff_dirty_tiles(&[], &[], 100, 0, 64).is_empty());
        assert!(diff_dirty_tiles(&[], &[], 100, 100, 0).is_empty());
    }

    #[test]
    fn jpeg_quality_and_tile_encoding_match_presets() {
        assert_eq!(jpeg_quality_for_preset(QualityPreset::LowBandwidth), 55);
        assert_eq!(jpeg_quality_for_preset(QualityPreset::Auto), 75);
        assert_eq!(jpeg_quality_for_preset(QualityPreset::HighText), 88);

        let bgra = vec![128u8; 64 * 64 * 4];
        let jpeg = encode_bgra_tile_jpeg(&bgra, 64, 64, 0, 0, 64, 64, 75).unwrap();
        assert!(jpeg.starts_with(&[0xFF, 0xD8, 0xFF]));
        assert!(jpeg.ends_with(&[0xFF, 0xD9]));
    }
}
