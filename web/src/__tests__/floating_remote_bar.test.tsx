import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { FloatingRemoteBar } from "../components/FloatingRemoteBar";
import { RemoteConsolePage } from "../pages/RemoteConsolePage";
import {
  MAX_PACKET_SIZE,
  MAX_TILE_COUNT,
  MouseButtonKind,
  PACKET_TAG_INPUT_EVENT,
  PACKET_TAG_TILE_FRAME,
  SpecialKeyCode,
  TileEncoding,
  buildRemoteWsUrl,
  decodeInputEvent,
  decodeTileFrame,
  encodeInputEvent,
  encodeTileFrame,
  normalizeCanvasCoords,
  parseRemoteServerEvent,
  type RemoteInputEvent,
  type TileFrame,
} from "../lib/remoteProtocol";
import { codeToScancode } from "../lib/scancodes";

class MockWebSocket {
  static OPEN = 1;
  static CLOSED = 3;
  static instances: MockWebSocket[] = [];

  url: string;
  binaryType = "blob";
  readyState = MockWebSocket.OPEN;
  sent: Array<string | Uint8Array | ArrayBuffer> = [];
  onopen: ((ev: Event) => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  onclose: ((ev: CloseEvent) => void) | null = null;
  closed = false;

  constructor(url: string) {
    this.url = url;
    MockWebSocket.instances.push(this);
  }

  send(data: string | Uint8Array | ArrayBuffer) {
    this.sent.push(data);
  }

  close() {
    this.closed = true;
    this.readyState = MockWebSocket.CLOSED;
    this.onclose?.(new CloseEvent("close"));
  }

  emitJson(payload: unknown) {
    this.onmessage?.(
      new MessageEvent("message", { data: JSON.stringify(payload) })
    );
  }

  emitBinary(bytes: Uint8Array) {
    const copy = bytes.slice();
    this.onmessage?.(new MessageEvent("message", { data: copy.buffer }));
  }
}

describe("remoteProtocol binary codec matching Rust frames.rs", () => {
  it("encodes and decodes TileFrame (0x01) byte-for-byte in little-endian", () => {
    const frame: TileFrame = {
      seq: 42n,
      monitor_id: 1,
      screen_w: 1920,
      screen_h: 1080,
      encoding: TileEncoding.Jpeg,
      tiles: [
        { x: 64, y: 128, w: 64, h: 64, data: new Uint8Array([1, 2, 3, 4]) },
        { x: 256, y: 512, w: 64, h: 56, data: new Uint8Array([9, 8, 7]) },
      ],
    };

    const encoded = encodeTileFrame(frame);
    expect(encoded[0]).toBe(PACKET_TAG_TILE_FRAME);

    // Header = 17 bytes, Tile 1 = 12 + 4, Tile 2 = 12 + 3 => 48 bytes
    expect(encoded.byteLength).toBe(48);

    const view = new DataView(
      encoded.buffer,
      encoded.byteOffset,
      encoded.byteLength
    );
    expect(view.getBigUint64(1, true)).toBe(42n);
    expect(view.getUint8(9)).toBe(1);
    expect(view.getUint16(10, true)).toBe(1920);
    expect(view.getUint16(12, true)).toBe(1080);
    expect(view.getUint8(14)).toBe(TileEncoding.Jpeg);
    expect(view.getUint16(15, true)).toBe(2);

    // Tile 1 header
    expect(view.getUint16(17, true)).toBe(64);
    expect(view.getUint16(19, true)).toBe(128);
    expect(view.getUint16(21, true)).toBe(64);
    expect(view.getUint16(23, true)).toBe(64);
    expect(view.getUint32(25, true)).toBe(4);
    expect(Array.from(encoded.slice(29, 33))).toEqual([1, 2, 3, 4]);

    const decoded = decodeTileFrame(encoded);
    expect(decoded.seq).toBe(42n);
    expect(decoded.monitor_id).toBe(1);
    expect(decoded.screen_w).toBe(1920);
    expect(decoded.screen_h).toBe(1080);
    expect(decoded.encoding).toBe(TileEncoding.Jpeg);
    expect(decoded.tiles).toHaveLength(2);
    expect(Array.from(decoded.tiles[0].data)).toEqual([1, 2, 3, 4]);
    expect(Array.from(decoded.tiles[1].data)).toEqual([9, 8, 7]);
  });

  it("rejects malformed, truncated, oversized, and trailing TileFrames", () => {
    expect(() => decodeTileFrame(new Uint8Array([]))).toThrow();
    expect(() => decodeTileFrame(new Uint8Array([0x99, 0, 0]))).toThrow();

    const valid = encodeTileFrame({
      seq: 1n,
      monitor_id: 0,
      screen_w: 1920,
      screen_h: 1080,
      encoding: TileEncoding.Webp,
      tiles: [{ x: 0, y: 0, w: 64, h: 64, data: new Uint8Array([0xaa, 0xbb]) }],
    });

    for (let len = 1; len < valid.length; len++) {
      expect(() => decodeTileFrame(valid.slice(0, len))).toThrow();
    }

    const withTrailing = new Uint8Array(valid.length + 1);
    withTrailing.set(valid);
    expect(() => decodeTileFrame(withTrailing)).toThrow();

    const badEnc = valid.slice();
    badEnc[14] = 0x7f;
    expect(() => decodeTileFrame(badEnc)).toThrow();

    const badCount = valid.slice(0, 17);
    new DataView(badCount.buffer).setUint16(15, MAX_TILE_COUNT + 1, true);
    expect(() => decodeTileFrame(badCount)).toThrow();

    const oomAttempt = valid.slice();
    new DataView(oomAttempt.buffer).setUint32(17 + 8, 0xffffffff, true);
    expect(() => decodeTileFrame(oomAttempt)).toThrow();

    const oversized = new Uint8Array(MAX_PACKET_SIZE + 1);
    oversized[0] = PACKET_TAG_TILE_FRAME;
    expect(() => decodeTileFrame(oversized)).toThrow();
  });

  it("encodes and decodes RemoteInputEvent (0x02) exact byte layouts", () => {
    const cases: Array<{ event: RemoteInputEvent; expected: number[] }> = [
      {
        event: {
          type: "mouse_move",
          norm_x: 32768,
          norm_y: 16384,
          monitor_id: 2,
        },
        expected: [0x02, 0x01, 0x00, 0x80, 0x00, 0x40, 0x02],
      },
      {
        event: {
          type: "mouse_button",
          button: MouseButtonKind.Left,
          pressed: true,
        },
        expected: [0x02, 0x02, 0x01, 0x01],
      },
      {
        event: {
          type: "mouse_wheel",
          delta_x: -120,
          delta_y: 240,
        },
        expected: [0x02, 0x03, 0x88, 0xff, 0xf0, 0x00],
      },
      {
        event: {
          type: "key",
          scancode: 0x1c,
          extended: true,
          pressed: false,
        },
        expected: [0x02, 0x04, 0x1c, 0x00, 0x01, 0x00],
      },
      {
        event: {
          type: "special_key",
          key: SpecialKeyCode.CtrlAltDel,
        },
        expected: [0x02, 0x05, 0x01],
      },
    ];

    for (const { event, expected } of cases) {
      const encoded = encodeInputEvent(event);
      expect(encoded[0]).toBe(PACKET_TAG_INPUT_EVENT);
      expect(Array.from(encoded)).toEqual(expected);
      expect(decodeInputEvent(encoded)).toEqual(event);
    }

    expect(() => decodeInputEvent(new Uint8Array([]))).toThrow();
    expect(() =>
      decodeInputEvent(new Uint8Array([PACKET_TAG_TILE_FRAME, 0x01]))
    ).toThrow();
    expect(() =>
      decodeInputEvent(new Uint8Array([PACKET_TAG_INPUT_EVENT, 0xff]))
    ).toThrow();
    expect(() =>
      decodeInputEvent(
        new Uint8Array([PACKET_TAG_INPUT_EVENT, 0x02, 0x01, 0x02])
      )
    ).toThrow();
    expect(() =>
      decodeInputEvent(
        new Uint8Array([PACKET_TAG_INPUT_EVENT, 0x05, 0x01, 0x00])
      )
    ).toThrow();
  });

  it("normalizes canvas coords safely and maps key codes to Windows Set 1 scancodes", () => {
    const rect = { left: 100, top: 50, width: 1000, height: 500 };
    expect(normalizeCanvasCoords(100, 50, rect)).toEqual({
      norm_x: 0,
      norm_y: 0,
    });
    expect(normalizeCanvasCoords(1100, 550, rect)).toEqual({
      norm_x: 65535,
      norm_y: 65535,
    });
    expect(normalizeCanvasCoords(600, 300, rect)).toEqual({
      norm_x: 32768,
      norm_y: 32768,
    });
    expect(normalizeCanvasCoords(0, 0, rect)).toEqual({
      norm_x: 0,
      norm_y: 0,
    });
    expect(
      normalizeCanvasCoords(10, 10, { left: 0, top: 0, width: 0, height: 0 })
    ).toEqual({ norm_x: 0, norm_y: 0 });

    expect(codeToScancode("KeyA")).toEqual({ scancode: 0x1e, extended: false });
    expect(codeToScancode("Enter")).toEqual({
      scancode: 0x1c,
      extended: false,
    });
    expect(codeToScancode("NumpadEnter")).toEqual({
      scancode: 0x1c,
      extended: true,
    });
    expect(codeToScancode("MetaLeft")).toEqual({
      scancode: 0x5b,
      extended: true,
    });
    expect(codeToScancode("ControlRight")).toEqual({
      scancode: 0x1d,
      extended: true,
    });
    expect(codeToScancode("ArrowUp")).toEqual({
      scancode: 0x48,
      extended: true,
    });
    expect(codeToScancode("Escape")).toEqual({
      scancode: 0x01,
      extended: false,
    });
    expect(buildRemoteWsUrl("dev-1", "live")).toMatch(
      /\/ws\/admin\/remote\/dev-1\?mode=live$/
    );
  });

  it("parses error and legacy agent_error server events uniformly", () => {
    expect(
      parseRemoteServerEvent(
        JSON.stringify({
          type: "error",
          code: "helper_error",
          message: "capture failed",
        })
      )
    ).toEqual({
      type: "error",
      code: "helper_error",
      message: "capture failed",
    });

    expect(
      parseRemoteServerEvent(
        JSON.stringify({
          type: "agent_error",
          code: "send_sas_failed",
          message: "requires LocalSystem",
        })
      )
    ).toEqual({
      type: "error",
      code: "send_sas_failed",
      message: "requires LocalSystem",
    });
  });
});

describe("FloatingRemoteBar auto-hide, popovers, and accessibility", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  function renderBar(
    overrides: Partial<React.ComponentProps<typeof FloatingRemoteBar>> = {}
  ) {
    const props: React.ComponentProps<typeof FloatingRemoteBar> = {
      deviceId: "dev-123",
      hostname: "LAP-FIN-01",
      mode: "live_view",
      fps: 24,
      resolution: "1920x1080",
      connectionLabel: "Live View",
      monitors: [
        { id: 0, left: 0, top: 0, width: 1920, height: 1080 },
        { id: 1, left: 1920, top: 0, width: 1280, height: 720 },
      ],
      selectedMonitorId: 0,
      quality: "auto",
      onModeChange: vi.fn(),
      onSelectMonitor: vi.fn(),
      onSelectQuality: vi.fn(),
      onSpecialKey: vi.fn(),
      onDisconnect: vi.fn(),
      ...overrides,
    };
    return { props, ...render(<FloatingRemoteBar {...props} />) };
  }

  it("auto-hides after 650ms pointer leave with inert controls, reveals via notch click and Ctrl+Shift+X, prevents hide on open popover, Escape restores focus, Pin prevents auto-hide, and Grip cycles positions", () => {
    const { props } = renderBar({ mode: "remote_control" });

    const dock = screen.getByTestId("floating-remote-dock");
    const controls = screen.getByTestId("floating-remote-controls");
    const notch = screen.getByRole("button", { name: /tampilkan floating bar|sembunyikan floating bar/i });

    expect(dock).toHaveAttribute("data-position", "center");
    expect(dock).toHaveAttribute("data-revealed", "true");
    expect(controls).not.toHaveAttribute("inert");

    // 1. Auto-hide after 650ms pointer leave sets inert on hidden controls
    fireEvent.mouseLeave(dock);
    act(() => {
      vi.advanceTimersByTime(649);
    });
    expect(dock).toHaveAttribute("data-revealed", "true");
    act(() => {
      vi.advanceTimersByTime(1);
    });
    expect(dock).toHaveAttribute("data-revealed", "false");
    expect(controls).toHaveAttribute("inert");
    expect(notch).not.toBeDisabled();

    // 2. Clicking Cyan notch reveals bar
    fireEvent.click(notch);
    expect(dock).toHaveAttribute("data-revealed", "true");
    expect(controls).not.toHaveAttribute("inert");

    // Ctrl+Shift+X toggles hide and reveal
    fireEvent.keyDown(window, { key: "X", ctrlKey: true, shiftKey: true });
    expect(dock).toHaveAttribute("data-revealed", "false");
    expect(controls).toHaveAttribute("inert");

    fireEvent.keyDown(window, { key: "x", ctrlKey: true, shiftKey: true });
    expect(dock).toHaveAttribute("data-revealed", "true");
    expect(controls).not.toHaveAttribute("inert");

    // 3. Opening Special Keys popover prevents auto-hide; Tab traps, Escape restores focus, Ctrl+Shift+X toggles from inside popover
    const specialKeysTrigger = screen.getByRole("button", {
      name: /Special Keys/i,
    });
    fireEvent.click(specialKeysTrigger);
    expect(screen.getByRole("dialog", { name: /Special Keys/i })).toBeInTheDocument();

    const firstSpecialKey = screen.getByRole("button", { name: /Ctrl\+Alt\+Del/i });
    const lastSpecialKey = screen.getByRole("button", { name: /Lock Screen/i });
    act(() => {
      vi.advanceTimersByTime(0);
    });
    expect(firstSpecialKey).toHaveFocus();

    // Tab/Shift+Tab cycle inside open popover when dispatched on a focused popover button
    fireEvent.keyDown(firstSpecialKey, { key: "Tab", shiftKey: true });
    expect(lastSpecialKey).toHaveFocus();
    fireEvent.keyDown(lastSpecialKey, { key: "Tab" });
    expect(firstSpecialKey).toHaveFocus();

    fireEvent.mouseLeave(dock);
    act(() => {
      vi.advanceTimersByTime(2000);
    });
    expect(dock).toHaveAttribute("data-revealed", "true");
    expect(screen.getByRole("dialog", { name: /Special Keys/i })).toBeInTheDocument();

    // Escape dispatched directly on focused button inside popover closes dialog and restores focus
    fireEvent.keyDown(firstSpecialKey, { key: "Escape" });
    expect(screen.queryByRole("dialog", { name: /Special Keys/i })).not.toBeInTheDocument();
    expect(specialKeysTrigger).toHaveFocus();

    // Ctrl+Shift+X dispatched directly on focused button inside popover closes popover and hides bar
    fireEvent.click(specialKeysTrigger);
    const popoverBtn = screen.getByRole("button", { name: /Ctrl\+Alt\+Del/i });
    act(() => {
      vi.advanceTimersByTime(0);
    });
    expect(popoverBtn).toHaveFocus();
    fireEvent.keyDown(popoverBtn, { key: "X", ctrlKey: true, shiftKey: true });
    expect(screen.queryByRole("dialog", { name: /Special Keys/i })).not.toBeInTheDocument();
    expect(dock).toHaveAttribute("data-revealed", "false");
    expect(controls).toHaveAttribute("inert");

    // Re-reveal for remaining Pin/Grip/Disconnect checks
    fireEvent.keyDown(window, { key: "x", ctrlKey: true, shiftKey: true });
    expect(dock).toHaveAttribute("data-revealed", "true");

    // 4. Pin toggle sets aria-pressed="true" and prevents auto-hide on pointer leave
    const pinBtn = screen.getByRole("button", { name: /Auto-Hide|Pinned/i });
    expect(pinBtn).toHaveAttribute("aria-pressed", "false");
    fireEvent.click(pinBtn);
    expect(pinBtn).toHaveAttribute("aria-pressed", "true");

    fireEvent.mouseLeave(dock);
    act(() => {
      vi.advanceTimersByTime(2000);
    });
    expect(dock).toHaveAttribute("data-revealed", "true");

    // 5. Grip cycles center -> right -> left -> center
    const grip = screen.getByRole("button", { name: /Geser posisi Floating Bar/i });
    fireEvent.click(grip);
    expect(dock).toHaveAttribute("data-position", "right");
    fireEvent.click(grip);
    expect(dock).toHaveAttribute("data-position", "left");
    fireEvent.click(grip);
    expect(dock).toHaveAttribute("data-position", "center");

    // Disconnect triggers callback
    fireEvent.click(screen.getByRole("button", { name: /Disconnect/i }));
    expect(props.onDisconnect).toHaveBeenCalledTimes(1);
  });

  it("keeps bar revealed on pointer leave while keyboard focus is inside capsule and hides after focus leaves", () => {
    renderBar({ mode: "remote_control" });

    const dock = screen.getByTestId("floating-remote-dock");
    const controls = screen.getByTestId("floating-remote-controls");
    const monitorBtn = screen.getByRole("button", { name: /Monitor/i });

    monitorBtn.focus();
    expect(monitorBtn).toHaveFocus();

    fireEvent.mouseLeave(dock);
    act(() => {
      vi.advanceTimersByTime(2000);
    });
    expect(dock).toHaveAttribute("data-revealed", "true");
    expect(controls).not.toHaveAttribute("inert");

    // Moving focus outside the bar schedules auto-hide after 650ms
    monitorBtn.blur();
    act(() => {
      vi.advanceTimersByTime(649);
    });
    expect(dock).toHaveAttribute("data-revealed", "true");
    act(() => {
      vi.advanceTimersByTime(1);
    });
    expect(dock).toHaveAttribute("data-revealed", "false");
    expect(controls).toHaveAttribute("inert");
  });

  it("disables Special Keys in Live View with helper text and enables them in Remote mode", () => {
    const { props, rerender } = renderBar({ mode: "live_view" });

    fireEvent.click(screen.getByRole("button", { name: /Special Keys/i }));
    expect(
      screen.getByText(/Aktifkan mode Remote untuk mengirim tombol khusus/i)
    ).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: /Ctrl\+Alt\+Del/i })
    ).toBeDisabled();
    expect(screen.getByRole("button", { name: /Alt\+Tab/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: /^Win\b/i })).toBeDisabled();
    expect(
      screen.getByRole("button", { name: /Task Manager/i })
    ).toBeDisabled();
    expect(
      screen.getByRole("button", { name: /Lock Screen/i })
    ).toBeDisabled();

    // Switch to Remote mode
    fireEvent.click(screen.getByRole("button", { name: /^Remote$/i }));
    expect(props.onModeChange).toHaveBeenCalledWith("remote_control");

    rerender(
      <FloatingRemoteBar
        deviceId="dev-123"
        hostname="LAP-FIN-01"
        mode="remote_control"
        fps={24}
        resolution="1920x1080"
        connectionLabel="Remote"
        monitors={[
          { id: 0, left: 0, top: 0, width: 1920, height: 1080 },
          { id: 1, left: 1920, top: 0, width: 1280, height: 720 },
        ]}
        selectedMonitorId={0}
        quality="auto"
        onModeChange={props.onModeChange}
        onSelectMonitor={props.onSelectMonitor}
        onSelectQuality={props.onSelectQuality}
        onSpecialKey={props.onSpecialKey}
        onDisconnect={props.onDisconnect}
      />
    );

    const cadBtn = screen.getByRole("button", { name: /Ctrl\+Alt\+Del/i });
    expect(cadBtn).not.toBeDisabled();
    fireEvent.click(cadBtn);
    expect(props.onSpecialKey).toHaveBeenCalledWith("ctrl_alt_del");
  });

  it("exposes Monitor, Quality, and Tools (Quick PowerShell + disabled File Transfer Fase 2) popovers", async () => {
    const fetchSpy = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          id: "job-1",
          device_id: "dev-123",
          shell: "powershell",
          command: "hostname",
          status: "completed",
          stdout: "LAP-FIN-01",
          exit_code: 0,
          created_at: "2026-12-30T04:00:00Z",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    );
    vi.stubGlobal("fetch", fetchSpy);

    const { props } = renderBar();

    // Monitor popover
    fireEvent.click(screen.getByRole("button", { name: /Monitor/i }));
    fireEvent.click(screen.getByRole("button", { name: /Monitor 2.*1280x720/i }));
    expect(props.onSelectMonitor).toHaveBeenCalledWith(1);

    // Quality popover
    fireEvent.click(screen.getByRole("button", { name: /Quality/i }));
    fireEvent.click(screen.getByRole("button", { name: /High Text/i }));
    expect(props.onSelectQuality).toHaveBeenCalledWith("high_text");

    // Tools popover
    fireEvent.click(screen.getByRole("button", { name: /Tools/i }));
    const fileTransfer = screen.getByRole("button", { name: /File Transfer/i });
    expect(fileTransfer).toBeDisabled();
    expect(fileTransfer).toHaveTextContent(/Fase 2/i);

    const cmdInput = screen.getByLabelText(/Quick PowerShell/i);
    fireEvent.change(cmdInput, { target: { value: "hostname" } });
    fireEvent.click(screen.getByRole("button", { name: /Jalankan/i }));

    vi.useRealTimers();
    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith(
        "/api/v1/admin/devices/dev-123/shell",
        expect.objectContaining({ method: "POST" })
      );
      expect(screen.getByText(/LAP-FIN-01/)).toBeInTheDocument();
    });
  });
});

describe("RemoteConsolePage WS relay integration", () => {
  beforeEach(() => {
    MockWebSocket.instances = [];
    vi.stubGlobal("WebSocket", MockWebSocket);
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(
          JSON.stringify({
            id: "dev-99",
            hostname: "LAP-OPS-09",
            status: "online",
            revoked: false,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        )
      )
    );
    vi.stubGlobal("createImageBitmap", vi.fn().mockResolvedValue({ close: vi.fn() }));
    vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue({
      drawImage: vi.fn(),
    } as unknown as CanvasRenderingContext2D);
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("preserves ?mode=live, drops input in Live View, sends binary input in Remote mode, and sends zero periodic JSON pings", async () => {
    render(
      <MemoryRouter initialEntries={["/remote/dev-99?mode=live"]}>
        <Routes>
          <Route path="/remote/:id" element={<RemoteConsolePage />} />
          <Route path="/devices" element={<div>Devices List</div>} />
        </Routes>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(MockWebSocket.instances).toHaveLength(1);
    });
    const ws = MockWebSocket.instances[0];
    expect(ws.url).toMatch(/\/ws\/admin\/remote\/dev-99\?mode=live$/);
    expect(ws.binaryType).toBe("arraybuffer");

    act(() => {
      ws.emitJson({
        type: "session_ready",
        session_id: "sess-1",
        device_id: "dev-99",
        mode: "live_view",
        quality: "auto",
        monitor_id: 0,
      });
      ws.emitJson({
        type: "monitors",
        monitors: [{ id: 0, left: 0, top: 0, width: 1920, height: 1080 }],
      });
      ws.emitBinary(
        encodeTileFrame({
          seq: 1n,
          monitor_id: 0,
          screen_w: 1920,
          screen_h: 1080,
          encoding: TileEncoding.Jpeg,
          tiles: [{ x: 0, y: 0, w: 64, h: 64, data: new Uint8Array([0xff, 0xd8]) }],
        })
      );
    });

    await waitFor(() => {
      expect(screen.getByText(/1920x1080/)).toBeInTheDocument();
    });

    const canvas = screen.getByTestId("remote-canvas");
    vi.spyOn(canvas, "getBoundingClientRect").mockReturnValue({
      left: 0,
      top: 0,
      width: 960,
      height: 540,
      right: 960,
      bottom: 540,
      x: 0,
      y: 0,
      toJSON: () => {},
    });

    // Live View drops mouse & keyboard input
    fireEvent.mouseMove(canvas, { clientX: 480, clientY: 270 });
    fireEvent.mouseDown(canvas, { button: 0 });
    fireEvent.keyDown(window, { code: "KeyA", key: "a" });
    expect(ws.sent).toHaveLength(0);

    // Switch to Remote mode -> sends set_mode JSON command
    fireEvent.click(screen.getByRole("button", { name: /^Remote$/i }));
    expect(ws.sent).toHaveLength(1);
    expect(JSON.parse(ws.sent[0] as string)).toEqual({
      type: "set_mode",
      mode: "remote_control",
    });

    act(() => {
      ws.emitJson({ type: "mode_changed", mode: "remote_control" });
    });

    // Now mouse & keyboard emit binary 0x02 packets
    fireEvent.mouseMove(canvas, { clientX: 480, clientY: 270 });
    fireEvent.mouseDown(canvas, { button: 0 });
    fireEvent.keyDown(window, { code: "KeyA", key: "a" });

    const binaryPackets = ws.sent.filter(
      (item): item is Uint8Array => item instanceof Uint8Array
    );
    expect(binaryPackets.length).toBe(3);
    expect(decodeInputEvent(binaryPackets[0])).toEqual({
      type: "mouse_move",
      norm_x: 32768,
      norm_y: 32768,
      monitor_id: 0,
    });
    expect(decodeInputEvent(binaryPackets[1])).toEqual({
      type: "mouse_button",
      button: MouseButtonKind.Left,
      pressed: true,
    });
    expect(decodeInputEvent(binaryPackets[2])).toEqual({
      type: "key",
      scancode: 0x1e,
      extended: false,
      pressed: true,
    });

    // Verify no periodic JSON ping keepalives were sent
    const pings = ws.sent.filter(
      (item) => typeof item === "string" && item.includes("ping")
    );
    expect(pings).toHaveLength(0);
  });

  it("releases held modifier keys on popover open and Ctrl+Shift+X shortcut", async () => {
    render(
      <MemoryRouter initialEntries={["/remote/dev-99?mode=control"]}>
        <Routes>
          <Route path="/remote/:id" element={<RemoteConsolePage />} />
          <Route path="/devices" element={<div>Devices List</div>} />
        </Routes>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(MockWebSocket.instances).toHaveLength(1);
    });
    const ws = MockWebSocket.instances[0];

    act(() => {
      ws.emitJson({
        type: "session_ready",
        session_id: "sess-2",
        device_id: "dev-99",
        mode: "remote_control",
        quality: "auto",
        monitor_id: 0,
      });
    });

    const decodedKeys = () =>
      ws.sent
        .filter((item): item is Uint8Array => item instanceof Uint8Array)
        .map((bytes) => decodeInputEvent(bytes))
        .filter((ev): ev is Extract<RemoteInputEvent, { type: "key" }> => ev.type === "key");

    // Hold ControlLeft and ShiftLeft, then trigger Ctrl+Shift+X -> both must be released.
    fireEvent.keyDown(window, { code: "ControlLeft", key: "Control", ctrlKey: true });
    fireEvent.keyDown(window, { code: "ShiftLeft", key: "Shift", ctrlKey: true, shiftKey: true });
    fireEvent.keyDown(window, { code: "KeyX", key: "X", ctrlKey: true, shiftKey: true });

    const afterShortcut = decodedKeys();
    const ctrlUp1 = afterShortcut.find(
      (k) => k.scancode === 0x1d && !k.extended && !k.pressed
    );
    const shiftUp1 = afterShortcut.find(
      (k) => k.scancode === 0x2a && !k.extended && !k.pressed
    );
    expect(ctrlUp1).toBeDefined();
    expect(shiftUp1).toBeDefined();

    // Clear recorded packets, reveal bar via Ctrl+Shift+X, hold AltLeft, open Quality popover -> AltLeft released.
    ws.sent.length = 0;
    fireEvent.keyDown(window, { code: "KeyX", key: "X", ctrlKey: true, shiftKey: true });
    fireEvent.keyDown(window, { code: "AltLeft", key: "Alt", altKey: true });
    fireEvent.click(screen.getByRole("button", { name: /Quality/i }));

    await waitFor(() => {
      const afterPopover = decodedKeys();
      expect(
        afterPopover.some((k) => k.scancode === 0x38 && !k.extended && !k.pressed)
      ).toBe(true);
    });
  });
});
