import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type MouseEvent as ReactMouseEvent,
  type WheelEvent as ReactWheelEvent,
} from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { ArrowLeft, ArrowClockwise } from "@phosphor-icons/react";
import { api } from "../api/client";
import { FloatingRemoteBar } from "../components/FloatingRemoteBar";
import { codeToScancode } from "../lib/scancodes";
import {
  MouseButtonKind,
  TileEncoding,
  buildRemoteWsUrl,
  decodeTileFrame,
  encodeInputEvent,
  normalizeCanvasCoords,
  parseRemoteServerEvent,
  type MonitorInfo,
  type QualityPreset,
  type RemoteInputEvent,
  type RemoteMode,
  type SpecialKeyName,
} from "../lib/remoteProtocol";

type ConnectionState = "connecting" | "ready" | "ended" | "error";

function mapDomMouseButton(button: number): MouseButtonKind | null {
  switch (button) {
    case 0:
      return MouseButtonKind.Left;
    case 1:
      return MouseButtonKind.Middle;
    case 2:
      return MouseButtonKind.Right;
    case 3:
      return MouseButtonKind.X1;
    case 4:
      return MouseButtonKind.X2;
    default:
      return null;
  }
}

function clampI16(value: number): number {
  return Math.max(-32768, Math.min(32767, Math.round(value)));
}

function endReasonMessage(reason?: string): string {
  switch (reason) {
    case "idle_timeout":
      return "Sesi berakhir otomatis karena tidak ada aktivitas selama 15 menit.";
    case "agent_disconnected":
      return "Koneksi agen perangkat terputus. Perangkat mungkin offline atau sedang berpindah jaringan.";
    case "capture_stopped":
      return "Penangkapan layar dihentikan oleh agen.";
    default:
      return "Sesi remote telah berakhir.";
  }
}

export function RemoteConsolePage() {
  const { id = "" } = useParams<{ id: string }>();
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();

  const initialQueryMode: "live" | "control" =
    searchParams.get("mode") === "control" ? "control" : "live";
  const initialMode: RemoteMode =
    initialQueryMode === "control" ? "remote_control" : "live_view";

  const [hostname, setHostname] = useState(id || "-");
  const [connState, setConnState] = useState<ConnectionState>("connecting");
  const [statusMessage, setStatusMessage] = useState<string>(
    `Menghubungkan sesi ${initialMode === "live_view" ? "Live View" : "Remote"} ke perangkat...`
  );
  const [mode, setMode] = useState<RemoteMode>(initialMode);
  const [quality, setQuality] = useState<QualityPreset>("auto");
  const [monitors, setMonitors] = useState<MonitorInfo[]>([]);
  const [selectedMonitorId, setSelectedMonitorId] = useState(0);
  const [resolution, setResolution] = useState<string | null>(null);
  const [fps, setFps] = useState<number | null>(null);
  const [hasFrame, setHasFrame] = useState(false);
  const [reconnectSeq, setReconnectSeq] = useState(0);
  const [bannerError, setBannerError] = useState<string | null>(null);

  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const hostnameRef = useRef(hostname);
  hostnameRef.current = hostname;
  const modeRef = useRef<RemoteMode>(mode);
  modeRef.current = mode;
  const monitorIdRef = useRef(selectedMonitorId);
  monitorIdRef.current = selectedMonitorId;
  const popoverOpenRef = useRef(false);
  const pressedKeysRef = useRef<Map<string, { scancode: number; extended: boolean }>>(
    new Map()
  );
  const drawChainRef = useRef<Promise<void>>(Promise.resolve());
  const fpsWindowRef = useRef<{ startedAt: number; frames: number }>({
    startedAt: 0,
    frames: 0,
  });

  const sendBinaryInput = useCallback((event: RemoteInputEvent) => {
    if (modeRef.current !== "remote_control") return;
    const ws = wsRef.current;
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
    ws.send(encodeInputEvent(event));
  }, []);

  const releaseAllKeys = useCallback(() => {
    const ws = wsRef.current;
    if (ws && ws.readyState === WebSocket.OPEN && modeRef.current === "remote_control") {
      for (const entry of pressedKeysRef.current.values()) {
        ws.send(
          encodeInputEvent({
            type: "key",
            scancode: entry.scancode,
            extended: entry.extended,
            pressed: false,
          })
        );
      }
    }
    pressedKeysRef.current.clear();
  }, []);

  useEffect(() => {
    if (!id) return;
    let active = true;
    setHostname(id);
    void api
      .getDevice(id)
      .then((dev) => {
        if (active && dev.hostname) {
          setHostname(dev.hostname);
        }
      })
      .catch(() => {
        // Keep device ID fallback if metadata fetch fails.
      });
    return () => {
      active = false;
    };
  }, [id]);

  useEffect(() => {
    if (!id) {
      setConnState("error");
      setStatusMessage("ID perangkat tidak valid.");
      return;
    }

    let cancelled = false;
    let endedByServer = false;
    setConnState("connecting");
    setBannerError(null);
    setHasFrame(false);
    setFps(null);
    setResolution(null);
    setStatusMessage(
      `Menghubungkan sesi ${initialMode === "live_view" ? "Live View" : "Remote"} ke ${hostnameRef.current}...`
    );
    fpsWindowRef.current = { startedAt: Date.now(), frames: 0 };

    const ws = new WebSocket(buildRemoteWsUrl(id, initialQueryMode));
    ws.binaryType = "arraybuffer";
    wsRef.current = ws;

    ws.onmessage = (event: MessageEvent) => {
      if (cancelled) return;

      if (typeof event.data === "string") {
        const msg = parseRemoteServerEvent(event.data);
        if (!msg) return;

        switch (msg.type) {
          case "session_ready":
            setMode(msg.mode);
            setQuality(msg.quality);
            setSelectedMonitorId(msg.monitor_id);
            setConnState("ready");
            setBannerError(null);
            break;
          case "mode_changed":
            if (msg.mode !== "remote_control") {
              releaseAllKeys();
            }
            setMode(msg.mode);
            setBannerError(null);
            break;
          case "monitors":
            if (Array.isArray(msg.monitors)) {
              setMonitors(msg.monitors);
            }
            break;
          case "capture_stopped":
            endedByServer = true;
            releaseAllKeys();
            setConnState("ended");
            setStatusMessage(endReasonMessage("capture_stopped"));
            break;
          case "session_ended":
            endedByServer = true;
            releaseAllKeys();
            setConnState("ended");
            setStatusMessage(endReasonMessage(msg.reason));
            break;
          case "error":
            setBannerError(msg.message ?? "Perintah kontrol remote ditolak server.");
            break;
        }
        return;
      }

      if (event.data instanceof ArrayBuffer) {
        let frame;
        try {
          frame = decodeTileFrame(new Uint8Array(event.data));
        } catch {
          return;
        }

        const nextRes = `${frame.screen_w}x${frame.screen_h}`;
        setResolution((prev) => (prev === nextRes ? prev : nextRes));
        setHasFrame(true);

        const now = Date.now();
        const win = fpsWindowRef.current;
        if (win.startedAt === 0) win.startedAt = now;
        win.frames += 1;
        const elapsed = now - win.startedAt;
        if (elapsed >= 1000) {
          setFps(Math.round((win.frames * 1000) / elapsed));
          win.startedAt = now;
          win.frames = 0;
        }

        if (frame.tiles.length === 0) return;

        const mime =
          frame.encoding === TileEncoding.Webp ? "image/webp" : "image/jpeg";

        drawChainRef.current = drawChainRef.current
          .then(async () => {
            if (cancelled) return;
            const canvas = canvasRef.current;
            if (!canvas) return;
            if (canvas.width !== frame.screen_w || canvas.height !== frame.screen_h) {
              canvas.width = frame.screen_w;
              canvas.height = frame.screen_h;
            }
            const ctx = canvas.getContext("2d");
            if (!ctx) return;

            for (const tile of frame.tiles) {
              if (cancelled) return;
              if (typeof createImageBitmap !== "function") return;
              const blob = new Blob([tile.data], { type: mime });
              const bitmap = await createImageBitmap(blob);
              if (cancelled) {
                bitmap.close();
                return;
              }
              ctx.drawImage(bitmap, tile.x, tile.y, tile.w, tile.h);
              bitmap.close();
            }
          })
          .catch(() => {
            // Skip undecodable tile without tearing down the session.
          });
      }
    };

    ws.onerror = () => {
      if (cancelled || endedByServer) return;
      setConnState("error");
      setStatusMessage(
        `Koneksi ke ${hostnameRef.current} terputus. Perangkat mungkin offline atau sedang digunakan sesi lain.`
      );
    };

    ws.onclose = () => {
      if (cancelled || endedByServer) return;
      releaseAllKeys();
      setConnState((prev) => {
        if (prev === "error" || prev === "ended") return prev;
        setStatusMessage(
          `Koneksi ke ${hostnameRef.current} ditutup. Pastikan perangkat online lalu coba hubungkan ulang.`
        );
        return "ended";
      });
    };

    return () => {
      cancelled = true;
      releaseAllKeys();
      wsRef.current = null;
      if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
        ws.close(1000, "admin navigation");
      }
    };
  }, [id, initialQueryMode, initialMode, reconnectSeq, releaseAllKeys]);

  // Keyboard forwarding strictly in Remote Control mode when no form/popover owns focus.
  useEffect(() => {
    function shouldSkipKeyboardTarget(target: EventTarget | null): boolean {
      if (popoverOpenRef.current) return true;
      if (!(target instanceof HTMLElement)) return false;
      const tag = target.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return true;
      if (target.isContentEditable) return true;
      if (target.closest("[data-floating-bar-popover='true']")) return true;
      return false;
    }

    function handleKeyDown(event: KeyboardEvent) {
      if (event.ctrlKey && event.shiftKey && event.key.toLowerCase() === "x") {
        releaseAllKeys();
        return;
      }
      if (event.defaultPrevented) return;
      if (modeRef.current !== "remote_control") return;
      if (shouldSkipKeyboardTarget(event.target)) return;

      const mapped = codeToScancode(event.code);
      if (!mapped) return;

      event.preventDefault();
      pressedKeysRef.current.set(event.code, mapped);
      sendBinaryInput({
        type: "key",
        scancode: mapped.scancode,
        extended: mapped.extended,
        pressed: true,
      });
    }

    function handleKeyUp(event: KeyboardEvent) {
      if (event.ctrlKey && event.shiftKey && event.key.toLowerCase() === "x") {
        releaseAllKeys();
        return;
      }
      if (event.defaultPrevented) return;
      if (modeRef.current !== "remote_control") return;
      if (shouldSkipKeyboardTarget(event.target)) return;

      const mapped = codeToScancode(event.code);
      if (!mapped) return;

      event.preventDefault();
      pressedKeysRef.current.delete(event.code);
      sendBinaryInput({
        type: "key",
        scancode: mapped.scancode,
        extended: mapped.extended,
        pressed: false,
      });
    }

    function handleBlur() {
      releaseAllKeys();
    }

    window.addEventListener("keydown", handleKeyDown);
    window.addEventListener("keyup", handleKeyUp);
    window.addEventListener("blur", handleBlur);
    return () => {
      window.removeEventListener("keydown", handleKeyDown);
      window.removeEventListener("keyup", handleKeyUp);
      window.removeEventListener("blur", handleBlur);
    };
  }, [sendBinaryInput, releaseAllKeys]);

  const sendControlCommand = useCallback((payload: Record<string, unknown>) => {
    const ws = wsRef.current;
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
    ws.send(JSON.stringify(payload));
  }, []);

  const handleModeChange = useCallback(
    (nextMode: RemoteMode) => {
      if (nextMode === modeRef.current) return;
      sendControlCommand({ type: "set_mode", mode: nextMode });
    },
    [sendControlCommand]
  );

  const handleSelectMonitor = useCallback(
    (monitorId: number) => {
      setSelectedMonitorId(monitorId);
      sendControlCommand({ type: "set_monitor", monitor_id: monitorId });
    },
    [sendControlCommand]
  );

  const handleSelectQuality = useCallback(
    (nextQuality: QualityPreset) => {
      setQuality(nextQuality);
      sendControlCommand({ type: "set_quality", quality: nextQuality });
    },
    [sendControlCommand]
  );

  const handleSpecialKey = useCallback(
    (key: SpecialKeyName) => {
      if (modeRef.current !== "remote_control") return;
      sendControlCommand({ type: "special_key", key });
    },
    [sendControlCommand]
  );

  const handleDisconnect = useCallback(() => {
    releaseAllKeys();
    const ws = wsRef.current;
    wsRef.current = null;
    if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) {
      ws.close(1000, "admin disconnect");
    }
    navigate("/devices");
  }, [navigate, releaseAllKeys]);

  const handleMouseMove = (event: ReactMouseEvent<HTMLCanvasElement>) => {
    if (modeRef.current !== "remote_control") return;
    const rect = event.currentTarget.getBoundingClientRect();
    const { norm_x, norm_y } = normalizeCanvasCoords(
      event.clientX,
      event.clientY,
      rect
    );
    sendBinaryInput({
      type: "mouse_move",
      norm_x,
      norm_y,
      monitor_id: monitorIdRef.current,
    });
  };

  const handleMouseButton = (
    event: ReactMouseEvent<HTMLCanvasElement>,
    pressed: boolean
  ) => {
    if (modeRef.current !== "remote_control") return;
    const button = mapDomMouseButton(event.button);
    if (!button) return;
    event.preventDefault();
    sendBinaryInput({ type: "mouse_button", button, pressed });
  };

  const handleWheel = (event: ReactWheelEvent<HTMLCanvasElement>) => {
    if (modeRef.current !== "remote_control") return;
    event.preventDefault();
    const scale = event.deltaMode === 1 ? 40 : event.deltaMode === 2 ? 120 : 1;
    sendBinaryInput({
      type: "mouse_wheel",
      delta_x: clampI16(event.deltaX * scale),
      delta_y: clampI16(-event.deltaY * scale),
    });
  };

  const connectionLabel =
    connState === "connecting"
      ? "Menghubungkan..."
      : connState === "ready"
        ? mode === "live_view"
          ? "Live View"
          : "Remote"
        : connState === "error"
          ? "Terputus"
          : "Sesi Selesai";

  return (
    <div
      className="fixed inset-0 flex items-center justify-center overflow-hidden"
      style={{ backgroundColor: "var(--color-navy-inset)" }}
    >
      <FloatingRemoteBar
        deviceId={id}
        hostname={hostname}
        mode={mode}
        fps={fps}
        resolution={resolution}
        connectionLabel={connectionLabel}
        monitors={monitors}
        selectedMonitorId={selectedMonitorId}
        quality={quality}
        onModeChange={handleModeChange}
        onSelectMonitor={handleSelectMonitor}
        onSelectQuality={handleSelectQuality}
        onSpecialKey={handleSpecialKey}
        onDisconnect={handleDisconnect}
        onPopoverOpenChange={(open) => {
          popoverOpenRef.current = open;
          if (open) {
            releaseAllKeys();
          }
        }}
      />

      {bannerError && connState === "ready" && (
        <div
          role="alert"
          className="fixed bottom-4 left-1/2 -translate-x-1/2 z-40 px-4 py-2 rounded-md fs-2"
          style={{
            backgroundColor: "var(--color-destructive-bg)",
            color: "var(--color-destructive-text)",
            border: "1px solid var(--color-destructive)",
          }}
        >
          {bannerError}
        </div>
      )}

      <canvas
        ref={canvasRef}
        data-testid="remote-canvas"
        width={1280}
        height={720}
        className="max-w-full max-h-full w-auto h-auto block select-none"
        style={{
          cursor: mode === "remote_control" ? "crosshair" : "default",
          display:
            connState === "error" || connState === "ended" ? "none" : "block",
        }}
        onMouseMove={handleMouseMove}
        onMouseDown={(e) => handleMouseButton(e, true)}
        onMouseUp={(e) => handleMouseButton(e, false)}
        onWheel={handleWheel}
        onContextMenu={(e) => {
          if (modeRef.current === "remote_control") {
            e.preventDefault();
          }
        }}
      />

      {(connState === "connecting" || (connState === "ready" && !hasFrame)) && (
        <div
          role="status"
          className="fixed inset-0 flex items-center justify-center pointer-events-none p-6"
        >
          <div
            className="px-5 py-3 rounded-lg fs-3"
            style={{
              backgroundColor: "var(--color-navy)",
              color: "var(--color-navy-text)",
              border: "1px solid var(--color-navy-border)",
            }}
          >
            {connState === "connecting"
              ? `Menghubungkan sesi ke ${hostname}...`
              : `Menunggu frame pertama dari ${hostname}...`}
          </div>
        </div>
      )}

      {(connState === "error" || connState === "ended") && (
        <div
          role={connState === "error" ? "alert" : "status"}
          className="surface-modal p-6 max-w-md w-full mx-4 flex flex-col gap-4"
        >
          <div className="flex flex-col gap-1.5">
            <h1 className="fs-4 font-semibold">
              {connState === "error"
                ? `Koneksi ke ${hostname} terputus.`
                : "Sesi remote selesai."}
            </h1>
            <p
              className="fs-3 m-0"
              style={{ color: "var(--color-muted-foreground)" }}
            >
              {statusMessage}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => setReconnectSeq((n) => n + 1)}
            >
              <ArrowClockwise size={16} weight="regular" aria-hidden="true" />
              <span>Coba Hubungkan Ulang</span>
            </button>
            <Link to="/devices" className="btn btn-secondary no-underline">
              <ArrowLeft size={16} weight="regular" aria-hidden="true" />
              <span>Kembali ke Devices</span>
            </Link>
          </div>
        </div>
      )}
    </div>
  );
}
