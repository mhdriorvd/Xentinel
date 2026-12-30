import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type FormEvent,
} from "react";
import {
  DotsSixVertical,
  Eye,
  MonitorPlay,
  Monitor,
  Command,
  SlidersHorizontal,
  Wrench,
  PushPin,
  PushPinSlash,
  PhoneDisconnect,
  TerminalWindow,
  FolderSimple,
  Check,
  Play,
} from "@phosphor-icons/react";
import { api, type ShellJob } from "../api/client";
import { trapTabFocus } from "../lib/focusTrap";
import type {
  MonitorInfo,
  QualityPreset,
  RemoteMode,
  SpecialKeyName,
} from "../lib/remoteProtocol";

type BarPosition = "center" | "right" | "left";
type PopoverKey = "monitor" | "special_keys" | "quality" | "tools" | null;

const POSITION_CYCLE: Record<BarPosition, BarPosition> = {
  center: "right",
  right: "left",
  left: "center",
};

const POSITION_LABELS: Record<BarPosition, string> = {
  center: "Tengah",
  right: "Kanan",
  left: "Kiri",
};

const AUTO_HIDE_DELAY_MS = 650;

const SPECIAL_KEYS: Array<{
  key: SpecialKeyName;
  label: string;
  hint: string;
}> = [
  { key: "ctrl_alt_del", label: "Ctrl+Alt+Del", hint: "SendSAS" },
  { key: "alt_tab", label: "Alt+Tab", hint: "Ganti jendela" },
  { key: "win", label: "Win", hint: "Start Menu" },
  { key: "task_manager", label: "Task Manager", hint: "Ctrl+Shift+Esc" },
  { key: "lock_screen", label: "Lock Screen (Win+L)", hint: "Kunci sesi" },
];

const QUALITY_PRESETS: Array<{
  value: QualityPreset;
  label: string;
  description: string;
}> = [
  {
    value: "auto",
    label: "Auto",
    description: "Kualitas adaptif seimbang (default).",
  },
  {
    value: "high_text",
    label: "High Text",
    description: "Lebih tajam untuk Excel, ERP, dan teks kecil.",
  },
  {
    value: "low_bandwidth",
    label: "Low Bandwidth",
    description: "Lebih hemat data untuk koneksi seluler.",
  },
];

export interface FloatingRemoteBarProps {
  deviceId: string;
  hostname: string;
  mode: RemoteMode;
  fps: number | null;
  resolution: string | null;
  connectionLabel: string;
  monitors: MonitorInfo[];
  selectedMonitorId: number;
  quality: QualityPreset;
  onModeChange: (mode: RemoteMode) => void;
  onSelectMonitor: (monitorId: number) => void;
  onSelectQuality: (quality: QualityPreset) => void;
  onSpecialKey: (key: SpecialKeyName) => void;
  onDisconnect: () => void;
  onPopoverOpenChange?: (open: boolean) => void;
}

export function FloatingRemoteBar({
  deviceId,
  hostname,
  mode,
  fps,
  resolution,
  connectionLabel,
  monitors,
  selectedMonitorId,
  quality,
  onModeChange,
  onSelectMonitor,
  onSelectQuality,
  onSpecialKey,
  onDisconnect,
  onPopoverOpenChange,
}: FloatingRemoteBarProps) {
  const [position, setPosition] = useState<BarPosition>("center");
  const [pinned, setPinned] = useState(false);
  const [revealed, setRevealed] = useState(true);
  const [activePopover, setActivePopover] = useState<PopoverKey>(null);

  const [shellCmd, setShellCmd] = useState("");
  const [shellRunning, setShellRunning] = useState(false);
  const [shellError, setShellError] = useState<string | null>(null);
  const [shellJob, setShellJob] = useState<ShellJob | null>(null);

  const dockRef = useRef<HTMLDivElement | null>(null);
  const controlsRef = useRef<HTMLDivElement | null>(null);
  const popoverRef = useRef<HTMLDivElement | null>(null);
  const notchRef = useRef<HTMLButtonElement | null>(null);
  const hideTimerRef = useRef<number | null>(null);
  const suppressNotchFocusRef = useRef(false);

  const triggerRefs = useRef<Record<Exclude<PopoverKey, null>, HTMLButtonElement | null>>({
    monitor: null,
    special_keys: null,
    quality: null,
    tools: null,
  });

  const pinnedRef = useRef(pinned);
  pinnedRef.current = pinned;
  const activePopoverRef = useRef(activePopover);
  activePopoverRef.current = activePopover;
  const revealedRef = useRef(revealed);
  revealedRef.current = revealed;

  const clearHideTimer = useCallback(() => {
    if (hideTimerRef.current !== null) {
      window.clearTimeout(hideTimerRef.current);
      hideTimerRef.current = null;
    }
  }, []);

  const isFocusInsideControls = useCallback(
    (target: EventTarget | null = document.activeElement) =>
      target instanceof HTMLElement &&
      target !== notchRef.current &&
      controlsRef.current?.contains(target) === true,
    []
  );

  const scheduleHide = useCallback(
    (nextFocus?: EventTarget | null) => {
      clearHideTimer();
      const focusTarget =
        nextFocus === undefined ? document.activeElement : nextFocus;
      if (
        pinnedRef.current ||
        activePopoverRef.current !== null ||
        isFocusInsideControls(focusTarget)
      ) {
        return;
      }
      hideTimerRef.current = window.setTimeout(() => {
        hideTimerRef.current = null;
        if (
          !pinnedRef.current &&
          activePopoverRef.current === null &&
          !isFocusInsideControls()
        ) {
          setRevealed(false);
        }
      }, AUTO_HIDE_DELAY_MS);
    },
    [clearHideTimer, isFocusInsideControls]
  );

  const revealBar = useCallback(() => {
    clearHideTimer();
    setRevealed(true);
  }, [clearHideTimer]);

  const closePopover = useCallback((returnFocus: boolean) => {
    const prev = activePopoverRef.current;
    setActivePopover(null);
    if (returnFocus && prev) {
      triggerRefs.current[prev]?.focus();
    }
  }, []);

  useEffect(() => {
    onPopoverOpenChange?.(activePopover !== null);
  }, [activePopover, onPopoverOpenChange]);

  useEffect(() => {
    return () => {
      clearHideTimer();
    };
  }, [clearHideTimer]);

  // Move focus into popover whenever opened.
  useEffect(() => {
    if (!activePopover) return;
    clearHideTimer();
    const timer = window.setTimeout(() => {
      const container = popoverRef.current;
      if (!container) return;
      const firstFocusable = container.querySelector<HTMLElement>(
        "button:not([disabled]), input:not([disabled]), textarea:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex='-1'])"
      );
      firstFocusable?.focus();
    }, 0);
    return () => window.clearTimeout(timer);
  }, [activePopover, clearHideTimer]);

  // Global keyboard shortcuts: Ctrl+Shift+X toggles bar; Escape closes active popover; Tab traps inside popover.
  useEffect(() => {
    function handleKeyDown(event: KeyboardEvent) {
      if (event.ctrlKey && event.shiftKey && event.key.toLowerCase() === "x") {
        event.preventDefault();
        event.stopPropagation();
        clearHideTimer();
        if (revealedRef.current) {
          setActivePopover(null);
          const active = document.activeElement;
          if (
            active instanceof HTMLElement &&
            dockRef.current?.contains(active) &&
            active !== notchRef.current
          ) {
            suppressNotchFocusRef.current = true;
            notchRef.current?.focus();
            window.setTimeout(() => {
              suppressNotchFocusRef.current = false;
            }, 0);
          }
          setRevealed(false);
        } else {
          setRevealed(true);
        }
        return;
      }

      if (activePopoverRef.current !== null) {
        if (event.key === "Escape") {
          event.preventDefault();
          event.stopPropagation();
          closePopover(true);
          return;
        }
        trapTabFocus(event, popoverRef.current);
      }
    }

    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [clearHideTimer, closePopover]);

  // Close popover on outside pointer down.
  useEffect(() => {
    if (!activePopover) return;
    function handlePointerDown(event: MouseEvent) {
      const target = event.target as Node | null;
      if (target && dockRef.current && !dockRef.current.contains(target)) {
        closePopover(false);
      }
    }
    window.addEventListener("mousedown", handlePointerDown);
    return () => window.removeEventListener("mousedown", handlePointerDown);
  }, [activePopover, closePopover]);

  // Poll shell job while active in Tools popover.
  const isShellJobActive =
    shellJob !== null &&
    (shellJob.status === "pending" || shellJob.status === "running");

  useEffect(() => {
    if (!isShellJobActive || !shellJob) return;
    const jobId = shellJob.id;
    const timer = window.setInterval(() => {
      void api
        .listDeviceShellJobs(deviceId)
        .then((jobs) => {
          const updated = jobs.find((item) => item.id === jobId);
          if (updated) {
            setShellJob(updated);
          }
        })
        .catch(() => {
          // Keep last displayed shell status until next poll.
        });
    }, 2000);
    return () => window.clearInterval(timer);
  }, [deviceId, isShellJobActive, shellJob]);

  function handleTogglePopover(key: Exclude<PopoverKey, null>) {
    revealBar();
    setActivePopover((prev) => (prev === key ? null : key));
  }

  function handleTogglePin() {
    setPinned((prev) => {
      const next = !prev;
      if (next) {
        clearHideTimer();
        setRevealed(true);
      }
      return next;
    });
  }

  function handleCyclePosition() {
    revealBar();
    setPosition((prev) => POSITION_CYCLE[prev]);
  }

  async function handleRunQuickShell(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmed = shellCmd.trim();
    if (!trimmed) {
      setShellError("Masukkan command PowerShell terlebih dahulu.");
      return;
    }
    setShellRunning(true);
    setShellError(null);
    try {
      const job = await api.runDeviceShell(deviceId, {
        shell: "powershell",
        command: trimmed,
        timeout_secs: 60,
      });
      setShellJob(job);
      setShellCmd("");
    } catch (err) {
      setShellError(
        err instanceof Error
          ? err.message
          : "Gagal menjalankan command PowerShell."
      );
    } finally {
      setShellRunning(false);
    }
  }

  const telemetryParts = [connectionLabel];
  if (fps !== null) telemetryParts.push(`${fps} FPS`);
  if (resolution) telemetryParts.push(resolution);

  const monitorChoices: MonitorInfo[] =
    monitors.length > 0
      ? monitors
      : [{ id: selectedMonitorId, left: 0, top: 0, width: 0, height: 0 }];

  const isLiveView = mode === "live_view";
  const nextPosition = POSITION_CYCLE[position];

  return (
    <>
      <div
        aria-hidden="true"
        className="fixed top-0 left-0 right-0 h-2 z-30"
        onMouseEnter={revealBar}
      />

      <div
        ref={dockRef}
        data-theme="navy"
        data-testid="floating-remote-dock"
        data-position={position}
        data-revealed={revealed ? "true" : "false"}
        data-floating-bar="true"
        className="floating-remote-dock"
        onMouseEnter={revealBar}
        onMouseLeave={() => scheduleHide()}
        onFocusCapture={(event) => {
          if (controlsRef.current?.contains(event.target as Node | null)) {
            clearHideTimer();
          }
        }}
        onBlurCapture={(event) => {
          const next = event.relatedTarget as Node | null;
          if (!next || !event.currentTarget.contains(next)) {
            scheduleHide(next);
          }
        }}
      >
        <div
          ref={controlsRef}
          data-testid="floating-remote-controls"
          inert={!revealed}
          aria-hidden={!revealed}
          className="floating-remote-capsule"
        >
          <button
            type="button"
            className="floating-remote-btn"
            style={{ padding: "4px 5px" }}
            aria-label={`Geser posisi Floating Bar (sekarang ${POSITION_LABELS[position]}, pindah ke ${POSITION_LABELS[nextPosition]})`}
            title={`Posisi: ${POSITION_LABELS[position]}`}
            onClick={handleCyclePosition}
          >
            <DotsSixVertical size={14} weight="regular" aria-hidden="true" />
          </button>

          <span className="floating-remote-divider" aria-hidden="true" />

          <div className="flex items-center gap-2 px-1 shrink-0">
            <span
              aria-hidden="true"
              style={{
                width: 8,
                height: 8,
                borderRadius: "9999px",
                backgroundColor: isLiveView
                  ? "var(--color-live-blue)"
                  : "var(--color-success)",
                flexShrink: 0,
              }}
            />
            <span
              className="fs-2 font-mono-tabular font-semibold"
              style={{ color: "var(--color-on-primary)" }}
            >
              {hostname}
            </span>
            <span
              className="fs-2 font-mono-tabular"
              style={{ color: "var(--color-navy-muted)" }}
            >
              {telemetryParts.join(" · ")}
            </span>
          </div>

          <span className="floating-remote-divider" aria-hidden="true" />

          <div
            role="group"
            aria-label="Mode sesi remote"
            className="floating-remote-segmented shrink-0"
          >
            <button
              type="button"
              className="floating-remote-segment"
              aria-pressed={isLiveView}
              onClick={() => onModeChange("live_view")}
            >
              <Eye size={14} weight="regular" aria-hidden="true" />
              <span>Live View</span>
            </button>
            <button
              type="button"
              className="floating-remote-segment"
              aria-pressed={!isLiveView}
              onClick={() => onModeChange("remote_control")}
            >
              <MonitorPlay size={14} weight="regular" aria-hidden="true" />
              <span>Remote</span>
            </button>
          </div>

          <span className="floating-remote-divider" aria-hidden="true" />

          <button
            ref={(el) => {
              triggerRefs.current.monitor = el;
            }}
            type="button"
            className="floating-remote-btn"
            aria-expanded={activePopover === "monitor"}
            aria-haspopup="dialog"
            onClick={() => handleTogglePopover("monitor")}
          >
            <Monitor size={14} weight="regular" aria-hidden="true" />
            <span>Monitor</span>
          </button>

          <button
            ref={(el) => {
              triggerRefs.current.special_keys = el;
            }}
            type="button"
            className="floating-remote-btn"
            aria-expanded={activePopover === "special_keys"}
            aria-haspopup="dialog"
            onClick={() => handleTogglePopover("special_keys")}
          >
            <Command size={14} weight="regular" aria-hidden="true" />
            <span>Special Keys</span>
          </button>

          <button
            ref={(el) => {
              triggerRefs.current.quality = el;
            }}
            type="button"
            className="floating-remote-btn"
            aria-expanded={activePopover === "quality"}
            aria-haspopup="dialog"
            onClick={() => handleTogglePopover("quality")}
          >
            <SlidersHorizontal size={14} weight="regular" aria-hidden="true" />
            <span>Quality</span>
          </button>

          <button
            ref={(el) => {
              triggerRefs.current.tools = el;
            }}
            type="button"
            className="floating-remote-btn"
            aria-expanded={activePopover === "tools"}
            aria-haspopup="dialog"
            onClick={() => handleTogglePopover("tools")}
          >
            <Wrench size={14} weight="regular" aria-hidden="true" />
            <span>Tools</span>
          </button>

          <span className="floating-remote-divider" aria-hidden="true" />

          <button
            type="button"
            className="floating-remote-btn"
            aria-pressed={pinned}
            onClick={handleTogglePin}
            title={
              pinned
                ? "Lepas pin agar auto-hide aktif"
                : "Pin agar Floating Bar tetap terlihat"
            }
          >
            {pinned ? (
              <PushPin size={14} weight="regular" aria-hidden="true" />
            ) : (
              <PushPinSlash size={14} weight="regular" aria-hidden="true" />
            )}
            <span>{pinned ? "Pinned" : "Auto-Hide"}</span>
          </button>

          <button
            type="button"
            className="floating-remote-btn floating-remote-btn-disconnect"
            onClick={onDisconnect}
          >
            <PhoneDisconnect size={14} weight="regular" aria-hidden="true" />
            <span>Disconnect</span>
          </button>
        </div>

        <button
          ref={notchRef}
          type="button"
          className="floating-remote-notch"
          aria-expanded={revealed}
          aria-label={
            revealed
              ? "Sembunyikan Floating Bar (Ctrl+Shift+X)"
              : "Tampilkan Floating Bar (Ctrl+Shift+X)"
          }
          title="Ctrl+Shift+X"
          onFocus={() => {
            if (!suppressNotchFocusRef.current) {
              revealBar();
            }
          }}
          onClick={() => {
            clearHideTimer();
            setRevealed((prev) => {
              if (prev) {
                setActivePopover(null);
                return false;
              }
              return true;
            });
          }}
        >
          <span className="floating-remote-notch-strip" aria-hidden="true" />
        </button>

        {activePopover && revealed && (
          <div
            ref={popoverRef}
            role="dialog"
            data-theme="light"
            data-align={position}
            data-floating-bar-popover="true"
            aria-label={
              activePopover === "monitor"
                ? "Pilih Monitor"
                : activePopover === "special_keys"
                  ? "Special Keys"
                  : activePopover === "quality"
                    ? "Preset Quality"
                    : "Tools Sesi Remote"
            }
            className="floating-remote-popover"
          >
            {activePopover === "monitor" && (
              <div className="flex flex-col gap-2">
                <div
                  className="fs-2 font-semibold"
                  style={{ color: "var(--color-foreground)" }}
                >
                  Pilih Monitor
                </div>
                {monitors.length === 0 && (
                  <p
                    className="fs-1 m-0"
                    style={{ color: "var(--color-muted-foreground)" }}
                  >
                    Daftar monitor dari agen belum diterima. Menampilkan layar utama default.
                  </p>
                )}
                <div className="flex flex-col gap-1">
                  {monitorChoices.map((mon) => {
                    const active = mon.id === selectedMonitorId;
                    const dims =
                      mon.width > 0 && mon.height > 0
                        ? `${mon.width}x${mon.height}`
                        : "Default";
                    return (
                      <button
                        key={mon.id}
                        type="button"
                        aria-pressed={active}
                        className="btn btn-sm justify-between w-full"
                        style={{
                          backgroundColor: active
                            ? "var(--color-primary-soft)"
                            : "var(--color-surface)",
                          color: active
                            ? "var(--color-primary-soft-text)"
                            : "var(--color-foreground)",
                          borderColor: active
                            ? "var(--color-primary-soft-border)"
                            : "var(--color-border)",
                        }}
                        onClick={() => {
                          onSelectMonitor(mon.id);
                          closePopover(true);
                        }}
                      >
                        <span className="font-mono-tabular">
                          Monitor {mon.id + 1} · {dims}
                        </span>
                        {active && (
                          <Check size={14} weight="regular" aria-hidden="true" />
                        )}
                      </button>
                    );
                  })}
                </div>
              </div>
            )}

            {activePopover === "special_keys" && (
              <div className="flex flex-col gap-2">
                <div
                  className="fs-2 font-semibold"
                  style={{ color: "var(--color-foreground)" }}
                >
                  Special Keys
                </div>
                {isLiveView && (
                  <p
                    className="fs-1 m-0 p-2 rounded-md"
                    style={{
                      backgroundColor: "var(--color-warning-bg)",
                      color: "var(--color-warning-text)",
                    }}
                  >
                    Aktifkan mode Remote untuk mengirim tombol khusus.
                  </p>
                )}
                <div className="flex flex-col gap-1">
                  {SPECIAL_KEYS.map((item) => (
                    <button
                      key={item.key}
                      type="button"
                      disabled={isLiveView}
                      className="btn btn-secondary btn-sm justify-between w-full"
                      onClick={() => {
                        onSpecialKey(item.key);
                        closePopover(true);
                      }}
                    >
                      <span className="font-mono-tabular">{item.label}</span>
                      <span
                        className="fs-1"
                        style={{ color: "var(--color-muted-foreground)" }}
                      >
                        {item.hint}
                      </span>
                    </button>
                  ))}
                </div>
              </div>
            )}

            {activePopover === "quality" && (
              <div className="flex flex-col gap-2">
                <div
                  className="fs-2 font-semibold"
                  style={{ color: "var(--color-foreground)" }}
                >
                  Quality Preset
                </div>
                <div className="flex flex-col gap-1.5">
                  {QUALITY_PRESETS.map((preset) => {
                    const active = quality === preset.value;
                    return (
                      <button
                        key={preset.value}
                        type="button"
                        aria-pressed={active}
                        className="p-2.5 rounded-md text-left flex flex-col gap-0.5 w-full"
                        style={{
                          backgroundColor: active
                            ? "var(--color-primary-soft)"
                            : "var(--color-surface)",
                          border: active
                            ? "1px solid var(--color-primary-soft-border)"
                            : "1px solid var(--color-border)",
                        }}
                        onClick={() => {
                          onSelectQuality(preset.value);
                          closePopover(true);
                        }}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span
                            className="fs-2 font-semibold"
                            style={{
                              color: active
                                ? "var(--color-primary-soft-text)"
                                : "var(--color-foreground)",
                            }}
                          >
                            {preset.label}
                          </span>
                          {active && (
                            <Check
                              size={14}
                              weight="regular"
                              aria-hidden="true"
                              style={{ color: "var(--color-primary-soft-text)" }}
                            />
                          )}
                        </div>
                        <span
                          className="fs-1"
                          style={{ color: "var(--color-muted-foreground)" }}
                        >
                          {preset.description}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>
            )}

            {activePopover === "tools" && (
              <div className="flex flex-col gap-3">
                <div
                  className="fs-2 font-semibold"
                  style={{ color: "var(--color-foreground)" }}
                >
                  Tools Sesi Remote
                </div>

                <form
                  onSubmit={(e) => void handleRunQuickShell(e)}
                  className="flex flex-col gap-2"
                >
                  <label
                    htmlFor="floating-quick-ps"
                    className="fs-2 font-medium inline-flex items-center gap-1.5"
                    style={{ color: "var(--color-foreground)" }}
                  >
                    <TerminalWindow
                      size={14}
                      weight="regular"
                      aria-hidden="true"
                    />
                    <span>Quick PowerShell</span>
                  </label>
                  <div className="flex items-center gap-1.5">
                    <input
                      id="floating-quick-ps"
                      type="text"
                      className="input-field font-mono-tabular fs-2"
                      style={{ minHeight: 34, padding: "6px 10px" }}
                      placeholder="Contoh: hostname"
                      value={shellCmd}
                      onChange={(e) => setShellCmd(e.target.value)}
                      disabled={shellRunning}
                    />
                    <button
                      type="submit"
                      className="btn btn-primary btn-sm shrink-0"
                      disabled={shellRunning}
                    >
                      <Play size={14} weight="regular" aria-hidden="true" />
                      <span>{shellRunning ? "Mengirim..." : "Jalankan"}</span>
                    </button>
                  </div>
                  {shellError && (
                    <div
                      role="alert"
                      className="fs-1 p-2 rounded-md"
                      style={{
                        backgroundColor: "var(--color-destructive-bg)",
                        color: "var(--color-destructive-text)",
                      }}
                    >
                      {shellError}
                    </div>
                  )}
                  {shellJob && (
                    <div className="flex flex-col gap-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="badge badge-neutral">
                          {shellJob.status}
                        </span>
                        <span
                          className="fs-1 font-mono-tabular"
                          style={{ color: "var(--color-muted-foreground)" }}
                        >
                          Exit: {shellJob.exit_code ?? "-"}
                        </span>
                      </div>
                      <pre
                        className="m-0 p-2 rounded-md fs-1 font-mono-tabular whitespace-pre-wrap break-all max-h-36 overflow-y-auto"
                        style={{
                          backgroundColor: "var(--color-navy-inset)",
                          color: "var(--color-navy-text)",
                        }}
                      >
                        {`$ ${shellJob.command}`}
                        {shellJob.stdout ? `\n${shellJob.stdout}` : ""}
                        {shellJob.stderr ? `\n[STDERR]\n${shellJob.stderr}` : ""}
                      </pre>
                    </div>
                  )}
                </form>

                <div
                  className="pt-2 flex flex-col gap-1"
                  style={{ borderTop: "1px solid var(--color-border)" }}
                >
                  <button
                    type="button"
                    disabled
                    aria-disabled="true"
                    className="btn btn-secondary btn-sm justify-between w-full"
                  >
                    <span className="inline-flex items-center gap-1.5">
                      <FolderSimple
                        size={14}
                        weight="regular"
                        aria-hidden="true"
                      />
                      <span>File Transfer</span>
                    </span>
                    <span className="badge badge-neutral">Fase 2</span>
                  </button>
                  <span
                    className="fs-1"
                    style={{ color: "var(--color-muted-foreground)" }}
                  >
                    Transfer file dua arah dijadwalkan pada Fase 2.
                  </span>
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </>
  );
}
