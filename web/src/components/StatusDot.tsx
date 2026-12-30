import type { DeviceStatus } from "../api/client";

interface StatusDotProps {
  status: DeviceStatus;
  idleMinutes?: number | null;
  revoked?: boolean;
}

const STATUS_META: Record<
  DeviceStatus | "revoked",
  { label: string; colorVar: string; badgeClass: string }
> = {
  online: {
    label: "Online",
    colorVar: "var(--color-success)",
    badgeClass: "badge-success",
  },
  idle: {
    label: "Idle",
    colorVar: "var(--color-warning)",
    badgeClass: "badge-warning",
  },
  locked: {
    label: "Locked",
    colorVar: "var(--color-status-muted)",
    badgeClass: "badge-neutral",
  },
  offline: {
    label: "Offline",
    colorVar: "var(--color-status-muted)",
    badgeClass: "badge-neutral",
  },
  live_view: {
    label: "Live View",
    colorVar: "var(--color-live-blue)",
    badgeClass: "badge-primary",
  },
  revoked: {
    label: "Revoked",
    colorVar: "var(--color-destructive)",
    badgeClass: "badge-destructive",
  },
};

export function StatusDot({ status, idleMinutes, revoked }: StatusDotProps) {
  const key = revoked ? "revoked" : status;
  const meta = STATUS_META[key] ?? STATUS_META.offline;
  const label =
    !revoked && status === "idle" && typeof idleMinutes === "number"
      ? `Idle (${idleMinutes}m)`
      : meta.label;

  return (
    <span className={`badge ${meta.badgeClass}`}>
      <span
        aria-hidden="true"
        style={{
          width: 8,
          height: 8,
          borderRadius: "9999px",
          backgroundColor: meta.colorVar,
          display: "inline-block",
          flexShrink: 0,
        }}
      />
      <span>{label}</span>
    </span>
  );
}
