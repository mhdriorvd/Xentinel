export function formatTimestamp(value?: string | null): string {
  if (!value) return "-";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return new Intl.DateTimeFormat("id-ID", {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  }).format(date);
}

export function formatLastSeen(value?: string | null): string {
  if (!value) return "Belum ada sinyal";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  const diffSec = Math.max(0, Math.floor((Date.now() - date.getTime()) / 1000));
  if (diffSec < 60) return `${diffSec}d lalu`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m lalu`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}j lalu`;
  const diffDay = Math.floor(diffHr / 24);
  return `${diffDay}h lalu`;
}

export function formatUptime(seconds?: number | null): string {
  if (seconds === null || seconds === undefined || seconds < 0) return "-";
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  if (days > 0) return `${days}h ${hours}j`;
  if (hours > 0) return `${hours}j ${minutes}m`;
  return `${minutes}m`;
}

export function formatRamMb(ramMb?: number | null): string {
  if (ramMb === null || ramMb === undefined) return "-";
  if (ramMb >= 1024) {
    return `${(ramMb / 1024).toFixed(1)} GB`;
  }
  return `${Math.round(ramMb)} MB`;
}

export function isExpired(iso?: string | null): boolean {
  if (!iso) return false;
  const ts = new Date(iso).getTime();
  return !Number.isNaN(ts) && ts < Date.now();
}
