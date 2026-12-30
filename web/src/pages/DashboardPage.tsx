import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import {
  Plus,
  ArrowClockwise,
  MonitorPlay,
  Eye,
  ArrowRight,
} from "@phosphor-icons/react";
import { api, type AuditLog, type Device, type VpsHealth } from "../api/client";
import { DataState } from "../components/DataState";
import { StatusDot } from "../components/StatusDot";
import { formatLastSeen, formatTimestamp, formatUptime } from "../lib/format";

function prioritizeDevices(devices: Device[]): Device[] {
  const rank = (d: Device) => {
    if (d.revoked) return 0;
    if (d.status === "offline") return 1;
    if (d.status === "idle") return 2;
    if (d.status === "locked") return 3;
    return 4;
  };
  return [...devices].sort((a, b) => rank(a) - rank(b));
}

export function DashboardPage() {
  const navigate = useNavigate();

  const [devices, setDevices] = useState<Device[]>([]);
  const [devicesState, setDevicesState] = useState<"loading" | "ready" | "error">("loading");
  const [devicesError, setDevicesError] = useState<string | null>(null);

  const [logs, setLogs] = useState<AuditLog[]>([]);
  const [logsState, setLogsState] = useState<"loading" | "ready" | "error">("loading");
  const [logsError, setLogsError] = useState<string | null>(null);

  const [health, setHealth] = useState<VpsHealth | null>(null);
  const [healthState, setHealthState] = useState<"loading" | "ready" | "error">("loading");

  const loadAll = useCallback(async () => {
    setDevicesState("loading");
    setLogsState("loading");
    setHealthState("loading");
    setDevicesError(null);
    setLogsError(null);

    const [devRes, logRes, healthRes] = await Promise.allSettled([
      api.listDevices(),
      api.listAuditLogs(),
      api.getVpsHealth(),
    ]);

    if (devRes.status === "fulfilled") {
      setDevices(Array.isArray(devRes.value) ? devRes.value : []);
      setDevicesState("ready");
    } else {
      setDevicesError(
        devRes.reason instanceof Error
          ? devRes.reason.message
          : "Gagal memuat daftar perangkat."
      );
      setDevicesState("error");
    }

    if (logRes.status === "fulfilled") {
      setLogs(Array.isArray(logRes.value) ? logRes.value.slice(0, 8) : []);
      setLogsState("ready");
    } else {
      setLogsError(
        logRes.reason instanceof Error
          ? logRes.reason.message
          : "Gagal memuat audit log terbaru."
      );
      setLogsState("error");
    }

    if (healthRes.status === "fulfilled") {
      setHealth(healthRes.value);
      setHealthState("ready");
    } else {
      setHealth(null);
      setHealthState("error");
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const onlineCount = devices.filter(
    (d) => !d.revoked && (d.status === "online" || d.status === "live_view")
  ).length;
  const offlineOrLockedCount = devices.filter(
    (d) => d.revoked || d.status === "offline" || d.status === "locked"
  ).length;
  const totalCount = devices.length;
  const triageList = prioritizeDevices(devices).slice(0, 8);

  return (
    <div className="flex flex-col gap-6 max-w-7xl w-full">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h1 className="fs-5 font-bold">Dashboard</h1>
          <p
            className="fs-3 m-0"
            style={{ color: "var(--color-muted-foreground)" }}
          >
            Ringkasan triage harian armada Windows dan log aktivitas terbaru.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => void loadAll()}
          >
            <ArrowClockwise size={16} weight="regular" aria-hidden="true" />
            <span>Refresh Data</span>
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => navigate("/devices?enroll=1")}
          >
            <Plus size={16} weight="regular" aria-hidden="true" />
            <span>Tambah Device</span>
          </button>
        </div>
      </div>

      <section
        aria-label="Ringkasan kesehatan armada"
        className="card-flat grid grid-cols-2 lg:grid-cols-4 gap-px overflow-hidden"
        style={{ backgroundColor: "var(--color-border)" }}
      >
        <div
          className="p-4 flex flex-col gap-1"
          style={{ backgroundColor: "var(--color-surface)" }}
        >
          <span
            className="fs-1 font-medium uppercase"
            style={{ color: "var(--color-muted-foreground)" }}
          >
            Online / Live
          </span>
          <span
            className="fs-6 font-mono-tabular font-semibold"
            style={{ color: "var(--color-foreground)" }}
          >
            {devicesState === "ready" ? onlineCount : "-"}
          </span>
        </div>

        <div
          className="p-4 flex flex-col gap-1"
          style={{ backgroundColor: "var(--color-surface)" }}
        >
          <span
            className="fs-1 font-medium uppercase"
            style={{ color: "var(--color-muted-foreground)" }}
          >
            Offline / Locked / Revoked
          </span>
          <span
            className="fs-6 font-mono-tabular font-semibold"
            style={{ color: "var(--color-foreground)" }}
          >
            {devicesState === "ready" ? offlineOrLockedCount : "-"}
          </span>
        </div>

        <div
          className="p-4 flex flex-col gap-1"
          style={{ backgroundColor: "var(--color-surface)" }}
        >
          <span
            className="fs-1 font-medium uppercase"
            style={{ color: "var(--color-muted-foreground)" }}
          >
            Total Terdaftar
          </span>
          <span
            className="fs-6 font-mono-tabular font-semibold"
            style={{ color: "var(--color-foreground)" }}
          >
            {devicesState === "ready" ? totalCount : "-"}
          </span>
        </div>

        <div
          className="p-4 flex flex-col gap-1"
          style={{ backgroundColor: "var(--color-surface)" }}
        >
          <span
            className="fs-1 font-medium uppercase"
            style={{ color: "var(--color-muted-foreground)" }}
          >
            RAM VPS Terpakai
          </span>
          <span
            className="fs-6 font-mono-tabular font-semibold"
            style={{ color: "var(--color-foreground)" }}
          >
            {healthState === "ready" &&
            typeof health?.ram_used_mb === "number"
              ? `${health.ram_used_mb} MB`
              : "-"}
          </span>
        </div>
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <section className="card-flat lg:col-span-7 overflow-hidden">
          <div
            className="flex items-center justify-between gap-3 px-5 py-4"
            style={{ borderBottom: "1px solid var(--color-border)" }}
          >
            <h2 className="fs-4 font-semibold">
              Perangkat Butuh Perhatian &amp; Akses Cepat
            </h2>
            <Link
              to="/devices"
              className="fs-2 font-medium inline-flex items-center gap-1 no-underline"
              style={{ color: "var(--color-primary)" }}
            >
              <span>Buka Devices</span>
              <ArrowRight size={14} weight="regular" aria-hidden="true" />
            </Link>
          </div>

          {devicesState === "loading" && (
            <DataState
              variant="loading"
              title="Memuat status perangkat..."
              rows={4}
            />
          )}

          {devicesState === "error" && (
            <DataState
              variant="error"
              title="Gagal memuat status perangkat."
              description={devicesError ?? "Periksa koneksi ke server Xentinel."}
              actionLabel="Coba Lagi"
              onAction={() => void loadAll()}
            />
          )}

          {devicesState === "ready" && devices.length === 0 && (
            <DataState
              variant="empty"
              title="Belum ada laptop terdaftar."
              description="Unduh installer Windows dan jalankan dengan akun Administrator menggunakan Enrollment Token perusahaan."
              actionLabel="Buat Enrollment Token"
              onAction={() => navigate("/devices?enroll=1")}
            />
          )}

          {devicesState === "ready" && devices.length > 0 && (
            <div className="overflow-x-auto">
              <table className="table-xentinel">
                <thead>
                  <tr>
                    <th>Hostname &amp; User</th>
                    <th>Status</th>
                    <th>Agent</th>
                    <th>Aksi</th>
                  </tr>
                </thead>
                <tbody>
                  {triageList.map((device) => (
                    <tr key={device.id}>
                      <td>
                        <div className="flex flex-col">
                          <Link
                            to={`/devices/${encodeURIComponent(device.id)}`}
                            className="font-mono-tabular font-medium no-underline"
                            style={{ color: "var(--color-foreground)" }}
                          >
                            {device.hostname}
                          </Link>
                          <span
                            className="fs-1"
                            style={{ color: "var(--color-muted-foreground)" }}
                          >
                            {device.last_user ?? "User belum tercatat"}
                          </span>
                        </div>
                      </td>
                      <td>
                        <div className="flex flex-col gap-1 items-start">
                          <StatusDot
                            status={device.status}
                            idleMinutes={device.idle_minutes}
                            revoked={device.revoked}
                          />
                          <span
                            className="fs-1 font-mono-tabular"
                            style={{ color: "var(--color-muted-foreground)" }}
                          >
                            {formatLastSeen(device.last_seen)}
                          </span>
                        </div>
                      </td>
                      <td className="font-mono-tabular">
                        {device.agent_version ?? "-"}
                      </td>
                      <td>
                        <div className="flex items-center gap-1.5">
                          <Link
                            to={`/remote/${encodeURIComponent(device.id)}?mode=control`}
                            className="btn btn-primary btn-sm no-underline"
                            aria-label={`Remote Sekarang ke ${device.hostname}`}
                          >
                            <MonitorPlay
                              size={14}
                              weight="regular"
                              aria-hidden="true"
                            />
                            <span>Remote</span>
                          </Link>
                          <Link
                            to={`/remote/${encodeURIComponent(device.id)}?mode=live`}
                            className="btn btn-secondary btn-sm no-underline"
                            aria-label={`Buka Live View ${device.hostname}`}
                          >
                            <Eye
                              size={14}
                              weight="regular"
                              aria-hidden="true"
                            />
                            <span>Live</span>
                          </Link>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <div className="lg:col-span-5 flex flex-col gap-6">
          <section className="card-flat overflow-hidden">
            <div
              className="flex items-center justify-between gap-3 px-5 py-4"
              style={{ borderBottom: "1px solid var(--color-border)" }}
            >
              <h2 className="fs-4 font-semibold">Audit Log Terbaru</h2>
              <Link
                to="/audit"
                className="fs-2 font-medium inline-flex items-center gap-1 no-underline"
                style={{ color: "var(--color-primary)" }}
              >
                <span>Lihat Semua</span>
                <ArrowRight size={14} weight="regular" aria-hidden="true" />
              </Link>
            </div>

            {logsState === "loading" && (
              <DataState
                variant="loading"
                title="Memuat audit log terbaru..."
                rows={3}
                compact
              />
            )}

            {logsState === "error" && (
              <DataState
                variant="error"
                title="Gagal memuat audit log."
                description={logsError ?? "Periksa koneksi ke server Xentinel."}
                actionLabel="Coba Lagi"
                onAction={() => void loadAll()}
                compact
              />
            )}

            {logsState === "ready" && logs.length === 0 && (
              <DataState
                variant="empty"
                title="Belum ada catatan audit log."
                description="Aktivitas login admin, enrollment, revoke, dan remote shell akan tercatat otomatis di sini."
                compact
              />
            )}

            {logsState === "ready" && logs.length > 0 && (
              <ul className="list-none m-0 p-0">
                {logs.map((entry) => (
                  <li
                    key={entry.id}
                    className="px-5 py-3 flex flex-col gap-1"
                    style={{ borderBottom: "1px solid var(--color-border)" }}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="badge badge-neutral">{entry.action}</span>
                      <span
                        className="fs-1 font-mono-tabular"
                        style={{ color: "var(--color-muted-foreground)" }}
                      >
                        {formatTimestamp(entry.timestamp)}
                      </span>
                    </div>
                    <div className="fs-2" style={{ color: "var(--color-foreground)" }}>
                      {entry.target_label ?? entry.target_id ?? "-"}
                    </div>
                    <div
                      className="fs-1"
                      style={{ color: "var(--color-muted-foreground)" }}
                    >
                      Oleh {entry.actor_email ?? "system"}
                      {entry.detail ? `: ${entry.detail}` : ""}
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </section>

          <section className="card-flat p-5 flex flex-col gap-3">
            <h2 className="fs-4 font-semibold">Status VPS &amp; Auto-Update</h2>
            {healthState === "loading" && (
              <p
                className="fs-2 m-0"
                style={{ color: "var(--color-muted-foreground)" }}
              >
                Memuat metrik server VPS...
              </p>
            )}
            {healthState === "error" && (
              <p
                className="fs-2 m-0"
                style={{ color: "var(--color-muted-foreground)" }}
              >
                Endpoint kesehatan VPS tidak merespons. Coba tekan Refresh Data.
              </p>
            )}
            {healthState === "ready" && health && (
              <dl className="grid grid-cols-2 gap-3 m-0 fs-2">
                <div>
                  <dt style={{ color: "var(--color-muted-foreground)" }}>
                    RAM VPS
                  </dt>
                  <dd className="m-0 font-mono-tabular font-medium">
                    {typeof health.ram_used_mb === "number" &&
                    typeof health.ram_total_mb === "number"
                      ? `${health.ram_used_mb} / ${health.ram_total_mb} MB`
                      : "-"}
                  </dd>
                </div>
                <div>
                  <dt style={{ color: "var(--color-muted-foreground)" }}>
                    Disk VPS
                  </dt>
                  <dd className="m-0 font-mono-tabular font-medium">
                    {typeof health.disk_used_gb === "number" &&
                    typeof health.disk_total_gb === "number"
                      ? `${health.disk_used_gb} / ${health.disk_total_gb} GB`
                      : "-"}
                  </dd>
                </div>
                <div>
                  <dt style={{ color: "var(--color-muted-foreground)" }}>
                    Server Version
                  </dt>
                  <dd className="m-0 font-mono-tabular font-medium">
                    {health.server_version ?? "-"}
                  </dd>
                </div>
                <div>
                  <dt style={{ color: "var(--color-muted-foreground)" }}>
                    Uptime Server
                  </dt>
                  <dd className="m-0 font-mono-tabular font-medium">
                    {formatUptime(health.uptime_seconds)}
                  </dd>
                </div>
              </dl>
            )}
            <div
              className="pt-3 flex items-center justify-between gap-2"
              style={{ borderTop: "1px solid var(--color-border)" }}
            >
              <span
                className="fs-2"
                style={{ color: "var(--color-muted-foreground)" }}
              >
                Kelola rilis bertanda tangan dan rollout Canary.
              </span>
              <Link
                to="/releases"
                className="btn btn-secondary btn-sm no-underline"
              >
                Buka Auto-Update
              </Link>
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
