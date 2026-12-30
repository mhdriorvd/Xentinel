import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { Link, useParams } from "react-router-dom";
import {
  ArrowLeft,
  MonitorPlay,
  Eye,
  Prohibit,
  TerminalWindow,
  ArrowClockwise,
  Play,
  ShieldWarning,
} from "@phosphor-icons/react";
import { api, type Device, type DeviceGroup, type ShellJob } from "../api/client";
import { DataState } from "../components/DataState";
import { Modal } from "../components/Modal";
import { StatusDot } from "../components/StatusDot";
import { useAuth } from "../context/AuthContext";
import {
  formatLastSeen,
  formatRamMb,
  formatTimestamp,
  formatUptime,
} from "../lib/format";

function shellStatusBadge(status: ShellJob["status"]): string {
  if (status === "completed") return "badge-success";
  if (status === "failed" || status === "timeout") return "badge-destructive";
  return "badge-primary";
}

export function DeviceDetailPage() {
  const { user } = useAuth();
  const isAuditor = user?.role === "Auditor";
  const { id } = useParams<{ id: string }>();

  const [device, setDevice] = useState<Device | null>(null);
  const [deviceGroups, setDeviceGroups] = useState<DeviceGroup[]>([]);
  const [selectedGroupId, setSelectedGroupId] = useState("");
  const [savingGroup, setSavingGroup] = useState(false);
  const [groupFeedback, setGroupFeedback] = useState<{
    kind: "success" | "error";
    text: string;
  } | null>(null);
  const [deviceState, setDeviceState] = useState<"loading" | "ready" | "error">("loading");
  const [deviceError, setDeviceError] = useState<string | null>(null);

  const [jobs, setJobs] = useState<ShellJob[]>([]);
  const [jobsState, setJobsState] = useState<"loading" | "ready" | "error">("loading");
  const [jobsError, setJobsError] = useState<string | null>(null);
  const [jobsPollError, setJobsPollError] = useState<string | null>(null);

  const deviceReqRef = useRef(0);
  const jobsReqRef = useRef(0);

  const [shellType, setShellType] = useState<"powershell" | "cmd">("powershell");
  const [command, setCommand] = useState("");
  const [timeoutSecs, setTimeoutSecs] = useState("60");
  const [runningShell, setRunningShell] = useState(false);
  const [shellError, setShellError] = useState<string | null>(null);

  const [revokeOpen, setRevokeOpen] = useState(false);
  const [revokeReason, setRevokeReason] = useState("");
  const [revoking, setRevoking] = useState(false);
  const [revokeError, setRevokeError] = useState<string | null>(null);

  const loadGroups = useCallback(async () => {
    try {
      const data = await api.listGroups();
      setDeviceGroups(
        Array.isArray(data)
          ? data.filter(
              (g): g is DeviceGroup =>
                Boolean(g && typeof g.id === "string" && typeof g.name === "string")
            )
          : []
      );
    } catch {
      // Non-fatal; device metadata still displays current group_name.
    }
  }, []);

  const loadDevice = useCallback(async () => {
    if (!id) return;
    const reqId = ++deviceReqRef.current;
    setDeviceState("loading");
    setDeviceError(null);
    try {
      const data = await api.getDevice(id);
      if (reqId !== deviceReqRef.current) return;
      setDevice(data);
      setSelectedGroupId(data.group_id ?? "");
      setDeviceState("ready");
    } catch (err) {
      if (reqId !== deviceReqRef.current) return;
      setDeviceError(
        err instanceof Error ? err.message : "Gagal memuat detail perangkat."
      );
      setDeviceState("error");
    }
  }, [id]);

  const loadJobs = useCallback(
    async (silent = false) => {
      if (!id) return;
      const reqId = ++jobsReqRef.current;
      if (!silent) {
        setJobsState("loading");
        setJobsError(null);
        setJobsPollError(null);
      }
      try {
        const data = await api.listDeviceShellJobs(id);
        if (reqId !== jobsReqRef.current) return;
        setJobs(Array.isArray(data) ? data : []);
        setJobsState("ready");
        setJobsPollError(null);
      } catch (err) {
        if (reqId !== jobsReqRef.current) return;
        if (silent) {
          setJobsPollError(
            err instanceof Error
              ? `Gagal memperbarui riwayat shell sementara: ${err.message} Menampilkan hasil terakhir.`
              : "Gagal memperbarui riwayat shell sementara. Menampilkan hasil terakhir."
          );
          return;
        }
        setJobsError(
          err instanceof Error
            ? err.message
            : "Gagal memuat riwayat shell job."
        );
        setJobsState("error");
      }
    },
    [id]
  );

  useEffect(() => {
    deviceReqRef.current += 1;
    jobsReqRef.current += 1;
    setDevice(null);
    setDeviceState("loading");
    setDeviceError(null);
    setJobs([]);
    setJobsState("loading");
    setJobsError(null);
    setJobsPollError(null);
    setCommand("");
    setShellError(null);
    setRevokeOpen(false);
    setRevokeReason("");
    setRevokeError(null);
    setSelectedGroupId("");
    setGroupFeedback(null);
    void loadDevice();
    void loadGroups();
    void loadJobs();
  }, [id, loadDevice, loadGroups, loadJobs]);

  const hasActiveJob = jobs.some(
    (j) => j.status === "pending" || j.status === "running"
  );

  useEffect(() => {
    if (!hasActiveJob) return;
    const timer = window.setInterval(() => {
      void loadJobs(true);
    }, 2000);
    return () => window.clearInterval(timer);
  }, [hasActiveJob, loadJobs]);

  async function handleRunShell(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!id) return;
    const trimmed = command.trim();
    if (!trimmed) {
      setShellError("Masukkan command PowerShell atau CMD terlebih dahulu.");
      return;
    }

    const parsedTimeout = Number.parseInt(timeoutSecs, 10);
    const boundedTimeout = Number.isFinite(parsedTimeout)
      ? Math.min(300, Math.max(10, parsedTimeout))
      : 60;

    setRunningShell(true);
    setShellError(null);
    try {
      const job = await api.runDeviceShell(id, {
        shell: shellType,
        command: trimmed,
        timeout_secs: boundedTimeout,
      });
      setJobs((prev) => [job, ...prev.filter((item) => item.id !== job.id)]);
      setCommand("");
      setJobsState("ready");
    } catch (err) {
      setShellError(
        err instanceof Error
          ? err.message
          : "Gagal mengirim command ke perangkat."
      );
    } finally {
      setRunningShell(false);
    }
  }

  async function handleSaveGroup() {
    if (!id || !device || isAuditor) return;
    setSavingGroup(true);
    setGroupFeedback(null);
    try {
      const updated = await api.updateDeviceGroup(
        id,
        selectedGroupId ? selectedGroupId : null
      );
      setDevice(updated);
      setSelectedGroupId(updated.group_id ?? "");
      setGroupFeedback({
        kind: "success",
        text: updated.group_name
          ? `Grup divisi diperbarui ke ${updated.group_name}.`
          : "Perangkat dipindahkan ke Tanpa Grup.",
      });
    } catch (err) {
      setGroupFeedback({
        kind: "error",
        text:
          err instanceof Error
            ? err.message
            : "Gagal memperbarui grup divisi perangkat.",
      });
    } finally {
      setSavingGroup(false);
    }
  }

  async function handleConfirmRevoke() {
    if (!id) return;
    setRevoking(true);
    setRevokeError(null);
    try {
      await api.revokeDevice(id, revokeReason);
      setRevokeOpen(false);
      setRevokeReason("");
      await loadDevice();
    } catch (err) {
      setRevokeError(
        err instanceof Error ? err.message : "Gagal melakukan revoke perangkat."
      );
    } finally {
      setRevoking(false);
    }
  }

  if (deviceState === "loading") {
    return (
      <div className="max-w-6xl w-full card-flat">
        <DataState
          variant="loading"
          title="Memuat detail dan inventaris perangkat..."
          rows={6}
        />
      </div>
    );
  }

  if (deviceState === "error" || !device) {
    return (
      <div className="max-w-6xl w-full flex flex-col gap-4">
        <Link
          to="/devices"
          className="btn btn-ghost self-start no-underline"
        >
          <ArrowLeft size={16} weight="regular" aria-hidden="true" />
          <span>Kembali ke Devices</span>
        </Link>
        <div className="card-flat">
          <DataState
            variant="error"
            title="Detail perangkat tidak dapat dimuat."
            description={
              deviceError ?? "Perangkat mungkin telah dihapus atau ID tidak valid."
            }
            actionLabel="Coba Lagi"
            onAction={() => void loadDevice()}
          />
        </div>
      </div>
    );
  }

  const isOffline = device.status === "offline";
  const shellDisabled = device.revoked || isOffline || isAuditor || runningShell;

  return (
    <div className="flex flex-col gap-6 max-w-6xl w-full">
      <div className="flex flex-col gap-3">
        <Link
          to="/devices"
          className="fs-2 inline-flex items-center gap-1.5 self-start no-underline"
          style={{ color: "var(--color-muted-foreground)" }}
        >
          <ArrowLeft size={14} weight="regular" aria-hidden="true" />
          <span>Kembali ke Devices</span>
        </Link>

        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex flex-wrap items-center gap-3">
            <h1 className="fs-5 font-bold font-mono-tabular">
              {device.hostname}
            </h1>
            <StatusDot
              status={device.status}
              idleMinutes={device.idle_minutes}
              revoked={device.revoked}
            />
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <Link
              to={`/remote/${encodeURIComponent(device.id)}?mode=control`}
              className="btn btn-primary no-underline"
            >
              <MonitorPlay size={16} weight="regular" aria-hidden="true" />
              <span>Remote Sekarang</span>
            </Link>
            <Link
              to={`/remote/${encodeURIComponent(device.id)}?mode=live`}
              className="btn btn-secondary no-underline"
            >
              <Eye size={16} weight="regular" aria-hidden="true" />
              <span>Buka Live View</span>
            </Link>
            <button
              type="button"
              className="btn btn-destructive"
              disabled={device.revoked || isAuditor}
              title={
                isAuditor
                  ? "Role Auditor hanya memiliki akses baca."
                  : undefined
              }
              onClick={() => {
                setRevokeError(null);
                setRevokeOpen(true);
              }}
            >
              <Prohibit size={16} weight="regular" aria-hidden="true" />
              <span>{device.revoked ? "Device Revoked" : "Revoke Device"}</span>
            </button>
          </div>
        </div>
      </div>

      <section className="card-flat p-5 flex flex-col gap-4">
        <div className="flex items-center justify-between gap-3">
          <h2 className="fs-4 font-semibold">Inventaris Hardware &amp; OS</h2>
          <span
            className="fs-1 font-mono-tabular"
            style={{ color: "var(--color-muted-foreground)" }}
          >
            Last seen: {formatLastSeen(device.last_seen)}
          </span>
        </div>

        <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 m-0 fs-2">
          <div>
            <dt style={{ color: "var(--color-muted-foreground)" }}>
              User Terakhir
            </dt>
            <dd className="m-0 font-medium">{device.last_user ?? "-"}</dd>
          </div>
          <div>
            <dt style={{ color: "var(--color-muted-foreground)" }}>
              OS Edition
            </dt>
            <dd className="m-0 font-medium">{device.os_edition ?? "-"}</dd>
          </div>
          <div>
            <dt style={{ color: "var(--color-muted-foreground)" }}>OS Build</dt>
            <dd className="m-0 font-mono-tabular font-medium">
              {device.os_build ?? "-"}
            </dd>
          </div>
          <div>
            <dt style={{ color: "var(--color-muted-foreground)" }}>
              Agent Version
            </dt>
            <dd className="m-0 font-mono-tabular font-medium">
              {device.agent_version ?? "-"}
            </dd>
          </div>
          <div>
            <dt style={{ color: "var(--color-muted-foreground)" }}>
              Manufacturer / Model
            </dt>
            <dd className="m-0 font-medium">
              {[device.manufacturer, device.model].filter(Boolean).join(" ") ||
                "-"}
            </dd>
          </div>
          <div>
            <dt style={{ color: "var(--color-muted-foreground)" }}>
              BIOS Serial
            </dt>
            <dd className="m-0 font-mono-tabular font-medium break-all">
              {device.bios_serial ?? "-"}
            </dd>
          </div>
          <div>
            <dt style={{ color: "var(--color-muted-foreground)" }}>CPU</dt>
            <dd className="m-0 font-medium">{device.cpu ?? "-"}</dd>
          </div>
          <div>
            <dt style={{ color: "var(--color-muted-foreground)" }}>RAM</dt>
            <dd className="m-0 font-mono-tabular font-medium">
              {formatRamMb(device.ram_mb)}
            </dd>
          </div>
          <div>
            <dt style={{ color: "var(--color-muted-foreground)" }}>
              IP Address
            </dt>
            <dd className="m-0 font-mono-tabular font-medium">
              {device.ip_address ?? "-"}
            </dd>
          </div>
          <div>
            <dt style={{ color: "var(--color-muted-foreground)" }}>
              MAC Address
            </dt>
            <dd className="m-0 font-mono-tabular font-medium">
              {device.mac_address ?? "-"}
            </dd>
          </div>
          <div>
            <dt style={{ color: "var(--color-muted-foreground)" }}>Uptime</dt>
            <dd className="m-0 font-mono-tabular font-medium">
              {formatUptime(device.uptime_seconds)}
            </dd>
          </div>
          <div>
            <dt style={{ color: "var(--color-muted-foreground)" }}>
              Grup Divisi
            </dt>
            <dd className="m-0 font-medium">
              {isAuditor ? (
                <span>{device.group_name ?? "Tanpa Grup"}</span>
              ) : (
                <div className="flex flex-col gap-1.5 mt-1">
                  <div className="flex items-center gap-2">
                    <select
                      aria-label="Grup Divisi Perangkat"
                      className="input-field py-1 px-2 fs-2"
                      value={selectedGroupId}
                      disabled={savingGroup}
                      onChange={(e) => {
                        setSelectedGroupId(e.target.value);
                        setGroupFeedback(null);
                      }}
                    >
                      <option value="">Tanpa Grup</option>
                      {deviceGroups.map((grp) => (
                        <option key={grp.id} value={grp.id}>
                          {grp.name}
                        </option>
                      ))}
                    </select>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm shrink-0"
                      disabled={
                        savingGroup ||
                        selectedGroupId === (device.group_id ?? "")
                      }
                      onClick={() => void handleSaveGroup()}
                    >
                      {savingGroup ? "Menyimpan..." : "Simpan"}
                    </button>
                  </div>
                  {groupFeedback && (
                    <span
                      role={groupFeedback.kind === "error" ? "alert" : "status"}
                      className="fs-1"
                      style={{
                        color:
                          groupFeedback.kind === "error"
                            ? "var(--color-destructive-text)"
                            : "var(--color-success-text)",
                      }}
                    >
                      {groupFeedback.text}
                    </span>
                  )}
                </div>
              )}
            </dd>
          </div>
        </dl>

        {device.disks && device.disks.length > 0 && (
          <div
            className="pt-4 flex flex-col gap-2"
            style={{ borderTop: "1px solid var(--color-border)" }}
          >
            <span
              className="fs-1 font-semibold uppercase"
              style={{ color: "var(--color-muted-foreground)" }}
            >
              Penyimpanan Lokal
            </span>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
              {device.disks.map((disk) => (
                <div
                  key={disk.mount}
                  className="p-3 rounded-md fs-2 font-mono-tabular"
                  style={{
                    backgroundColor: "var(--color-surface-subtle)",
                    border: "1px solid var(--color-border)",
                  }}
                >
                  <div className="font-semibold">{disk.mount}</div>
                  <div style={{ color: "var(--color-muted-foreground)" }}>
                    Sisa {disk.free_gb} GB / {disk.total_gb} GB
                    {disk.filesystem ? ` (${disk.filesystem})` : ""}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </section>

      <section className="card-flat overflow-hidden">
        <div
          className="flex flex-wrap items-center justify-between gap-3 px-5 py-4"
          style={{ borderBottom: "1px solid var(--color-border)" }}
        >
          <div className="flex items-center gap-2">
            <TerminalWindow size={18} weight="regular" aria-hidden="true" />
            <h2 className="fs-4 font-semibold">One-Shot Remote PowerShell</h2>
          </div>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => void loadJobs()}
          >
            <ArrowClockwise size={14} weight="regular" aria-hidden="true" />
            <span>Refresh Riwayat</span>
          </button>
        </div>

        <form
          onSubmit={(e) => void handleRunShell(e)}
          className="p-5 flex flex-col gap-4"
          style={{ borderBottom: "1px solid var(--color-border)" }}
        >
          {isAuditor && (
            <div
              className="p-3 rounded-md fs-2 flex items-start gap-2.5"
              style={{
                backgroundColor: "var(--color-surface-subtle)",
                border: "1px solid var(--color-border)",
                color: "var(--color-foreground)",
              }}
            >
              <ShieldWarning
                size={18}
                weight="regular"
                aria-hidden="true"
                style={{ color: "var(--color-warning)", flexShrink: 0 }}
              />
              <span>
                Akses baca saja untuk role Auditor. Eksekusi One-Shot PowerShell dan Revoke Device dinonaktifkan.
              </span>
            </div>
          )}

          {!isAuditor && (device.revoked || isOffline) && (
            <div
              className="p-3 rounded-md fs-2"
              style={{
                backgroundColor: "var(--color-warning-bg)",
                color: "var(--color-warning-text)",
              }}
            >
              {device.revoked
                ? "Perangkat sudah di-revoke. Command baru tidak akan dieksekusi oleh agen."
                : "Perangkat sedang offline. Perangkat harus online untuk menjalankan One-Shot PowerShell."}
            </div>
          )}

          {shellError && (
            <div
              role="alert"
              className="p-3 rounded-md fs-2"
              style={{
                backgroundColor: "var(--color-destructive-bg)",
                color: "var(--color-destructive-text)",
              }}
            >
              {shellError}
            </div>
          )}

          <div className="flex flex-wrap items-end gap-3">
            <div className="flex flex-col gap-1.5">
              <label
                htmlFor="shell-type"
                className="fs-2 font-medium"
                style={{ color: "var(--color-foreground)" }}
              >
                Shell
              </label>
              <select
                id="shell-type"
                className="input-field w-40"
                value={shellType}
                disabled={isAuditor}
                onChange={(e) =>
                  setShellType(
                    e.target.value === "cmd" ? "cmd" : "powershell"
                  )
                }
              >
                <option value="powershell">PowerShell</option>
                <option value="cmd">CMD</option>
              </select>
            </div>

            <div className="flex flex-col gap-1.5">
              <label
                htmlFor="shell-timeout"
                className="fs-2 font-medium"
                style={{ color: "var(--color-foreground)" }}
              >
                Timeout (detik)
              </label>
              <input
                id="shell-timeout"
                type="number"
                min={10}
                max={300}
                className="input-field font-mono-tabular w-32"
                value={timeoutSecs}
                disabled={isAuditor}
                onChange={(e) => setTimeoutSecs(e.target.value)}
              />
            </div>
          </div>

          <div className="flex flex-col gap-1.5">
            <label
              htmlFor="shell-command"
              className="fs-2 font-medium"
              style={{ color: "var(--color-foreground)" }}
            >
              Command (berjalan sebagai LocalSystem)
            </label>
            <textarea
              id="shell-command"
              rows={3}
              className="input-field font-mono-tabular fs-2"
              placeholder="Contoh: Get-Service WinDefend | Select-Object Name, Status"
              value={command}
              onChange={(e) => setCommand(e.target.value)}
              disabled={shellDisabled}
            />
          </div>

          <div className="flex justify-end">
            <button
              type="submit"
              className="btn btn-primary"
              disabled={shellDisabled}
            >
              <Play size={14} weight="regular" aria-hidden="true" />
              <span>
                {runningShell ? "Mengirim command..." : "Jalankan Command"}
              </span>
            </button>
          </div>
        </form>

        <div>
          {jobsState === "loading" && (
            <DataState
              variant="loading"
              title="Memuat riwayat eksekusi shell..."
              rows={3}
              compact
            />
          )}

          {jobsState === "error" && (
            <DataState
              variant="error"
              title="Gagal memuat riwayat shell job."
              description={jobsError ?? "Periksa koneksi ke server Xentinel."}
              actionLabel="Coba Lagi"
              onAction={() => void loadJobs()}
              compact
            />
          )}

          {jobsState === "ready" && jobs.length === 0 && (
            <DataState
              variant="empty"
              title="Belum ada command yang dijalankan pada perangkat ini."
              description="Gunakan form di atas untuk menjalankan perintah PowerShell atau CMD satu kali."
              compact
            />
          )}

          {jobsState === "ready" && jobs.length > 0 && (
            <div className="flex flex-col">
              {jobsPollError && (
                <div
                  role="status"
                  className="mx-5 mt-4 p-3 rounded-md fs-2"
                  style={{
                    backgroundColor: "var(--color-warning-bg)",
                    color: "var(--color-warning-text)",
                  }}
                >
                  {jobsPollError}
                </div>
              )}
              {jobs.map((job) => (
                <article
                  key={job.id}
                  className="p-5 flex flex-col gap-3"
                  style={{ borderBottom: "1px solid var(--color-border)" }}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className={`badge ${shellStatusBadge(job.status)}`}>
                        {job.status}
                      </span>
                      <span className="badge badge-neutral uppercase">
                        {job.shell}
                      </span>
                      <span className="fs-1 font-mono-tabular">
                        Exit: {job.exit_code ?? "-"}
                      </span>
                    </div>
                    <span
                      className="fs-1 font-mono-tabular"
                      style={{ color: "var(--color-muted-foreground)" }}
                    >
                      {formatTimestamp(job.created_at)}
                    </span>
                  </div>

                  <pre
                    className="m-0 p-3 rounded-md fs-2 font-mono-tabular whitespace-pre-wrap break-all"
                    style={{
                      backgroundColor: "var(--color-navy-inset)",
                      color: "var(--color-navy-text)",
                    }}
                  >
                    {`$ ${job.command}`}
                    {job.stdout ? `\n\n${job.stdout}` : ""}
                    {job.stderr ? `\n\n[STDERR]\n${job.stderr}` : ""}
                  </pre>
                </article>
              ))}
            </div>
          )}
        </div>
      </section>

      <Modal
        open={revokeOpen}
        title={`Revoke ${device.hostname}?`}
        description="Kunci Ed25519 perangkat ini akan langsung ditolak pada koneksi WSS berikutnya."
        onClose={() => setRevokeOpen(false)}
        maxWidth={480}
      >
        <div className="flex flex-col gap-4">
          {revokeError && (
            <div
              role="alert"
              className="p-3 rounded-md fs-2"
              style={{
                backgroundColor: "var(--color-destructive-bg)",
                color: "var(--color-destructive-text)",
              }}
            >
              {revokeError}
            </div>
          )}

          <p className="fs-3 m-0" style={{ color: "var(--color-body)" }}>
            Aksi ini memutus akses agen saat ini. Untuk mengaktifkan kembali laptop, jalankan ulang installer dengan Enrollment Token baru.
          </p>

          <div className="flex flex-col gap-1.5">
            <label
              htmlFor="revoke-reason"
              className="fs-2 font-medium"
              style={{ color: "var(--color-foreground)" }}
            >
              Alasan Revoke (opsional)
            </label>
            <input
              id="revoke-reason"
              type="text"
              className="input-field"
              placeholder="Contoh: Laptop hilang atau perangkat dihentikan"
              value={revokeReason}
              onChange={(e) => setRevokeReason(e.target.value)}
            />
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => setRevokeOpen(false)}
            >
              Batal
            </button>
            <button
              type="button"
              className="btn btn-destructive"
              disabled={revoking}
              onClick={() => void handleConfirmRevoke()}
            >
              {revoking ? "Memproses revoke..." : "Konfirmasi Revoke"}
            </button>
          </div>
        </div>
      </Modal>
    </div>
  );
}
