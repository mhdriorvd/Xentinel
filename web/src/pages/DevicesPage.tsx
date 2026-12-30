import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  Plus,
  MagnifyingGlass,
  ArrowClockwise,
  MonitorPlay,
  Eye,
  Info,
  Copy,
  Check,
} from "@phosphor-icons/react";
import {
  api,
  type Device,
  type DeviceGroup,
  type EnrollmentTokenCreated,
} from "../api/client";
import { DataState } from "../components/DataState";
import { Modal } from "../components/Modal";
import { StatusDot } from "../components/StatusDot";
import {
  NEW_GROUP_OPTION,
  TokenGroupFields,
} from "../components/TokenGroupFields";
import { useAuth } from "../context/AuthContext";
import { formatLastSeen, formatRamMb, formatUptime } from "../lib/format";

const UNASSIGNED_GROUP_FILTER = "__unassigned__";

function isValidDeviceGroup(value: unknown): value is DeviceGroup {
  if (!value || typeof value !== "object") return false;
  const g = value as Partial<DeviceGroup>;
  return typeof g.id === "string" && typeof g.name === "string";
}

export function DevicesPage() {
  const { user } = useAuth();
  const isAuditor = user?.role === "Auditor";
  const [searchParams, setSearchParams] = useSearchParams();

  const [devices, setDevices] = useState<Device[]>([]);
  const [deviceGroups, setDeviceGroups] = useState<DeviceGroup[]>([]);
  const [loadState, setLoadState] = useState<"loading" | "ready" | "error">("loading");
  const [loadError, setLoadError] = useState<string | null>(null);

  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");
  const [groupFilter, setGroupFilter] = useState("all");
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const [enrollOpen, setEnrollOpen] = useState(false);
  const [tokenLabel, setTokenLabel] = useState("");
  const [tokenMaxUses, setTokenMaxUses] = useState("10");
  const [tokenExpiryHours, setTokenExpiryHours] = useState("72");
  const [autoAssignGroup, setAutoAssignGroup] = useState(false);
  const [selectedGroupId, setSelectedGroupId] = useState("");
  const [newGroupName, setNewGroupName] = useState("");
  const [tokenSubmitting, setTokenSubmitting] = useState(false);
  const [tokenError, setTokenError] = useState<string | null>(null);
  const [createdToken, setCreatedToken] =
    useState<EnrollmentTokenCreated | null>(null);
  const [copiedField, setCopiedField] = useState<"token" | "cmd" | null>(null);

  const loadGroups = useCallback(async () => {
    try {
      const data = await api.listGroups();
      setDeviceGroups(
        Array.isArray(data) ? data.filter(isValidDeviceGroup) : []
      );
    } catch {
      // Keep filter functional from device group names if groups call fails.
    }
  }, []);

  const loadDevices = useCallback(async () => {
    setLoadState("loading");
    setLoadError(null);
    try {
      const data = await api.listDevices();
      const list = Array.isArray(data) ? data : [];
      setDevices(list);
      setSelectedId((prev) =>
        prev && list.some((d) => d.id === prev) ? prev : list[0]?.id ?? null
      );
      setLoadState("ready");
    } catch (err) {
      setLoadError(
        err instanceof Error
          ? err.message
          : "Gagal memuat daftar perangkat dari server."
      );
      setLoadState("error");
    }
  }, []);

  useEffect(() => {
    void loadDevices();
    void loadGroups();
  }, [loadDevices, loadGroups]);

  useEffect(() => {
    if (searchParams.get("enroll") === "1") {
      if (!isAuditor) {
        setEnrollOpen(true);
      }
      const next = new URLSearchParams(searchParams);
      next.delete("enroll");
      setSearchParams(next, { replace: true });
    }
  }, [isAuditor, searchParams, setSearchParams]);

  const groups = useMemo(() => {
    const unique = new Set<string>();
    for (const g of deviceGroups) {
      if (g.name) unique.add(g.name);
    }
    for (const d of devices) {
      if (d.group_name) unique.add(d.group_name);
    }
    return Array.from(unique).sort((a, b) => a.localeCompare(b));
  }, [deviceGroups, devices]);

  const filteredDevices = useMemo(() => {
    const query = search.trim().toLowerCase();
    return devices.filter((d) => {
      if (statusFilter === "revoked" && !d.revoked) return false;
      if (statusFilter !== "all" && statusFilter !== "revoked") {
        if (d.revoked || d.status !== statusFilter) return false;
      }
      if (groupFilter === UNASSIGNED_GROUP_FILTER) {
        if (d.group_name) return false;
      } else if (groupFilter !== "all" && (d.group_name ?? "") !== groupFilter) {
        return false;
      }
      if (!query) return true;
      return [
        d.hostname,
        d.last_user,
        d.ip_address,
        d.bios_serial,
        d.os_edition,
        d.group_name ?? "tanpa grup",
      ]
        .filter(Boolean)
        .some((field) => String(field).toLowerCase().includes(query));
    });
  }, [devices, search, statusFilter, groupFilter]);

  const selectedDevice =
    filteredDevices.find((d) => d.id === selectedId) ??
    filteredDevices[0] ??
    null;

  function resetFilters() {
    setSearch("");
    setStatusFilter("all");
    setGroupFilter("all");
  }

  function openEnrollModal() {
    setTokenError(null);
    setCreatedToken(null);
    setCopiedField(null);
    setAutoAssignGroup(false);
    setSelectedGroupId("");
    setNewGroupName("");
    setEnrollOpen(true);
    void loadGroups();
  }

  async function handleCreateToken(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const label = tokenLabel.trim();
    if (!label) {
      setTokenError("Masukkan label token agar mudah dilacak di audit log.");
      return;
    }

    const maxUsesRaw = tokenMaxUses.trim();
    const expiryRaw = tokenExpiryHours.trim();
    const maxUsesValid = /^\d+$/.test(maxUsesRaw) && Number(maxUsesRaw) >= 1;
    const expiryValid = /^\d+$/.test(expiryRaw) && Number(expiryRaw) >= 1;
    if (!maxUsesValid || !expiryValid) {
      setTokenError(
        "Masukkan angka bulat positif minimal 1 untuk batas pakai dan masa berlaku (jam)."
      );
      return;
    }

    let groupIdPayload: string | null = null;
    let newGroupPayload: string | null = null;
    if (autoAssignGroup) {
      if (selectedGroupId === NEW_GROUP_OPTION) {
        const trimmedGroup = newGroupName.trim();
        if (!trimmedGroup) {
          setTokenError("Masukkan nama grup divisi baru.");
          return;
        }
        newGroupPayload = trimmedGroup;
      } else if (selectedGroupId) {
        groupIdPayload = selectedGroupId;
      } else {
        setTokenError(
          "Pilih grup divisi atau pilih buat grup divisi baru."
        );
        return;
      }
    }

    setTokenSubmitting(true);
    setTokenError(null);
    try {
      const created = await api.createEnrollmentToken({
        label,
        max_uses: Number(maxUsesRaw),
        expires_in_hours: Number(expiryRaw),
        auto_assign_group: autoAssignGroup,
        group_id: groupIdPayload,
        new_group_name: newGroupPayload,
      });
      setCreatedToken(created);
      setTokenLabel("");
      if (newGroupPayload) {
        await loadGroups();
      }
    } catch (err) {
      setTokenError(
        err instanceof Error
          ? err.message
          : "Gagal membuat Enrollment Token baru."
      );
    } finally {
      setTokenSubmitting(false);
    }
  }

  async function copyValue(value: string, field: "token" | "cmd") {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedField(field);
      window.setTimeout(() => setCopiedField(null), 1800);
    } catch {
      // Clipboard API unavailable in restricted context.
    }
  }

  const installerCommand = createdToken
    ? [
        `# Opsi 1: Build installer siap pakai (xentinel-setup.exe)`,
        `.\\installer\\build-installer.ps1 -ServerUrl ${window.location.origin} -EnrollmentToken ${createdToken.token}`,
        ``,
        `# Opsi 2: Jalankan script instalasi langsung sebagai Administrator`,
        `.\\installer\\install-xentinel.ps1 -ServerUrl ${window.location.origin} -EnrollmentToken ${createdToken.token}`,
      ].join("\n")
    : "";

  return (
    <div className="flex flex-col gap-5 max-w-7xl w-full">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h1 className="fs-5 font-bold">Devices</h1>
          <p
            className="fs-3 m-0"
            style={{ color: "var(--color-muted-foreground)" }}
          >
            Pilih perangkat untuk inspeksi inventaris, Live View, atau sesi Remote Control.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => {
              void loadDevices();
              void loadGroups();
            }}
          >
            <ArrowClockwise size={16} weight="regular" aria-hidden="true" />
            <span>Refresh</span>
          </button>
          {!isAuditor && (
            <button
              type="button"
              className="btn btn-primary"
              onClick={openEnrollModal}
            >
              <Plus size={16} weight="regular" aria-hidden="true" />
              <span>Tambah Device</span>
            </button>
          )}
        </div>
      </div>

      <section
        aria-label="Filter perangkat"
        className="card-flat p-3 flex flex-col md:flex-row gap-3 items-stretch md:items-center"
      >
        <div className="relative flex-1 min-w-0">
          <MagnifyingGlass
            size={16}
            weight="regular"
            aria-hidden="true"
            className="absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
            style={{ color: "var(--color-muted-foreground)" }}
          />
          <input
            type="search"
            className="input-field"
            style={{ paddingLeft: 34 }}
            placeholder="Cari hostname, user, IP, atau BIOS serial"
            aria-label="Cari perangkat"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>

        <select
          className="input-field md:w-44"
          aria-label="Filter status perangkat"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
        >
          <option value="all">Semua Status</option>
          <option value="online">Online</option>
          <option value="live_view">Live View</option>
          <option value="idle">Idle</option>
          <option value="locked">Locked</option>
          <option value="offline">Offline</option>
          <option value="revoked">Revoked</option>
        </select>

        <select
          className="input-field md:w-48"
          aria-label="Filter grup perangkat"
          value={groupFilter}
          onChange={(e) => setGroupFilter(e.target.value)}
        >
          <option value="all">Semua Grup</option>
          <option value={UNASSIGNED_GROUP_FILTER}>Tanpa Grup</option>
          {groups.map((g) => (
            <option key={g} value={g}>
              {g}
            </option>
          ))}
        </select>
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        <section className="card-flat lg:col-span-7 overflow-hidden">
          {loadState === "loading" && (
            <DataState
              variant="loading"
              title="Memuat status perangkat..."
              rows={5}
            />
          )}

          {loadState === "error" && (
            <DataState
              variant="error"
              title="Gagal memuat daftar perangkat."
              description={loadError ?? "Periksa koneksi ke server Xentinel."}
              actionLabel="Coba Lagi"
              onAction={() => void loadDevices()}
            />
          )}

          {loadState === "ready" && devices.length === 0 && (
            <DataState
              variant="empty"
              title="Belum ada laptop terdaftar."
              description="Unduh installer Windows dan jalankan dengan akun Administrator menggunakan Enrollment Token perusahaan."
              actionLabel={isAuditor ? undefined : "Buat Enrollment Token"}
              onAction={isAuditor ? undefined : openEnrollModal}
            />
          )}

          {loadState === "ready" &&
            devices.length > 0 &&
            filteredDevices.length === 0 && (
              <DataState
                variant="empty"
                title="Tidak ada perangkat yang cocok dengan filter ini."
                description="Ubah kata kunci pencarian atau reset filter status dan grup."
                actionLabel="Reset Filter"
                onAction={resetFilters}
              />
            )}

          {loadState === "ready" && filteredDevices.length > 0 && (
            <div className="overflow-x-auto">
              <table className="table-xentinel">
                <thead>
                  <tr>
                    <th>Hostname &amp; User</th>
                    <th>Grup Divisi</th>
                    <th>Status &amp; Last Seen</th>
                    <th>OS Edition</th>
                    <th>Agent</th>
                    <th>Quick Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredDevices.map((device) => {
                    const isSelected = selectedDevice?.id === device.id;
                    return (
                      <tr
                        key={device.id}
                        data-selected={isSelected ? "true" : "false"}
                        onClick={() => setSelectedId(device.id)}
                        style={{ cursor: "pointer" }}
                      >
                        <td>
                          <div className="flex flex-col items-start">
                            <button
                              type="button"
                              aria-pressed={isSelected}
                              aria-label={`Pilih ${device.hostname} untuk inspeksi`}
                              className="font-mono-tabular font-semibold bg-transparent border-0 p-0 text-left rounded-sm"
                              style={{ color: "var(--color-foreground)" }}
                              onClick={(e) => {
                                e.stopPropagation();
                                setSelectedId(device.id);
                              }}
                            >
                              {device.hostname}
                            </button>
                            <span
                              className="fs-1"
                              style={{ color: "var(--color-muted-foreground)" }}
                            >
                              {device.last_user ?? "-"}
                            </span>
                          </div>
                        </td>
                        <td>
                          {device.group_name ? (
                            <span className="badge badge-primary">
                              {device.group_name}
                            </span>
                          ) : (
                            <span
                              className="fs-1"
                              style={{ color: "var(--color-muted-foreground)" }}
                            >
                              Tanpa Grup
                            </span>
                          )}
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
                        <td>
                          <span>{device.os_edition ?? "-"}</span>
                        </td>
                        <td className="font-mono-tabular">
                          {device.agent_version ?? "-"}
                        </td>
                        <td onClick={(e) => e.stopPropagation()}>
                          <div className="flex items-center gap-1.5 flex-wrap">
                            <Link
                              to={`/remote/${encodeURIComponent(device.id)}?mode=control`}
                              className="btn btn-primary btn-sm no-underline"
                              aria-label={`Remote Sekarang ${device.hostname}`}
                            >
                              <MonitorPlay
                                size={14}
                                weight="regular"
                                aria-hidden="true"
                              />
                              <span>Remote Sekarang</span>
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
                              <span>Buka Live View</span>
                            </Link>
                            <Link
                              to={`/devices/${encodeURIComponent(device.id)}`}
                              className="btn btn-ghost btn-sm no-underline"
                              aria-label={`Detail ${device.hostname}`}
                            >
                              <Info
                                size={14}
                                weight="regular"
                                aria-hidden="true"
                              />
                              <span>Detail</span>
                            </Link>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <aside
          aria-label="Device Inspector"
          className="card-flat lg:col-span-5 overflow-hidden"
        >
          <div
            className="px-5 py-4"
            style={{ borderBottom: "1px solid var(--color-border)" }}
          >
            <h2 className="fs-4 font-semibold">Device Inspector</h2>
          </div>

          {!selectedDevice ? (
            <DataState
              variant="empty"
              title="Pilih perangkat untuk melihat ringkasan."
              description="Klik salah satu baris di tabel Devices untuk melihat informasi OS, IP, serial BIOS, dan akses cepat."
              compact
            />
          ) : (
            <div className="p-5 flex flex-col gap-5">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0">
                  <div
                    className="font-mono-tabular fs-5 font-bold truncate"
                    style={{ color: "var(--color-foreground)" }}
                  >
                    {selectedDevice.hostname}
                  </div>
                  <div
                    className="fs-2"
                    style={{ color: "var(--color-muted-foreground)" }}
                  >
                    {selectedDevice.last_user ?? "User belum tercatat"}
                  </div>
                </div>
                <StatusDot
                  status={selectedDevice.status}
                  idleMinutes={selectedDevice.idle_minutes}
                  revoked={selectedDevice.revoked}
                />
              </div>

              <div
                className="p-4 rounded-lg flex flex-col gap-2"
                style={{
                  backgroundColor: "var(--color-surface-subtle)",
                  border: "1px solid var(--color-border)",
                }}
              >
                <span
                  className="fs-1 font-semibold uppercase"
                  style={{ color: "var(--color-muted-foreground)" }}
                >
                  Live View On-Demand
                </span>
                <p
                  className="fs-2 m-0"
                  style={{ color: "var(--color-body)" }}
                >
                  Buka sesi Live View untuk melihat layar target tanpa mengambil alih input mouse atau keyboard.
                </p>
                <div className="flex flex-wrap gap-2 pt-1">
                  <Link
                    to={`/remote/${encodeURIComponent(selectedDevice.id)}?mode=control`}
                    className="btn btn-primary btn-sm no-underline"
                  >
                    <MonitorPlay size={14} weight="regular" aria-hidden="true" />
                    <span>Remote Sekarang</span>
                  </Link>
                  <Link
                    to={`/remote/${encodeURIComponent(selectedDevice.id)}?mode=live`}
                    className="btn btn-secondary btn-sm no-underline"
                  >
                    <Eye size={14} weight="regular" aria-hidden="true" />
                    <span>Buka Live View</span>
                  </Link>
                </div>
              </div>

              <dl className="grid grid-cols-2 gap-x-4 gap-y-3 m-0 fs-2">
                <div>
                  <dt style={{ color: "var(--color-muted-foreground)" }}>
                    IP Address
                  </dt>
                  <dd className="m-0 font-mono-tabular font-medium">
                    {selectedDevice.ip_address ?? "-"}
                  </dd>
                </div>
                <div>
                  <dt style={{ color: "var(--color-muted-foreground)" }}>
                    Agent Version
                  </dt>
                  <dd className="m-0 font-mono-tabular font-medium">
                    {selectedDevice.agent_version ?? "-"}
                  </dd>
                </div>
                <div>
                  <dt style={{ color: "var(--color-muted-foreground)" }}>
                    OS Edition
                  </dt>
                  <dd className="m-0 font-medium">
                    {selectedDevice.os_edition ?? "-"}
                  </dd>
                </div>
                <div>
                  <dt style={{ color: "var(--color-muted-foreground)" }}>
                    OS Build
                  </dt>
                  <dd className="m-0 font-mono-tabular font-medium">
                    {selectedDevice.os_build ?? "-"}
                  </dd>
                </div>
                <div>
                  <dt style={{ color: "var(--color-muted-foreground)" }}>
                    BIOS Serial
                  </dt>
                  <dd className="m-0 font-mono-tabular font-medium break-all">
                    {selectedDevice.bios_serial ?? "-"}
                  </dd>
                </div>
                <div>
                  <dt style={{ color: "var(--color-muted-foreground)" }}>
                    RAM
                  </dt>
                  <dd className="m-0 font-mono-tabular font-medium">
                    {formatRamMb(selectedDevice.ram_mb)}
                  </dd>
                </div>
                <div>
                  <dt style={{ color: "var(--color-muted-foreground)" }}>
                    Uptime
                  </dt>
                  <dd className="m-0 font-mono-tabular font-medium">
                    {formatUptime(selectedDevice.uptime_seconds)}
                  </dd>
                </div>
                <div>
                  <dt style={{ color: "var(--color-muted-foreground)" }}>
                    Grup Divisi
                  </dt>
                  <dd className="m-0 font-medium">
                    {selectedDevice.group_name ?? "Tanpa Grup"}
                  </dd>
                </div>
              </dl>

              <Link
                to={`/devices/${encodeURIComponent(selectedDevice.id)}`}
                className="btn btn-secondary w-full no-underline"
              >
                <Info size={16} weight="regular" aria-hidden="true" />
                <span>Buka Detail &amp; Remote PowerShell</span>
              </Link>
            </div>
          )}
        </aside>
      </div>

      <Modal
        open={enrollOpen}
        title="Tambah Device (Enrollment Token)"
        description="Buat token enrollment satu kali pakai atau terbatas untuk mendaftarkan laptop Windows baru."
        onClose={() => setEnrollOpen(false)}
      >
        {!createdToken ? (
          <form
            onSubmit={(e) => void handleCreateToken(e)}
            className="flex flex-col gap-4"
          >
            {tokenError && (
              <div
                role="alert"
                className="p-3 rounded-md fs-2"
                style={{
                  backgroundColor: "var(--color-destructive-bg)",
                  color: "var(--color-destructive-text)",
                }}
              >
                {tokenError}
              </div>
            )}

            <div className="flex flex-col gap-1.5">
              <label
                htmlFor="enroll-label"
                className="fs-3 font-medium"
                style={{ color: "var(--color-foreground)" }}
              >
                Label Token
              </label>
              <input
                id="enroll-label"
                type="text"
                className="input-field"
                placeholder="Contoh: Batch Laptop Finance Q1"
                value={tokenLabel}
                onChange={(e) => setTokenLabel(e.target.value)}
                required
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="flex flex-col gap-1.5">
                <label
                  htmlFor="enroll-max-uses"
                  className="fs-3 font-medium"
                  style={{ color: "var(--color-foreground)" }}
                >
                  Batas Pakai
                </label>
                <input
                  id="enroll-max-uses"
                  type="number"
                  min={1}
                  step={1}
                  required
                  className="input-field font-mono-tabular"
                  value={tokenMaxUses}
                  onChange={(e) => setTokenMaxUses(e.target.value)}
                />
              </div>

              <div className="flex flex-col gap-1.5">
                <label
                  htmlFor="enroll-expiry"
                  className="fs-3 font-medium"
                  style={{ color: "var(--color-foreground)" }}
                >
                  Masa Berlaku (jam)
                </label>
                <input
                  id="enroll-expiry"
                  type="number"
                  min={1}
                  step={1}
                  required
                  className="input-field font-mono-tabular"
                  value={tokenExpiryHours}
                  onChange={(e) => setTokenExpiryHours(e.target.value)}
                />
              </div>
            </div>

            <TokenGroupFields
              idPrefix="devices-enroll"
              groups={deviceGroups}
              autoAssign={autoAssignGroup}
              onAutoAssignChange={(value) => {
                setAutoAssignGroup(value);
                if (!value) {
                  setSelectedGroupId("");
                  setNewGroupName("");
                }
              }}
              selectedGroupId={selectedGroupId}
              onSelectedGroupIdChange={setSelectedGroupId}
              newGroupName={newGroupName}
              onNewGroupNameChange={setNewGroupName}
            />

            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => setEnrollOpen(false)}
              >
                Batal
              </button>
              <button
                type="submit"
                className="btn btn-primary"
                disabled={tokenSubmitting}
              >
                {tokenSubmitting
                  ? "Membuat token..."
                  : "Buat Enrollment Token"}
              </button>
            </div>
          </form>
        ) : (
          <div className="flex flex-col gap-4">
            <div
              className="p-3 rounded-md fs-2"
              style={{
                backgroundColor: "var(--color-warning-bg)",
                color: "var(--color-warning-text)",
              }}
            >
              Salin token ini sekarang. Nilai lengkap hanya ditampilkan sekali dan agen akan menghapus token lokal otomatis setelah enrollment berhasil.
            </div>

            <div className="flex items-center justify-between gap-2 fs-2">
              <span style={{ color: "var(--color-muted-foreground)" }}>
                Grup Divisi Tujuan:
              </span>
              {createdToken.group_name ? (
                <span className="badge badge-primary">
                  Auto: {createdToken.group_name}
                </span>
              ) : (
                <span className="badge badge-neutral">Tanpa Grup</span>
              )}
            </div>

            <div className="flex flex-col gap-1.5">
              <span
                className="fs-2 font-medium"
                style={{ color: "var(--color-foreground)" }}
              >
                Enrollment Token
              </span>
              <div className="flex items-center gap-2">
                <code
                  className="flex-1 p-2.5 rounded-md fs-2 font-mono-tabular break-all"
                  style={{
                    backgroundColor: "var(--color-surface-subtle)",
                    border: "1px solid var(--color-border)",
                  }}
                >
                  {createdToken.token}
                </code>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  aria-label="Salin enrollment token"
                  onClick={() => void copyValue(createdToken.token, "token")}
                >
                  {copiedField === "token" ? (
                    <Check size={14} weight="regular" aria-hidden="true" />
                  ) : (
                    <Copy size={14} weight="regular" aria-hidden="true" />
                  )}
                  <span>{copiedField === "token" ? "Disalin" : "Salin"}</span>
                </button>
              </div>
            </div>

            <div className="flex flex-col gap-1.5">
              <span
                className="fs-2 font-medium"
                style={{ color: "var(--color-foreground)" }}
              >
                Perintah Instalasi Windows (Administrator)
              </span>
              <div className="flex flex-col gap-2">
                <pre
                  className="m-0 p-3 rounded-md fs-2 font-mono-tabular whitespace-pre-wrap break-all"
                  style={{
                    backgroundColor: "var(--color-navy-inset)",
                    color: "var(--color-navy-text)",
                  }}
                >
                  {installerCommand}
                </pre>
                <div className="flex justify-between items-center gap-2">
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => void copyValue(installerCommand, "cmd")}
                  >
                    {copiedField === "cmd" ? (
                      <Check size={14} weight="regular" aria-hidden="true" />
                    ) : (
                      <Copy size={14} weight="regular" aria-hidden="true" />
                    )}
                    <span>
                      {copiedField === "cmd"
                        ? "Perintah Disalin"
                        : "Salin Perintah"}
                    </span>
                  </button>
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => setEnrollOpen(false)}
                  >
                    Selesai
                  </button>
                </div>
              </div>
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
}
