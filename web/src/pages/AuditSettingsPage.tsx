import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import {
  ArrowClockwise,
  MagnifyingGlass,
  Plus,
  Trash,
  Copy,
  Check,
  ShieldWarning,
} from "@phosphor-icons/react";
import {
  api,
  type AdminRole,
  type AdminUser,
  type AuditLog,
  type DeviceGroup,
  type EnrollmentToken,
  type EnrollmentTokenCreated,
} from "../api/client";
import { DataState } from "../components/DataState";
import { Modal } from "../components/Modal";
import {
  NEW_GROUP_OPTION,
  TokenGroupFields,
} from "../components/TokenGroupFields";
import { useAuth } from "../context/AuthContext";
import { formatTimestamp, isExpired } from "../lib/format";

export function AuditLogPage() {
  const [logs, setLogs] = useState<AuditLog[]>([]);
  const [loadState, setLoadState] = useState<"loading" | "ready" | "error">("loading");
  const [loadError, setLoadError] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [actionFilter, setActionFilter] = useState("all");

  const loadLogs = useCallback(async () => {
    setLoadState("loading");
    setLoadError(null);
    try {
      const data = await api.listAuditLogs();
      setLogs(Array.isArray(data) ? data : []);
      setLoadState("ready");
    } catch (err) {
      setLoadError(
        err instanceof Error ? err.message : "Gagal memuat audit log."
      );
      setLoadState("error");
    }
  }, []);

  useEffect(() => {
    void loadLogs();
  }, [loadLogs]);

  const actions = useMemo(() => {
    const set = new Set<string>();
    for (const row of logs) {
      if (row.action) set.add(row.action);
    }
    return Array.from(set).sort();
  }, [logs]);

  const filteredLogs = useMemo(() => {
    const query = search.trim().toLowerCase();
    return logs.filter((entry) => {
      if (actionFilter !== "all" && entry.action !== actionFilter) return false;
      if (!query) return true;
      return [
        entry.actor_email,
        entry.actor_role,
        entry.action,
        entry.target_label,
        entry.target_id,
        entry.detail,
        entry.ip_address,
      ]
        .filter(Boolean)
        .some((field) => String(field).toLowerCase().includes(query));
    });
  }, [logs, search, actionFilter]);

  return (
    <div className="flex flex-col gap-5 max-w-7xl w-full">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h1 className="fs-5 font-bold">Audit Log</h1>
          <p
            className="fs-3 m-0"
            style={{ color: "var(--color-muted-foreground)" }}
          >
            Catatan append-only untuk login admin, enrollment, revoke, remote shell, dan sesi remote.
          </p>
        </div>

        <button
          type="button"
          className="btn btn-secondary"
          onClick={() => void loadLogs()}
        >
          <ArrowClockwise size={16} weight="regular" aria-hidden="true" />
          <span>Refresh</span>
        </button>
      </div>

      <section
        aria-label="Filter audit log"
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
            placeholder="Cari aktor, target, detail, atau IP"
            aria-label="Cari audit log"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>

        <select
          className="input-field md:w-56"
          aria-label="Filter jenis aksi"
          value={actionFilter}
          onChange={(e) => setActionFilter(e.target.value)}
        >
          <option value="all">Semua Aksi</option>
          {actions.map((action) => (
            <option key={action} value={action}>
              {action}
            </option>
          ))}
        </select>
      </section>

      <section className="card-flat overflow-hidden">
        {loadState === "loading" && (
          <DataState
            variant="loading"
            title="Memuat catatan audit log..."
            rows={5}
          />
        )}

        {loadState === "error" && (
          <DataState
            variant="error"
            title="Gagal memuat audit log."
            description={loadError ?? "Periksa koneksi ke server Xentinel."}
            actionLabel="Coba Lagi"
            onAction={() => void loadLogs()}
          />
        )}

        {loadState === "ready" && logs.length === 0 && (
          <DataState
            variant="empty"
            title="Belum ada catatan audit log."
            description="Setiap aksi operasional admin dan perubahan status keamanan perangkat akan tercatat di sini."
          />
        )}

        {loadState === "ready" &&
          logs.length > 0 &&
          filteredLogs.length === 0 && (
            <DataState
              variant="empty"
              title="Tidak ada log yang cocok dengan filter ini."
              description="Ubah kata kunci pencarian atau reset filter jenis aksi."
              actionLabel="Reset Filter"
              onAction={() => {
                setSearch("");
                setActionFilter("all");
              }}
            />
          )}

        {loadState === "ready" && filteredLogs.length > 0 && (
          <div className="overflow-x-auto">
            <table className="table-xentinel">
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Actor &amp; Role</th>
                  <th>Action</th>
                  <th>Target</th>
                  <th>Detail</th>
                  <th>IP Address</th>
                </tr>
              </thead>
              <tbody>
                {filteredLogs.map((entry) => (
                  <tr key={entry.id}>
                    <td className="font-mono-tabular whitespace-nowrap">
                      {formatTimestamp(entry.timestamp)}
                    </td>
                    <td>
                      <div className="flex flex-col">
                        <span style={{ color: "var(--color-foreground)" }}>
                          {entry.actor_email ?? "system"}
                        </span>
                        <span
                          className="fs-1"
                          style={{ color: "var(--color-muted-foreground)" }}
                        >
                          {entry.actor_role ?? "-"}
                        </span>
                      </div>
                    </td>
                    <td>
                      <span className="badge badge-neutral">{entry.action}</span>
                    </td>
                    <td className="font-mono-tabular">
                      {entry.target_label ?? entry.target_id ?? "-"}
                    </td>
                    <td>{entry.detail ?? "-"}</td>
                    <td className="font-mono-tabular">
                      {entry.ip_address ?? "-"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

export function SettingsPage() {
  const { user } = useAuth();
  const isSuperAdmin = user?.role === "SuperAdmin";
  const canManageTokens =
    user?.role === "SuperAdmin" || user?.role === "ItOperator";

  const [tokens, setTokens] = useState<EnrollmentToken[]>([]);
  const [tokensState, setTokensState] = useState<"loading" | "ready" | "error">("loading");
  const [tokensError, setTokensError] = useState<string | null>(null);

  const [groups, setGroups] = useState<DeviceGroup[]>([]);
  const [groupsState, setGroupsState] = useState<"loading" | "ready" | "error">("loading");
  const [groupsError, setGroupsError] = useState<string | null>(null);
  const [createGroupOpen, setCreateGroupOpen] = useState(false);
  const [groupNameInput, setGroupNameInput] = useState("");
  const [groupDescInput, setGroupDescInput] = useState("");
  const [groupSubmitting, setGroupSubmitting] = useState(false);
  const [groupFormError, setGroupFormError] = useState<string | null>(null);
  const [deleteGroupTarget, setDeleteGroupTarget] = useState<DeviceGroup | null>(null);
  const [deletingGroup, setDeletingGroup] = useState(false);
  const [deleteGroupError, setDeleteGroupError] = useState<string | null>(null);

  const [createTokenOpen, setCreateTokenOpen] = useState(false);
  const [tokenLabel, setTokenLabel] = useState("");
  const [tokenMaxUses, setTokenMaxUses] = useState("10");
  const [tokenExpiryHours, setTokenExpiryHours] = useState("72");
  const [autoAssignGroup, setAutoAssignGroup] = useState(false);
  const [selectedGroupId, setSelectedGroupId] = useState("");
  const [newGroupName, setNewGroupName] = useState("");
  const [tokenSubmitting, setTokenSubmitting] = useState(false);
  const [tokenFormError, setTokenFormError] = useState<string | null>(null);
  const [createdToken, setCreatedToken] =
    useState<EnrollmentTokenCreated | null>(null);
  const [copiedToken, setCopiedToken] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<EnrollmentToken | null>(null);
  const [deletingToken, setDeletingToken] = useState(false);

  const [adminUsers, setAdminUsers] = useState<AdminUser[]>([]);
  const [usersState, setUsersState] = useState<"loading" | "ready" | "error">("loading");
  const [usersError, setUsersError] = useState<string | null>(null);

  const [createUserOpen, setCreateUserOpen] = useState(false);
  const [newEmail, setNewEmail] = useState("");
  const [newName, setNewName] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [newRole, setNewRole] = useState<AdminRole>("ItOperator");
  const [userSubmitting, setUserSubmitting] = useState(false);
  const [userFormError, setUserFormError] = useState<string | null>(null);

  const loadGroups = useCallback(async () => {
    setGroupsState("loading");
    setGroupsError(null);
    try {
      const data = await api.listGroups();
      setGroups(
        Array.isArray(data)
          ? data.filter(
              (g): g is DeviceGroup =>
                Boolean(g && typeof g.id === "string" && typeof g.name === "string")
            )
          : []
      );
      setGroupsState("ready");
    } catch (err) {
      setGroupsError(
        err instanceof Error
          ? err.message
          : "Gagal memuat daftar Grup Divisi."
      );
      setGroupsState("error");
    }
  }, []);

  const loadTokens = useCallback(async () => {
    if (!canManageTokens) return;
    setTokensState("loading");
    setTokensError(null);
    try {
      const data = await api.listEnrollmentTokens();
      setTokens(Array.isArray(data) ? data : []);
      setTokensState("ready");
    } catch (err) {
      setTokensError(
        err instanceof Error
          ? err.message
          : "Gagal memuat daftar Enrollment Token."
      );
      setTokensState("error");
    }
  }, [canManageTokens]);

  const loadUsers = useCallback(async () => {
    if (!isSuperAdmin) return;
    setUsersState("loading");
    setUsersError(null);
    try {
      const data = await api.listAdminUsers();
      setAdminUsers(Array.isArray(data) ? data : []);
      setUsersState("ready");
    } catch (err) {
      setUsersError(
        err instanceof Error ? err.message : "Gagal memuat daftar akun admin."
      );
      setUsersState("error");
    }
  }, [isSuperAdmin]);

  useEffect(() => {
    void loadGroups();
    if (canManageTokens) {
      void loadTokens();
    }
    if (isSuperAdmin) {
      void loadUsers();
    }
  }, [canManageTokens, isSuperAdmin, loadGroups, loadTokens, loadUsers]);

  async function handleCreateGroup(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const name = groupNameInput.trim();
    if (!name) {
      setGroupFormError("Masukkan nama grup divisi.");
      return;
    }

    setGroupSubmitting(true);
    setGroupFormError(null);
    try {
      await api.createGroup({
        name,
        description: groupDescInput.trim() || undefined,
      });
      setCreateGroupOpen(false);
      setGroupNameInput("");
      setGroupDescInput("");
      await loadGroups();
    } catch (err) {
      setGroupFormError(
        err instanceof Error ? err.message : "Gagal membuat grup divisi."
      );
    } finally {
      setGroupSubmitting(false);
    }
  }

  async function handleDeleteGroup() {
    if (!deleteGroupTarget) return;
    setDeletingGroup(true);
    setDeleteGroupError(null);
    try {
      await api.deleteGroup(deleteGroupTarget.id);
      setDeleteGroupTarget(null);
      await loadGroups();
      if (canManageTokens) {
        await loadTokens();
      }
    } catch (err) {
      setDeleteGroupError(
        err instanceof Error ? err.message : "Gagal menghapus grup divisi."
      );
    } finally {
      setDeletingGroup(false);
    }
  }

  async function handleCreateToken(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const label = tokenLabel.trim();
    if (!label) {
      setTokenFormError("Masukkan label token.");
      return;
    }

    const maxUsesRaw = tokenMaxUses.trim();
    const expiryRaw = tokenExpiryHours.trim();
    const maxUsesValid = /^\d+$/.test(maxUsesRaw) && Number(maxUsesRaw) >= 1;
    const expiryValid = /^\d+$/.test(expiryRaw) && Number(expiryRaw) >= 1;
    if (!maxUsesValid || !expiryValid) {
      setTokenFormError(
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
          setTokenFormError("Masukkan nama grup divisi baru.");
          return;
        }
        newGroupPayload = trimmedGroup;
      } else if (selectedGroupId) {
        groupIdPayload = selectedGroupId;
      } else {
        setTokenFormError(
          "Pilih grup divisi atau pilih buat grup divisi baru."
        );
        return;
      }
    }

    setTokenSubmitting(true);
    setTokenFormError(null);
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
      await Promise.all([loadTokens(), loadGroups()]);
    } catch (err) {
      setTokenFormError(
        err instanceof Error
          ? err.message
          : "Gagal membuat Enrollment Token."
      );
    } finally {
      setTokenSubmitting(false);
    }
  }

  async function handleDeleteToken() {
    if (!deleteTarget) return;
    setDeletingToken(true);
    try {
      await api.deleteEnrollmentToken(deleteTarget.id);
      setDeleteTarget(null);
      await loadTokens();
    } catch (err) {
      setTokensError(
        err instanceof Error ? err.message : "Gagal menghapus token."
      );
      setDeleteTarget(null);
      setTokensState("error");
    } finally {
      setDeletingToken(false);
    }
  }

  async function handleCreateUser(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const email = newEmail.trim();
    const displayName = newName.trim();
    if (!email || !displayName || !newPassword) {
      setUserFormError("Lengkapi email, nama tampilan, dan password awal.");
      return;
    }

    setUserSubmitting(true);
    setUserFormError(null);
    try {
      await api.createAdminUser({
        email,
        display_name: displayName,
        password: newPassword,
        role: newRole,
      });
      setCreateUserOpen(false);
      setNewEmail("");
      setNewName("");
      setNewPassword("");
      setNewRole("ItOperator");
      await loadUsers();
    } catch (err) {
      setUserFormError(
        err instanceof Error ? err.message : "Gagal menambah akun admin."
      );
    } finally {
      setUserSubmitting(false);
    }
  }

  async function copyCreatedToken() {
    if (!createdToken) return;
    try {
      await navigator.clipboard.writeText(createdToken.token);
      setCopiedToken(true);
      window.setTimeout(() => setCopiedToken(false), 1800);
    } catch {
      // Clipboard API unavailable.
    }
  }

  return (
    <div className="flex flex-col gap-6 max-w-7xl w-full">
      <div className="flex flex-col gap-1">
        <h1 className="fs-5 font-bold">Settings</h1>
        <p
          className="fs-3 m-0"
          style={{ color: "var(--color-muted-foreground)" }}
        >
          Kelola Enrollment Token untuk onboarding perangkat baru dan akun Admin RBAC.
        </p>
      </div>

      <section className="card-flat overflow-hidden">
        <div
          className="flex flex-wrap items-center justify-between gap-3 px-5 py-4"
          style={{ borderBottom: "1px solid var(--color-border)" }}
        >
          <div>
            <h2 className="fs-4 font-semibold">Enrollment Tokens</h2>
            <p
              className="fs-2 m-0 mt-0.5"
              style={{ color: "var(--color-muted-foreground)" }}
            >
              Agen menghapus token lokal setelah perangkat memperoleh kunci Ed25519 unik.
            </p>
          </div>
          {canManageTokens && (
            <div className="flex items-center gap-2">
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => void loadTokens()}
              >
                <ArrowClockwise size={14} weight="regular" aria-hidden="true" />
                <span>Refresh</span>
              </button>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => {
                  setTokenFormError(null);
                  setCreatedToken(null);
                  setCopiedToken(false);
                  setAutoAssignGroup(false);
                  setSelectedGroupId("");
                  setNewGroupName("");
                  setCreateTokenOpen(true);
                  void loadGroups();
                }}
              >
                <Plus size={14} weight="regular" aria-hidden="true" />
                <span>Buat Token</span>
              </button>
            </div>
          )}
        </div>

        {!canManageTokens ? (
          <div className="p-6 flex items-start gap-3">
            <ShieldWarning
              size={20}
              weight="regular"
              aria-hidden="true"
              style={{ color: "var(--color-warning)", flexShrink: 0 }}
            />
            <div>
              <p
                className="fs-3 font-medium m-0"
                style={{ color: "var(--color-foreground)" }}
              >
                Akses terbatas untuk SuperAdmin dan ItOperator.
              </p>
              <p
                className="fs-2 m-0 mt-1"
                style={{ color: "var(--color-muted-foreground)" }}
              >
                Akun Anda saat ini menggunakan role {user?.role ?? "-"}. Hubungi SuperAdmin atau ItOperator untuk mengelola Enrollment Token.
              </p>
            </div>
          </div>
        ) : (
          <>
            {tokensState === "loading" && (
              <DataState
                variant="loading"
                title="Memuat daftar Enrollment Token..."
                rows={3}
                compact
              />
            )}

        {tokensState === "error" && (
          <DataState
            variant="error"
            title="Gagal memuat Enrollment Token."
            description={tokensError ?? "Periksa koneksi ke server Xentinel."}
            actionLabel="Coba Lagi"
            onAction={() => void loadTokens()}
            compact
          />
        )}

        {tokensState === "ready" && tokens.length === 0 && (
          <DataState
            variant="empty"
            title="Belum ada Enrollment Token aktif."
            description="Buat token baru sebelum menjalankan installer Windows pada laptop karyawan."
            actionLabel="Buat Enrollment Token"
            onAction={() => {
              setTokenFormError(null);
              setCreatedToken(null);
              setCreateTokenOpen(true);
            }}
            compact
          />
        )}

        {tokensState === "ready" && tokens.length > 0 && (
          <div className="overflow-x-auto">
            <table className="table-xentinel">
              <thead>
                <tr>
                  <th>Label</th>
                  <th>Grup Auto-Assign</th>
                  <th>Prefix</th>
                  <th>Pemakaian</th>
                  <th>Kedaluwarsa</th>
                  <th>Status</th>
                  <th>Aksi</th>
                </tr>
              </thead>
              <tbody>
                {tokens.map((tok) => {
                  const expired = isExpired(tok.expires_at);
                  const exhausted =
                    typeof tok.max_uses === "number" &&
                    tok.used_count >= tok.max_uses;
                  const statusLabel = !tok.active
                    ? "Nonaktif"
                    : expired
                      ? "Expired"
                      : exhausted
                        ? "Habis"
                        : "Aktif";
                  const badgeClass =
                    statusLabel === "Aktif"
                      ? "badge-success"
                      : statusLabel === "Habis"
                        ? "badge-warning"
                        : "badge-neutral";
                  return (
                    <tr key={tok.id}>
                      <td className="font-medium">{tok.label}</td>
                      <td>
                        {tok.group_name ? (
                          <span className="badge badge-primary">
                            {tok.group_name}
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
                      <td className="font-mono-tabular">{tok.token_prefix}</td>
                      <td className="font-mono-tabular">
                        {tok.used_count} / {tok.max_uses ?? "tanpa batas"}
                      </td>
                      <td className="font-mono-tabular">
                        {tok.expires_at ? formatTimestamp(tok.expires_at) : "-"}
                      </td>
                      <td>
                        <span className={`badge ${badgeClass}`}>
                          {statusLabel}
                        </span>
                      </td>
                      <td>
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm"
                          style={{ color: "var(--color-destructive-text)" }}
                          aria-label={`Hapus token ${tok.label}`}
                          onClick={() => setDeleteTarget(tok)}
                        >
                          <Trash size={14} weight="regular" aria-hidden="true" />
                          <span>Hapus</span>
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
          </>
        )}
      </section>

      <section className="card-flat overflow-hidden">
        <div
          className="flex flex-wrap items-center justify-between gap-3 px-5 py-4"
          style={{ borderBottom: "1px solid var(--color-border)" }}
        >
          <div>
            <h2 className="fs-4 font-semibold">Grup Divisi</h2>
            <p
              className="fs-2 m-0 mt-0.5"
              style={{ color: "var(--color-muted-foreground)" }}
            >
              Kelompokkan perangkat per divisi untuk penugasan otomatis saat enrollment dan filter di halaman Devices.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => void loadGroups()}
            >
              <ArrowClockwise size={14} weight="regular" aria-hidden="true" />
              <span>Refresh</span>
            </button>
            {canManageTokens && (
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => {
                  setGroupFormError(null);
                  setGroupNameInput("");
                  setGroupDescInput("");
                  setCreateGroupOpen(true);
                }}
              >
                <Plus size={14} weight="regular" aria-hidden="true" />
                <span>Tambah Grup</span>
              </button>
            )}
          </div>
        </div>

        {groupsState === "loading" && (
          <DataState
            variant="loading"
            title="Memuat daftar Grup Divisi..."
            rows={3}
            compact
          />
        )}

        {groupsState === "error" && (
          <DataState
            variant="error"
            title="Gagal memuat Grup Divisi."
            description={groupsError ?? "Periksa koneksi ke server Xentinel."}
            actionLabel="Coba Lagi"
            onAction={() => void loadGroups()}
            compact
          />
        )}

        {groupsState === "ready" && groups.length === 0 && (
          <DataState
            variant="empty"
            title="Belum ada Grup Divisi."
            description="Tambahkan grup divisi seperti Finance, HR, atau Operasional agar perangkat dapat dikelompokkan otomatis."
            actionLabel={canManageTokens ? "Tambah Grup" : undefined}
            onAction={
              canManageTokens
                ? () => {
                    setGroupFormError(null);
                    setCreateGroupOpen(true);
                  }
                : undefined
            }
            compact
          />
        )}

        {groupsState === "ready" && groups.length > 0 && (
          <div className="overflow-x-auto">
            <table className="table-xentinel">
              <thead>
                <tr>
                  <th>Nama Grup</th>
                  <th>Deskripsi</th>
                  <th>Perangkat</th>
                  <th>Token Aktif</th>
                  <th>Tipe</th>
                  {canManageTokens && <th>Aksi</th>}
                </tr>
              </thead>
              <tbody>
                {groups.map((grp) => (
                  <tr key={grp.id}>
                    <td className="font-medium">{grp.name}</td>
                    <td style={{ color: "var(--color-muted-foreground)" }}>
                      {grp.description ?? "-"}
                    </td>
                    <td className="font-mono-tabular">{grp.device_count}</td>
                    <td className="font-mono-tabular">{grp.token_count}</td>
                    <td>
                      <span
                        className={`badge ${
                          grp.is_system ? "badge-neutral" : "badge-primary"
                        }`}
                      >
                        {grp.is_system ? "Sistem" : "Divisi"}
                      </span>
                    </td>
                    {canManageTokens && (
                      <td>
                        {grp.is_system ? (
                          <span
                            className="fs-1"
                            style={{ color: "var(--color-muted-foreground)" }}
                          >
                            Bawaan
                          </span>
                        ) : (
                          <button
                            type="button"
                            className="btn btn-ghost btn-sm"
                            style={{ color: "var(--color-destructive-text)" }}
                            aria-label={`Hapus grup ${grp.name}`}
                            onClick={() => {
                              setDeleteGroupError(null);
                              setDeleteGroupTarget(grp);
                            }}
                          >
                            <Trash size={14} weight="regular" aria-hidden="true" />
                            <span>Hapus</span>
                          </button>
                        )}
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="card-flat overflow-hidden">
        <div
          className="flex flex-wrap items-center justify-between gap-3 px-5 py-4"
          style={{ borderBottom: "1px solid var(--color-border)" }}
        >
          <div>
            <h2 className="fs-4 font-semibold">Admin Users (RBAC)</h2>
            <p
              className="fs-2 m-0 mt-0.5"
              style={{ color: "var(--color-muted-foreground)" }}
            >
              Role akses console: SuperAdmin, ItOperator, dan Auditor.
            </p>
          </div>
          {isSuperAdmin && (
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => {
                setUserFormError(null);
                setCreateUserOpen(true);
              }}
            >
              <Plus size={14} weight="regular" aria-hidden="true" />
              <span>Tambah Admin</span>
            </button>
          )}
        </div>

        {!isSuperAdmin ? (
          <div className="p-6 flex items-start gap-3">
            <ShieldWarning
              size={20}
              weight="regular"
              aria-hidden="true"
              style={{ color: "var(--color-warning)", flexShrink: 0 }}
            />
            <div>
              <p
                className="fs-3 font-medium m-0"
                style={{ color: "var(--color-foreground)" }}
              >
                Akses terbatas untuk SuperAdmin.
              </p>
              <p
                className="fs-2 m-0 mt-1"
                style={{ color: "var(--color-muted-foreground)" }}
              >
                Akun Anda saat ini menggunakan role {user?.role ?? "-"}. Hubungi SuperAdmin untuk menambah atau mengubah akun admin.
              </p>
            </div>
          </div>
        ) : (
          <>
            {usersState === "loading" && (
              <DataState
                variant="loading"
                title="Memuat daftar akun admin..."
                rows={3}
                compact
              />
            )}

            {usersState === "error" && (
              <DataState
                variant="error"
                title="Gagal memuat daftar akun admin."
                description={usersError ?? "Periksa koneksi ke server Xentinel."}
                actionLabel="Coba Lagi"
                onAction={() => void loadUsers()}
                compact
              />
            )}

            {usersState === "ready" && adminUsers.length === 0 && (
              <DataState
                variant="empty"
                title="Belum ada akun admin tambahan."
                description="Tambahkan akun ItOperator atau Auditor sesuai kebutuhan operasional."
                actionLabel="Tambah Admin"
                onAction={() => setCreateUserOpen(true)}
                compact
              />
            )}

            {usersState === "ready" && adminUsers.length > 0 && (
              <div className="overflow-x-auto">
                <table className="table-xentinel">
                  <thead>
                    <tr>
                      <th>Nama</th>
                      <th>Email</th>
                      <th>Role</th>
                      <th>Status</th>
                      <th>Login Terakhir</th>
                    </tr>
                  </thead>
                  <tbody>
                    {adminUsers.map((adm) => (
                      <tr key={adm.id}>
                        <td className="font-medium">{adm.display_name}</td>
                        <td className="font-mono-tabular">{adm.email}</td>
                        <td>
                          <span className="badge badge-primary">{adm.role}</span>
                        </td>
                        <td>
                          <span
                            className={`badge ${
                              adm.active ? "badge-success" : "badge-neutral"
                            }`}
                          >
                            {adm.active ? "Aktif" : "Nonaktif"}
                          </span>
                        </td>
                        <td className="font-mono-tabular">
                          {formatTimestamp(adm.last_login_at)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        )}
      </section>

      <Modal
        open={createTokenOpen}
        title="Buat Enrollment Token"
        description="Gunakan token ini pada perintah instalasi agen Windows."
        onClose={() => setCreateTokenOpen(false)}
      >
        {!createdToken ? (
          <form
            onSubmit={(e) => void handleCreateToken(e)}
            className="flex flex-col gap-4"
          >
            {tokenFormError && (
              <div
                role="alert"
                className="p-3 rounded-md fs-2"
                style={{
                  backgroundColor: "var(--color-destructive-bg)",
                  color: "var(--color-destructive-text)",
                }}
              >
                {tokenFormError}
              </div>
            )}

            <div className="flex flex-col gap-1.5">
              <label htmlFor="settings-tok-label" className="fs-3 font-medium">
                Label Token
              </label>
              <input
                id="settings-tok-label"
                type="text"
                className="input-field"
                placeholder="Contoh: Canary Rollout IT"
                value={tokenLabel}
                onChange={(e) => setTokenLabel(e.target.value)}
                required
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="flex flex-col gap-1.5">
                <label htmlFor="settings-tok-max" className="fs-3 font-medium">
                  Batas Pakai
                </label>
                <input
                  id="settings-tok-max"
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
                <label htmlFor="settings-tok-exp" className="fs-3 font-medium">
                  Masa Berlaku (jam)
                </label>
                <input
                  id="settings-tok-exp"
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
              idPrefix="settings-enroll"
              groups={groups}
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
                onClick={() => setCreateTokenOpen(false)}
              >
                Batal
              </button>
              <button
                type="submit"
                className="btn btn-primary"
                disabled={tokenSubmitting}
              >
                {tokenSubmitting ? "Membuat..." : "Buat Token"}
              </button>
            </div>
          </form>
        ) : (
          <div className="flex flex-col gap-4">
            <p className="fs-2 m-0" style={{ color: "var(--color-body)" }}>
              Salin token di bawah sekarang karena hanya ditampilkan satu kali.
            </p>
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
                onClick={() => void copyCreatedToken()}
              >
                {copiedToken ? (
                  <Check size={14} weight="regular" aria-hidden="true" />
                ) : (
                  <Copy size={14} weight="regular" aria-hidden="true" />
                )}
                <span>{copiedToken ? "Disalin" : "Salin"}</span>
              </button>
            </div>
            <div className="flex justify-end">
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => setCreateTokenOpen(false)}
              >
                Selesai
              </button>
            </div>
          </div>
        )}
      </Modal>

      <Modal
        open={createGroupOpen}
        title="Tambah Grup Divisi"
        description="Grup baru langsung tersedia pada pilihan pembuatan Enrollment Token dan detail perangkat."
        onClose={() => setCreateGroupOpen(false)}
      >
        <form
          onSubmit={(e) => void handleCreateGroup(e)}
          className="flex flex-col gap-4"
        >
          {groupFormError && (
            <div
              role="alert"
              className="p-3 rounded-md fs-2"
              style={{
                backgroundColor: "var(--color-destructive-bg)",
                color: "var(--color-destructive-text)",
              }}
            >
              {groupFormError}
            </div>
          )}

          <div className="flex flex-col gap-1.5">
            <label htmlFor="group-name-input" className="fs-3 font-medium">
              Nama Grup Divisi
            </label>
            <input
              id="group-name-input"
              type="text"
              maxLength={80}
              className="input-field"
              placeholder="Contoh: Finance, HR, Sales"
              value={groupNameInput}
              onChange={(e) => setGroupNameInput(e.target.value)}
              required
            />
          </div>

          <div className="flex flex-col gap-1.5">
            <label htmlFor="group-desc-input" className="fs-3 font-medium">
              Deskripsi (opsional)
            </label>
            <input
              id="group-desc-input"
              type="text"
              maxLength={240}
              className="input-field"
              placeholder="Contoh: Laptop operasional tim Finance Jakarta"
              value={groupDescInput}
              onChange={(e) => setGroupDescInput(e.target.value)}
            />
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => setCreateGroupOpen(false)}
            >
              Batal
            </button>
            <button
              type="submit"
              className="btn btn-primary"
              disabled={groupSubmitting}
            >
              {groupSubmitting ? "Menyimpan..." : "Simpan Grup"}
            </button>
          </div>
        </form>
      </Modal>

      <Modal
        open={Boolean(deleteGroupTarget)}
        title="Hapus Grup Divisi?"
        description="Perangkat yang saat ini berada di grup ini akan otomatis berubah menjadi Tanpa Grup (Unassigned)."
        onClose={() => setDeleteGroupTarget(null)}
        maxWidth={460}
      >
        <div className="flex flex-col gap-4">
          {deleteGroupError && (
            <div
              role="alert"
              className="p-3 rounded-md fs-2"
              style={{
                backgroundColor: "var(--color-destructive-bg)",
                color: "var(--color-destructive-text)",
              }}
            >
              {deleteGroupError}
            </div>
          )}
          <p className="fs-3 m-0">
            Grup: <strong>{deleteGroupTarget?.name}</strong> (
            {deleteGroupTarget?.device_count ?? 0} perangkat)
          </p>
          <div className="flex justify-end gap-2">
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => setDeleteGroupTarget(null)}
            >
              Batal
            </button>
            <button
              type="button"
              className="btn btn-destructive"
              disabled={deletingGroup}
              onClick={() => void handleDeleteGroup()}
            >
              {deletingGroup ? "Menghapus..." : "Hapus Grup"}
            </button>
          </div>
        </div>
      </Modal>

      <Modal
        open={Boolean(deleteTarget)}
        title="Hapus Enrollment Token?"
        description="Installer yang masih memakai token ini tidak akan bisa mendaftarkan perangkat baru."
        onClose={() => setDeleteTarget(null)}
        maxWidth={460}
      >
        <div className="flex flex-col gap-4">
          <p className="fs-3 m-0">
            Token: <strong>{deleteTarget?.label}</strong> (
            <code className="font-mono-tabular">{deleteTarget?.token_prefix}</code>)
          </p>
          <div className="flex justify-end gap-2">
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => setDeleteTarget(null)}
            >
              Batal
            </button>
            <button
              type="button"
              className="btn btn-destructive"
              disabled={deletingToken}
              onClick={() => void handleDeleteToken()}
            >
              {deletingToken ? "Menghapus..." : "Hapus Token"}
            </button>
          </div>
        </div>
      </Modal>

      <Modal
        open={createUserOpen}
        title="Tambah Akun Admin"
        description="Akun baru akan tercatat di audit log dan dapat langsung login ke console."
        onClose={() => setCreateUserOpen(false)}
      >
        <form
          onSubmit={(e) => void handleCreateUser(e)}
          className="flex flex-col gap-4"
        >
          {userFormError && (
            <div
              role="alert"
              className="p-3 rounded-md fs-2"
              style={{
                backgroundColor: "var(--color-destructive-bg)",
                color: "var(--color-destructive-text)",
              }}
            >
              {userFormError}
            </div>
          )}

          <div className="flex flex-col gap-1.5">
            <label htmlFor="admin-name" className="fs-3 font-medium">
              Nama Tampilan
            </label>
            <input
              id="admin-name"
              type="text"
              className="input-field"
              placeholder="Contoh: Dimas Pratama (IT)"
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              required
            />
          </div>

          <div className="flex flex-col gap-1.5">
            <label htmlFor="admin-email" className="fs-3 font-medium">
              Email
            </label>
            <input
              id="admin-email"
              type="email"
              className="input-field"
              placeholder="dimas@perusahaan.local"
              value={newEmail}
              onChange={(e) => setNewEmail(e.target.value)}
              required
            />
          </div>

          <div className="flex flex-col gap-1.5">
            <label htmlFor="admin-password" className="fs-3 font-medium">
              Password Awal
            </label>
            <input
              id="admin-password"
              type="password"
              className="input-field"
              placeholder="Minimal 10 karakter"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              required
            />
          </div>

          <div className="flex flex-col gap-1.5">
            <label htmlFor="admin-role" className="fs-3 font-medium">
              Role
            </label>
            <select
              id="admin-role"
              className="input-field"
              value={newRole}
              onChange={(e) => setNewRole(e.target.value as AdminRole)}
            >
              <option value="ItOperator">ItOperator</option>
              <option value="Auditor">Auditor</option>
              <option value="SuperAdmin">SuperAdmin</option>
            </select>
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => setCreateUserOpen(false)}
            >
              Batal
            </button>
            <button
              type="submit"
              className="btn btn-primary"
              disabled={userSubmitting}
            >
              {userSubmitting ? "Menyimpan..." : "Buat Akun Admin"}
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
