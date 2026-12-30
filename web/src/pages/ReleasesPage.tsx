import {
  useCallback,
  useEffect,
  useState,
  type ChangeEvent,
  type FormEvent,
} from "react";
import {
  ArrowClockwise,
  CheckCircle,
  Clock,
  RocketLaunch,
  ShieldCheck,
  UploadSimple,
  WarningCircle,
} from "@phosphor-icons/react";
import {
  api,
  type AgentRelease,
  type ReleaseUpdateState,
} from "../api/client";
import { useAuth } from "../context/AuthContext";
import { DataState } from "../components/DataState";
import { Modal } from "../components/Modal";
import { formatTimestamp } from "../lib/format";

const MAX_BINARY_BYTES = 16 * 1024 * 1024;

interface RolloutConfirmState {
  version: string;
  target: "canary" | "all";
}

function formatBytes(bytes: number): string {
  if (bytes >= 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }
  if (bytes >= 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${bytes} B`;
}

function arrayBufferToBase64(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

async function computeSha256Hex(buffer: ArrayBuffer): Promise<string | null> {
  if (!globalThis.crypto?.subtle) return null;
  const digest = await globalThis.crypto.subtle.digest("SHA-256", buffer);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function stateBadge(state: ReleaseUpdateState) {
  switch (state) {
    case "updated":
      return (
        <span className="badge badge-success">
          <CheckCircle size={12} weight="regular" aria-hidden="true" />
          <span>updated</span>
        </span>
      );
    case "downloading":
      return (
        <span className="badge badge-primary">
          <ArrowClockwise size={12} weight="regular" aria-hidden="true" />
          <span>downloading</span>
        </span>
      );
    case "rolled_back":
      return (
        <span className="badge badge-destructive">
          <WarningCircle size={12} weight="regular" aria-hidden="true" />
          <span>rolled_back</span>
        </span>
      );
    default:
      return (
        <span className="badge badge-neutral">
          <Clock size={12} weight="regular" aria-hidden="true" />
          <span>pending</span>
        </span>
      );
  }
}

export function ReleasesPage() {
  const { user } = useAuth();
  const isSuperAdmin = user?.role === "SuperAdmin";

  const [releases, setReleases] = useState<AgentRelease[]>([]);
  const [loadState, setLoadState] = useState<"loading" | "ready" | "error">("loading");
  const [loadError, setLoadError] = useState<string | null>(null);
  const [selectedVersion, setSelectedVersion] = useState<string | null>(null);

  const [version, setVersion] = useState("");
  const [sha256, setSha256] = useState("");
  const [signatureB64, setSignatureB64] = useState("");
  const [binaryB64, setBinaryB64] = useState("");
  const [binaryFileName, setBinaryFileName] = useState<string | null>(null);
  const [binarySize, setBinarySize] = useState<number>(0);
  const [notes, setNotes] = useState("");
  const [uploading, setUploading] = useState(false);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);

  const [confirmRollout, setConfirmRollout] = useState<RolloutConfirmState | null>(
    null
  );
  const [rollingOut, setRollingOut] = useState(false);
  const [rolloutError, setRolloutError] = useState<string | null>(null);

  const loadReleases = useCallback(async () => {
    setLoadState("loading");
    setLoadError(null);
    try {
      const data = await api.listReleases();
      const list = Array.isArray(data) ? data : [];
      setReleases(list);
      setSelectedVersion((prev) =>
        prev && list.some((r) => r.version === prev) ? prev : list[0]?.version ?? null
      );
      setLoadState("ready");
    } catch (err) {
      setLoadError(
        err instanceof Error
          ? err.message
          : "Gagal memuat daftar rilis agen dari server."
      );
      setLoadState("error");
    }
  }, []);

  useEffect(() => {
    void loadReleases();
  }, [loadReleases]);

  const selectedRelease =
    releases.find((r) => r.version === selectedVersion) ?? releases[0] ?? null;

  async function handleFileChange(event: ChangeEvent<HTMLInputElement>) {
    setUploadError(null);
    const file = event.target.files?.[0];
    if (!file) {
      setBinaryB64("");
      setBinaryFileName(null);
      setBinarySize(0);
      return;
    }
    if (file.size === 0) {
      setUploadError("File biner tidak boleh kosong.");
      return;
    }
    if (file.size > MAX_BINARY_BYTES) {
      setUploadError("Ukuran file biner melebihi batas maksimum 16 MB.");
      return;
    }
    try {
      const buffer = await file.arrayBuffer();
      setBinaryB64(arrayBufferToBase64(buffer));
      setBinaryFileName(file.name);
      setBinarySize(file.size);
      const computed = await computeSha256Hex(buffer);
      if (computed) {
        setSha256(computed);
      }
    } catch {
      setUploadError("Gagal membaca file biner yang dipilih.");
    }
  }

  async function handleUpload(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setUploadError(null);
    setFeedback(null);

    const trimmedVersion = version.trim();
    const trimmedSha = sha256.trim().toLowerCase();
    const trimmedSig = signatureB64.trim();

    if (!trimmedVersion) {
      setUploadError("Versi rilis wajib diisi.");
      return;
    }
    if (!/^[0-9a-f]{64}$/.test(trimmedSha)) {
      setUploadError("SHA-256 harus berupa 64 karakter hex.");
      return;
    }
    if (!trimmedSig) {
      setUploadError("Ed25519 signature (base64) wajib diisi.");
      return;
    }
    if (!binaryB64) {
      setUploadError("Pilih file biner agen terlebih dahulu.");
      return;
    }

    setUploading(true);
    try {
      const created = await api.uploadRelease({
        version: trimmedVersion,
        sha256: trimmedSha,
        signature_b64: trimmedSig,
        binary_b64: binaryB64,
        notes: notes.trim() || undefined,
      });
      setVersion("");
      setSha256("");
      setSignatureB64("");
      setBinaryB64("");
      setBinaryFileName(null);
      setBinarySize(0);
      setNotes("");
      setSelectedVersion(created.version);
      setFeedback(`Rilis ${created.version} berhasil diunggah ke channel canary.`);
      await loadReleases();
    } catch (err) {
      setUploadError(
        err instanceof Error ? err.message : "Gagal mengunggah rilis agen."
      );
    } finally {
      setUploading(false);
    }
  }

  async function handleConfirmRollout() {
    if (!confirmRollout) return;
    setRollingOut(true);
    setRolloutError(null);
    setFeedback(null);
    try {
      const updated = await api.rolloutRelease(confirmRollout.version, {
        target: confirmRollout.target,
      });
      setReleases((prev) =>
        prev.map((r) => (r.version === updated.version ? updated : r))
      );
      setSelectedVersion(updated.version);
      const label =
        confirmRollout.target === "canary" ? "grup Canary" : "semua device aktif";
      setFeedback(
        `Rollout rilis ${updated.version} dikirim ke ${label}. Device yang belum check-in dalam 60 detik akan rollback otomatis.`
      );
      setConfirmRollout(null);
    } catch (err) {
      setRolloutError(
        err instanceof Error ? err.message : "Gagal memicu rollout rilis."
      );
    } finally {
      setRollingOut(false);
    }
  }

  return (
    <div className="flex flex-col gap-6 max-w-7xl w-full">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h1 className="fs-5 font-bold">Auto-Update &amp; Releases</h1>
          <p
            className="fs-3 m-0"
            style={{ color: "var(--color-muted-foreground)" }}
          >
            Distribusi rilis agen Windows bertanda tangan Ed25519 + SHA-256 dengan alur Canary dan rollback otomatis 60 detik.
          </p>
        </div>

        <button
          type="button"
          className="btn btn-secondary"
          onClick={() => void loadReleases()}
        >
          <ArrowClockwise size={16} weight="regular" aria-hidden="true" />
          <span>Refresh Data</span>
        </button>
      </div>

      {feedback && (
        <div
          role="status"
          className="card-flat px-4 py-3 flex items-center gap-2 fs-2"
          style={{
            backgroundColor: "var(--color-success-bg)",
            color: "var(--color-success-text)",
            borderColor: "var(--color-success)",
          }}
        >
          <CheckCircle size={16} weight="regular" aria-hidden="true" />
          <span>{feedback}</span>
        </div>
      )}

      {!isSuperAdmin && (
        <div
          role="note"
          className="card-flat px-4 py-3 flex items-center gap-2 fs-2"
          style={{
            backgroundColor: "var(--color-surface-subtle)",
            color: "var(--color-muted-foreground)",
          }}
        >
          <ShieldCheck size={16} weight="regular" aria-hidden="true" />
          <span>
            Mode baca saja. Unggah rilis baru dan aksi Deploy ke Canary atau Semua Device hanya tersedia untuk role SuperAdmin.
          </span>
        </div>
      )}

      {isSuperAdmin && (
        <section className="card-flat p-5 flex flex-col gap-4">
          <div className="flex items-center gap-2">
            <UploadSimple
              size={18}
              weight="regular"
              aria-hidden="true"
              style={{ color: "var(--color-primary)" }}
            />
            <h2 className="fs-4 font-semibold">Unggah Signed Agent Release</h2>
          </div>

          <form className="grid grid-cols-1 md:grid-cols-2 gap-4" onSubmit={handleUpload}>
            <label className="flex flex-col gap-1.5">
              <span className="fs-2 font-medium" style={{ color: "var(--color-foreground)" }}>
                Versi Rilis
              </span>
              <input
                type="text"
                className="input-field font-mono-tabular"
                placeholder="0.2.0"
                value={version}
                onChange={(e) => setVersion(e.target.value)}
                required
                maxLength={64}
              />
            </label>

            <label className="flex flex-col gap-1.5">
              <span className="fs-2 font-medium" style={{ color: "var(--color-foreground)" }}>
                File Biner Agen (maks 16 MB)
              </span>
              <input
                type="file"
                className="input-field"
                accept=".exe,.bin"
                onChange={(e) => void handleFileChange(e)}
                required={!binaryB64}
              />
              {binaryFileName && (
                <span
                  className="fs-1 font-mono-tabular"
                  style={{ color: "var(--color-muted-foreground)" }}
                >
                  {binaryFileName} ({formatBytes(binarySize)})
                </span>
              )}
            </label>

            <label className="flex flex-col gap-1.5">
              <span className="fs-2 font-medium" style={{ color: "var(--color-foreground)" }}>
                SHA-256 (hex 64 karakter)
              </span>
              <input
                type="text"
                className="input-field font-mono-tabular"
                placeholder="Terisi otomatis setelah memilih file"
                value={sha256}
                onChange={(e) => setSha256(e.target.value)}
                required
              />
            </label>

            <label className="flex flex-col gap-1.5">
              <span className="fs-2 font-medium" style={{ color: "var(--color-foreground)" }}>
                Ed25519 Signature (base64)
              </span>
              <input
                type="text"
                className="input-field font-mono-tabular"
                placeholder="Base64 64-byte signature dari release signer"
                value={signatureB64}
                onChange={(e) => setSignatureB64(e.target.value)}
                required
              />
            </label>

            <label className="flex flex-col gap-1.5 md:col-span-2">
              <span className="fs-2 font-medium" style={{ color: "var(--color-foreground)" }}>
                Catatan Rilis (opsional)
              </span>
              <input
                type="text"
                className="input-field"
                placeholder="Perbaikan DXGI atau pembaruan keamanan endpoint"
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                maxLength={2000}
              />
            </label>

            {uploadError && (
              <div
                role="alert"
                className="md:col-span-2 px-3 py-2 rounded-md fs-2"
                style={{
                  backgroundColor: "var(--color-destructive-bg)",
                  color: "var(--color-destructive-text)",
                }}
              >
                {uploadError}
              </div>
            )}

            <div className="md:col-span-2 flex justify-end">
              <button type="submit" className="btn btn-primary" disabled={uploading}>
                <UploadSimple size={16} weight="regular" aria-hidden="true" />
                <span>{uploading ? "Mengunggah..." : "Unggah Rilis"}</span>
              </button>
            </div>
          </form>
        </section>
      )}

      <section className="card-flat overflow-hidden">
        <div
          className="flex items-center justify-between gap-3 px-5 py-4"
          style={{ borderBottom: "1px solid var(--color-border)" }}
        >
          <h2 className="fs-4 font-semibold">Daftar Rilis Agen</h2>
          <span
            className="fs-2 font-mono-tabular"
            style={{ color: "var(--color-muted-foreground)" }}
          >
            {loadState === "ready" ? `${releases.length} rilis` : "-"}
          </span>
        </div>

        {loadState === "loading" && (
          <DataState
            variant="loading"
            title="Memuat daftar rilis agen..."
            rows={3}
          />
        )}

        {loadState === "error" && (
          <DataState
            variant="error"
            title="Gagal memuat daftar rilis."
            description={loadError ?? "Periksa koneksi ke server Xentinel."}
            actionLabel="Coba Lagi"
            onAction={() => void loadReleases()}
          />
        )}

        {loadState === "ready" && releases.length === 0 && (
          <DataState
            variant="empty"
            title="Belum ada rilis agen tersimpan."
            description={
              isSuperAdmin
                ? "Unggah biner xentinel-service.exe yang sudah ditandatangani Ed25519 untuk memulai rollout Canary."
                : "SuperAdmin belum mengunggah rilis agen untuk armada."
            }
          />
        )}

        {loadState === "ready" && releases.length > 0 && (
          <div className="overflow-x-auto">
            <table className="table-xentinel">
              <thead>
                <tr>
                  <th>Versi</th>
                  <th>Channel</th>
                  <th>Ukuran &amp; SHA-256</th>
                  <th>Status Rollout</th>
                  <th>Diunggah</th>
                  {isSuperAdmin && <th>Aksi Rollout</th>}
                </tr>
              </thead>
              <tbody>
                {releases.map((rel) => {
                  const selected = selectedRelease?.version === rel.version;
                  return (
                    <tr
                      key={rel.version}
                      data-selected={selected ? "true" : "false"}
                    >
                      <td>
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm font-mono-tabular font-semibold"
                          style={{ paddingLeft: 4, paddingRight: 6 }}
                          aria-pressed={selected}
                          onClick={() => setSelectedVersion(rel.version)}
                        >
                          {rel.version}
                        </button>
                      </td>
                      <td>
                        <span
                          className={
                            rel.channel === "stable"
                              ? "badge badge-success"
                              : "badge badge-warning"
                          }
                        >
                          {rel.channel}
                        </span>
                      </td>
                      <td>
                        <div className="flex flex-col">
                          <span className="font-mono-tabular fs-2">
                            {formatBytes(rel.size_bytes)}
                          </span>
                          <span
                            className="font-mono-tabular fs-1"
                            style={{ color: "var(--color-muted-foreground)" }}
                          >
                            {rel.sha256.slice(0, 16)}...
                          </span>
                        </div>
                      </td>
                      <td>
                        <div className="flex flex-wrap items-center gap-1.5 font-mono-tabular fs-1">
                          <span className="badge badge-neutral">
                            pending: {rel.counts.pending}
                          </span>
                          <span className="badge badge-primary">
                            dl: {rel.counts.downloading}
                          </span>
                          <span className="badge badge-success">
                            updated: {rel.counts.updated}
                          </span>
                          <span className="badge badge-destructive">
                            rollback: {rel.counts.rolled_back}
                          </span>
                        </div>
                      </td>
                      <td>
                        <div className="flex flex-col">
                          <span className="fs-2 font-mono-tabular">
                            {formatTimestamp(rel.created_at)}
                          </span>
                          <span
                            className="fs-1"
                            style={{ color: "var(--color-muted-foreground)" }}
                          >
                            {rel.created_by ?? "system"}
                          </span>
                        </div>
                      </td>
                      {isSuperAdmin && (
                        <td>
                          <div className="flex flex-wrap items-center gap-1.5">
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm"
                              onClick={() => {
                                setRolloutError(null);
                                setConfirmRollout({
                                  version: rel.version,
                                  target: "canary",
                                });
                              }}
                            >
                              <RocketLaunch
                                size={14}
                                weight="regular"
                                aria-hidden="true"
                              />
                              <span>Deploy ke Canary</span>
                            </button>
                            <button
                              type="button"
                              className="btn btn-primary btn-sm"
                              onClick={() => {
                                setRolloutError(null);
                                setConfirmRollout({
                                  version: rel.version,
                                  target: "all",
                                });
                              }}
                            >
                              <span>Deploy ke Semua Device</span>
                            </button>
                          </div>
                        </td>
                      )}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {selectedRelease && (
        <section className="card-flat overflow-hidden">
          <div
            className="flex flex-wrap items-center justify-between gap-3 px-5 py-4"
            style={{ borderBottom: "1px solid var(--color-border)" }}
          >
            <h2 className="fs-4 font-semibold">
              Status Per-Device: Versi {selectedRelease.version}
            </h2>
            <span
              className="fs-2 font-mono-tabular"
              style={{ color: "var(--color-muted-foreground)" }}
            >
              {selectedRelease.devices.length} perangkat ditargetkan
            </span>
          </div>

          {selectedRelease.devices.length === 0 ? (
            <DataState
              variant="empty"
              title="Belum ada device yang menerima rollout ini."
              description="Jalankan Deploy ke Canary terlebih dahulu untuk menguji versi ini pada laptop uji coba."
              compact
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="table-xentinel">
                <thead>
                  <tr>
                    <th>Hostname</th>
                    <th>Grup</th>
                    <th>State</th>
                    <th>Detail</th>
                    <th>Diperbarui</th>
                  </tr>
                </thead>
                <tbody>
                  {selectedRelease.devices.map((dev) => (
                    <tr key={dev.device_id}>
                      <td className="font-mono-tabular font-medium">
                        {dev.hostname}
                      </td>
                      <td>{dev.group_name ?? "Default"}</td>
                      <td>{stateBadge(dev.state)}</td>
                      <td style={{ color: "var(--color-muted-foreground)" }}>
                        {dev.detail ?? "-"}
                      </td>
                      <td className="font-mono-tabular">
                        {formatTimestamp(dev.updated_at)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      <Modal
        open={confirmRollout !== null}
        title={
          confirmRollout?.target === "canary"
            ? `Deploy versi ${confirmRollout.version} ke Canary?`
            : `Deploy versi ${confirmRollout?.version ?? ""} ke Semua Device?`
        }
        description={
          confirmRollout?.target === "canary"
            ? "Perintah update bertanda tangan akan dikirim hanya ke perangkat non-revoked di grup Canary."
            : "Channel rilis akan dipromosikan ke stable dan dikirim ke semua perangkat non-revoked yang belum diperbarui."
        }
        onClose={() => {
          if (!rollingOut) setConfirmRollout(null);
        }}
      >
        <div className="flex flex-col gap-4">
          <p className="fs-2 m-0" style={{ color: "var(--color-body)" }}>
            Agen akan memverifikasi signature Ed25519 dan SHA-256 sebelum mengganti biner aktif. Jika gagal check-in dalam 60 detik atau crash dua kali, rollback berjalan otomatis.
          </p>

          {rolloutError && (
            <div
              role="alert"
              className="px-3 py-2 rounded-md fs-2"
              style={{
                backgroundColor: "var(--color-destructive-bg)",
                color: "var(--color-destructive-text)",
              }}
            >
              {rolloutError}
            </div>
          )}

          <div className="flex justify-end gap-2">
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => setConfirmRollout(null)}
              disabled={rollingOut}
            >
              Batal
            </button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => void handleConfirmRollout()}
              disabled={rollingOut}
            >
              {rollingOut
                ? "Mengirim..."
                : confirmRollout?.target === "canary"
                  ? "Konfirmasi Deploy ke Canary"
                  : "Konfirmasi Deploy ke Semua Device"}
            </button>
          </div>
        </div>
      </Modal>
    </div>
  );
}
