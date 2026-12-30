export type AdminRole = "SuperAdmin" | "ItOperator" | "Auditor";

export interface AdminUser {
  id: string;
  email: string;
  display_name: string;
  role: AdminRole;
  active: boolean;
  created_at: string;
  last_login_at?: string | null;
}

export interface LoginRequest {
  email: string;
  password: string;
}

export interface CreateAdminUserRequest {
  email: string;
  display_name: string;
  password: string;
  role: AdminRole;
}

export interface VpsHealth {
  status: string;
  cpu_percent?: number | null;
  ram_used_mb?: number | null;
  ram_total_mb?: number | null;
  disk_used_gb?: number | null;
  disk_total_gb?: number | null;
  online_devices?: number | null;
  total_devices?: number | null;
  server_version?: string | null;
  uptime_seconds?: number | null;
}

export type DeviceStatus =
  | "online"
  | "idle"
  | "locked"
  | "offline"
  | "live_view";

export interface DiskInfo {
  mount: string;
  total_gb: number;
  free_gb: number;
  filesystem?: string | null;
}

export interface DeviceGroup {
  id: string;
  name: string;
  description?: string | null;
  is_system: boolean;
  device_count: number;
  token_count: number;
  created_at: string;
}

export interface CreateDeviceGroupRequest {
  name: string;
  description?: string | null;
}

export interface Device {
  id: string;
  hostname: string;
  last_user?: string | null;
  status: DeviceStatus;
  idle_minutes?: number | null;
  last_seen?: string | null;
  os_edition?: string | null;
  os_build?: string | null;
  agent_version?: string | null;
  bios_serial?: string | null;
  hardware_fingerprint?: string | null;
  manufacturer?: string | null;
  model?: string | null;
  cpu?: string | null;
  ram_mb?: number | null;
  disks?: DiskInfo[];
  ip_address?: string | null;
  mac_address?: string | null;
  uptime_seconds?: number | null;
  group_id?: string | null;
  group_name?: string | null;
  revoked: boolean;
  created_at?: string | null;
}

export interface ShellRequest {
  shell: "powershell" | "cmd";
  command: string;
  timeout_secs?: number;
}

export interface ShellJob {
  id: string;
  device_id: string;
  shell: "powershell" | "cmd";
  command: string;
  status: "pending" | "running" | "completed" | "failed" | "timeout";
  stdout?: string | null;
  stderr?: string | null;
  exit_code?: number | null;
  created_by?: string | null;
  created_at: string;
  completed_at?: string | null;
}

export interface EnrollmentToken {
  id: string;
  label: string;
  token_prefix: string;
  group_id?: string | null;
  group_name?: string | null;
  max_uses?: number | null;
  used_count: number;
  expires_at?: string | null;
  created_by?: string | null;
  created_at: string;
  active: boolean;
}

export interface EnrollmentTokenCreated extends EnrollmentToken {
  token: string;
}

export interface CreateEnrollmentTokenRequest {
  label: string;
  max_uses?: number | null;
  expires_in_hours?: number | null;
  auto_assign_group?: boolean;
  group_id?: string | null;
  new_group_name?: string | null;
}

export interface AuditLog {
  id: string;
  timestamp: string;
  actor_email?: string | null;
  actor_role?: string | null;
  action: string;
  target_type?: string | null;
  target_id?: string | null;
  target_label?: string | null;
  detail?: string | null;
  ip_address?: string | null;
}

export type ReleaseUpdateState =
  | "pending"
  | "downloading"
  | "updated"
  | "rolled_back";

export interface ReleaseRolloutCounts {
  pending: number;
  downloading: number;
  updated: number;
  rolled_back: number;
  total: number;
}

export interface DeviceUpdateStatusEntry {
  device_id: string;
  hostname: string;
  group_name?: string | null;
  state: ReleaseUpdateState;
  detail?: string | null;
  updated_at: string;
}

export interface AgentRelease {
  version: string;
  sha256: string;
  size_bytes: number;
  signature_b64: string;
  channel: "canary" | "stable";
  created_by?: string | null;
  created_at: string;
  counts: ReleaseRolloutCounts;
  devices: DeviceUpdateStatusEntry[];
}

export interface UploadReleaseRequest {
  version: string;
  sha256: string;
  signature_b64: string;
  binary_b64: string;
  notes?: string;
}

export interface RolloutReleaseRequest {
  target: "canary" | "all";
}

export class ApiError extends Error {
  status: number;
  code?: string;

  constructor(status: number, message: string, code?: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

function defaultStatusMessage(status: number): string {
  if (status === 401) return "Sesi admin berakhir atau kredensial tidak valid.";
  if (status === 403) return "Akun Anda tidak memiliki izin untuk aksi ini.";
  if (status === 404) return "Data atau endpoint tidak ditemukan di server.";
  if (status === 429) return "Terlalu banyak percobaan. Tunggu beberapa saat lalu coba lagi.";
  if (status >= 500) return "Server mengalami gangguan internal.";
  return `Permintaan gagal dengan status HTTP ${status}.`;
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  let response: Response;
  try {
    response = await fetch(path, {
      ...init,
      headers,
      credentials: "include",
    });
  } catch {
    throw new ApiError(
      0,
      "Tidak dapat terhubung ke server Xentinel. Periksa status server atau koneksi jaringan.",
      "NETWORK_ERROR"
    );
  }

  if (!response.ok) {
    let message = defaultStatusMessage(response.status);
    let code: string | undefined;
    try {
      const data = (await response.json()) as {
        error?: string;
        message?: string;
        code?: string;
      };
      if (data?.message) message = data.message;
      else if (data?.error) message = data.error;
      if (data?.code) code = data.code;
    } catch {
      // Non-JSON error body; keep default message.
    }
    throw new ApiError(response.status, message, code);
  }

  if (response.status === 204) {
    return undefined as T;
  }

  const text = await response.text();
  if (!text) {
    return undefined as T;
  }
  return JSON.parse(text) as T;
}

export const api = {
  login(payload: LoginRequest) {
    return request<AdminUser>("/api/v1/admin/login", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },
  logout() {
    return request<void>("/api/v1/admin/logout", { method: "POST" });
  },
  getMe() {
    return request<AdminUser>("/api/v1/admin/me");
  },
  getVpsHealth() {
    return request<VpsHealth>("/api/v1/admin/health/vps");
  },
  listDevices() {
    return request<Device[]>("/api/v1/admin/devices");
  },
  getDevice(id: string) {
    return request<Device>(`/api/v1/admin/devices/${encodeURIComponent(id)}`);
  },
  updateDeviceGroup(id: string, groupId: string | null) {
    return request<Device>(
      `/api/v1/admin/devices/${encodeURIComponent(id)}/group`,
      {
        method: "PATCH",
        body: JSON.stringify({ group_id: groupId }),
      }
    );
  },
  listGroups() {
    return request<DeviceGroup[]>("/api/v1/admin/groups");
  },
  createGroup(payload: CreateDeviceGroupRequest) {
    return request<DeviceGroup>("/api/v1/admin/groups", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },
  deleteGroup(id: string) {
    return request<void>(`/api/v1/admin/groups/${encodeURIComponent(id)}`, {
      method: "DELETE",
    });
  },
  revokeDevice(id: string, reason?: string) {
    return request<Device | void>(
      `/api/v1/admin/devices/${encodeURIComponent(id)}/revoke`,
      {
        method: "POST",
        body: JSON.stringify({ reason: reason?.trim() || undefined }),
      }
    );
  },
  runDeviceShell(id: string, payload: ShellRequest) {
    return request<ShellJob>(
      `/api/v1/admin/devices/${encodeURIComponent(id)}/shell`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      }
    );
  },
  listDeviceShellJobs(id: string) {
    return request<ShellJob[]>(
      `/api/v1/admin/devices/${encodeURIComponent(id)}/shell-jobs`
    );
  },
  listEnrollmentTokens() {
    return request<EnrollmentToken[]>("/api/v1/admin/enrollment-tokens");
  },
  createEnrollmentToken(payload: CreateEnrollmentTokenRequest) {
    return request<EnrollmentTokenCreated>("/api/v1/admin/enrollment-tokens", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },
  deleteEnrollmentToken(id: string) {
    return request<void>(
      `/api/v1/admin/enrollment-tokens/${encodeURIComponent(id)}`,
      { method: "DELETE" }
    );
  },
  listAuditLogs() {
    return request<AuditLog[]>("/api/v1/admin/audit-logs");
  },
  listAdminUsers() {
    return request<AdminUser[]>("/api/v1/admin/users");
  },
  createAdminUser(payload: CreateAdminUserRequest) {
    return request<AdminUser>("/api/v1/admin/users", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },
  listReleases() {
    return request<AgentRelease[]>("/api/v1/admin/releases");
  },
  uploadRelease(payload: UploadReleaseRequest) {
    return request<AgentRelease>("/api/v1/admin/releases", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },
  rolloutRelease(version: string, payload: RolloutReleaseRequest) {
    return request<AgentRelease>(
      `/api/v1/admin/releases/${encodeURIComponent(version)}/rollout`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      }
    );
  },
};
