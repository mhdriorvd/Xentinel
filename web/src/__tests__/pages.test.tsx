import { describe, it, expect, vi, beforeEach } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes, Link } from "react-router-dom";
import { DevicesPage } from "../pages/DevicesPage";
import { DeviceDetailPage } from "../pages/DeviceDetailPage";
import { SettingsPage } from "../pages/AuditSettingsPage";
import { AuthContext, type AuthContextValue } from "../context/AuthContext";

const mockAuth: AuthContextValue = {
  status: "authenticated",
  user: {
    id: "adm-1",
    email: "admin@company.local",
    display_name: "Admin IT",
    role: "SuperAdmin",
    active: true,
    created_at: "2026-12-30T00:00:00Z",
    last_login_at: "2026-12-30T03:00:00Z",
  },
  error: null,
  setUser: vi.fn(),
  retry: vi.fn(),
  logout: vi.fn().mockResolvedValue(undefined),
};

const sampleDevices = [
  {
    id: "dev-1",
    hostname: "LAP-FIN-01",
    last_user: "sari.w",
    status: "online",
    last_seen: "2026-12-30T03:00:00Z",
    os_edition: "Windows 11 Home",
    os_build: "22631",
    agent_version: "0.1.0",
    ip_address: "10.0.1.11",
    bios_serial: "SN-FIN-001",
    revoked: false,
  },
  {
    id: "dev-2",
    hostname: "LAP-OPS-02",
    last_user: "dimas.p",
    status: "offline",
    last_seen: "2026-12-29T10:00:00Z",
    os_edition: "Windows 11 Pro",
    os_build: "22631",
    agent_version: "0.1.0",
    ip_address: "10.0.1.22",
    bios_serial: "SN-OPS-002",
    revoked: false,
  },
];

const mockAuditorAuth: AuthContextValue = {
  ...mockAuth,
  user: {
    ...mockAuth.user!,
    id: "adm-aud",
    email: "auditor@company.local",
    display_name: "Auditor ReadOnly",
    role: "Auditor",
  },
};

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("DevicesPage keyboard selection and token validation", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("updates Device Inspector when selecting a row via keyboard", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(jsonResponse(sampleDevices))
    );
    const user = userEvent.setup();

    render(
      <AuthContext.Provider value={mockAuth}>
        <MemoryRouter>
          <DevicesPage />
        </MemoryRouter>
      </AuthContext.Provider>
    );

    const rowBtn = await screen.findByRole("button", {
      name: "Pilih LAP-OPS-02 untuk inspeksi",
    });
    expect(rowBtn).toHaveAttribute("aria-pressed", "false");

    rowBtn.focus();
    await user.keyboard("{Enter}");

    expect(rowBtn).toHaveAttribute("aria-pressed", "true");
    const inspector = screen.getByRole("complementary", {
      name: "Device Inspector",
    });
    expect(inspector).toHaveTextContent("LAP-OPS-02");
    expect(inspector).toHaveTextContent("SN-OPS-002");
  });

  it("rejects blank or zero token limits instead of sending null", async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse(sampleDevices));
    vi.stubGlobal("fetch", fetchMock);
    const user = userEvent.setup();

    render(
      <AuthContext.Provider value={mockAuth}>
        <MemoryRouter>
          <DevicesPage />
        </MemoryRouter>
      </AuthContext.Provider>
    );

    await screen.findByRole("button", {
      name: "Pilih LAP-FIN-01 untuk inspeksi",
    });

    await user.click(screen.getByRole("button", { name: "Tambah Device" }));

    const labelInput = screen.getByLabelText("Label Token");
    const maxUsesInput = screen.getByLabelText("Batas Pakai");
    const expiryInput = screen.getByLabelText("Masa Berlaku (jam)");

    expect(maxUsesInput).toHaveAttribute("required");
    expect(maxUsesInput).toHaveAttribute("min", "1");
    expect(expiryInput).toHaveAttribute("required");
    expect(expiryInput).toHaveAttribute("min", "1");

    await user.type(labelInput, "Batch Uji");
    await user.clear(maxUsesInput);

    const form = labelInput.closest("form");
    expect(form).not.toBeNull();
    fireEvent.submit(form!);

    expect(
      await screen.findByText(/angka bulat positif minimal 1/i)
    ).toBeInTheDocument();

    const postCalls = fetchMock.mock.calls.filter(
      (call) => String(call[0]).includes("/enrollment-tokens")
    );
    expect(postCalls).toHaveLength(0);
  });

  it("shows supported build-installer.ps1 and install-xentinel.ps1 commands without fake CLI flags", async () => {
    const fetchMock = vi.fn().mockImplementation(async (url: RequestInfo | URL, init?: RequestInit) => {
      if (String(url).includes("/enrollment-tokens") && init?.method === "POST") {
        return jsonResponse(
          {
            id: "tok-1",
            label: "Batch Finance",
            token_prefix: "xnt_abc",
            max_uses: 10,
            used_count: 0,
            active: true,
            created_at: "2026-12-30T03:00:00Z",
            token: "xnt_secret_12345",
          },
          201
        );
      }
      return jsonResponse(sampleDevices);
    });
    vi.stubGlobal("fetch", fetchMock);
    const user = userEvent.setup();

    render(
      <AuthContext.Provider value={mockAuth}>
        <MemoryRouter>
          <DevicesPage />
        </MemoryRouter>
      </AuthContext.Provider>
    );

    await screen.findByRole("button", {
      name: "Pilih LAP-FIN-01 untuk inspeksi",
    });

    await user.click(screen.getByRole("button", { name: "Tambah Device" }));
    await user.type(screen.getByLabelText("Label Token"), "Batch Finance");
    await user.click(
      screen.getByRole("button", { name: "Buat Enrollment Token" })
    );

    const cmdPre = await screen.findByText(/install-xentinel\.ps1/i);
    const cmdText = cmdPre.textContent ?? "";
    expect(cmdText).toContain("build-installer.ps1");
    expect(cmdText).toContain("install-xentinel.ps1");
    expect(cmdText).toContain("-ServerUrl");
    expect(cmdText).toContain("-EnrollmentToken xnt_secret_12345");
    expect(cmdText).not.toContain("--server");
    expect(cmdText).not.toContain("--token");
    expect(cmdText).not.toContain("\u2014");
  });

  it("hides enrollment controls for Auditor on DevicesPage", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(jsonResponse([]))
    );

    render(
      <AuthContext.Provider value={mockAuditorAuth}>
        <MemoryRouter initialEntries={["/devices?enroll=1"]}>
          <DevicesPage />
        </MemoryRouter>
      </AuthContext.Provider>
    );

    expect(
      await screen.findByText("Belum ada laptop terdaftar.")
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Tambah Device" })
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Buat Enrollment Token" })
    ).not.toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });
});

describe("SettingsPage token validation", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("rejects blank expiry hours without sending POST", async () => {
    const fetchMock = vi.fn().mockImplementation(async (url: RequestInfo | URL) => {
      if (String(url).includes("/enrollment-tokens")) return jsonResponse([]);
      if (String(url).includes("/users")) return jsonResponse([]);
      return jsonResponse({});
    });
    vi.stubGlobal("fetch", fetchMock);
    const user = userEvent.setup();

    render(
      <AuthContext.Provider value={mockAuth}>
        <MemoryRouter>
          <SettingsPage />
        </MemoryRouter>
      </AuthContext.Provider>
    );

    await user.click(await screen.findByRole("button", { name: "Buat Token" }));

    const labelInput = screen.getByLabelText("Label Token");
    const expiryInput = screen.getByLabelText("Masa Berlaku (jam)");

    expect(expiryInput).toHaveAttribute("required");
    expect(expiryInput).toHaveAttribute("min", "1");

    await user.type(labelInput, "Token Canary");
    await user.clear(expiryInput);

    const form = labelInput.closest("form");
    expect(form).not.toBeNull();
    fireEvent.submit(form!);

    expect(
      await screen.findByText(/angka bulat positif minimal 1/i)
    ).toBeInTheDocument();

    const postCalls = fetchMock.mock.calls.filter(
      ([, init]) => (init as RequestInit | undefined)?.method === "POST"
    );
    expect(postCalls).toHaveLength(0);
  });

  it("skips enrollment-tokens fetch and shows read-only notice for Auditor", async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse([]));
    vi.stubGlobal("fetch", fetchMock);

    render(
      <AuthContext.Provider value={mockAuditorAuth}>
        <MemoryRouter>
          <SettingsPage />
        </MemoryRouter>
      </AuthContext.Provider>
    );

    expect(
      await screen.findByText("Akses terbatas untuk SuperAdmin dan ItOperator.")
    ).toBeInTheDocument();
    expect(
      screen.getByText("Akses terbatas untuk SuperAdmin.")
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Buat Token" })
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Tambah Grup" })
    ).not.toBeInTheDocument();
    const calledUrls = fetchMock.mock.calls.map(([url]) => String(url));
    expect(calledUrls.some((u) => u.includes("/enrollment-tokens"))).toBe(false);
    expect(calledUrls.some((u) => u.includes("/users"))).toBe(false);
    expect(calledUrls.some((u) => u.includes("/groups"))).toBe(true);
  });
});

describe("DeviceDetailPage silent poll resilience and route reset", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("keeps loaded shell jobs visible when a silent background poll fails", async () => {
    let jobCalls = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async (url: RequestInfo | URL) => {
        const href = String(url);
        if (href.endsWith("/devices/dev-1")) {
          return jsonResponse(sampleDevices[0]);
        }
        if (href.endsWith("/devices/dev-1/shell-jobs")) {
          jobCalls += 1;
          if (jobCalls === 1) {
            return jsonResponse([
              {
                id: "job-1",
                device_id: "dev-1",
                shell: "powershell",
                command: "Get-Date",
                status: "running",
                stdout: "Menunggu hasil...",
                created_at: "2026-12-30T03:00:00Z",
              },
            ]);
          }
          return jsonResponse({ message: "Gateway timeout" }, 502);
        }
        return jsonResponse({});
      })
    );

    render(
      <AuthContext.Provider value={mockAuth}>
        <MemoryRouter initialEntries={["/devices/dev-1"]}>
          <Routes>
            <Route path="/devices/:id" element={<DeviceDetailPage />} />
          </Routes>
        </MemoryRouter>
      </AuthContext.Provider>
    );

    expect(await screen.findByText(/Get-Date/)).toBeInTheDocument();

    await waitFor(
      () => {
        expect(
          screen.getByText(/Gagal memperbarui riwayat shell sementara/i)
        ).toBeInTheDocument();
      },
      { timeout: 3500 }
    );

    expect(screen.getByText(/Get-Date/)).toBeInTheDocument();
    expect(screen.getByText(/Menunggu hasil\.\.\./)).toBeInTheDocument();
  });

  it("resets device, jobs, and shell command input when route :id changes", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async (url: RequestInfo | URL) => {
        const href = String(url);
        if (href.endsWith("/devices/dev-1")) return jsonResponse(sampleDevices[0]);
        if (href.endsWith("/devices/dev-2")) return jsonResponse(sampleDevices[1]);
        if (href.endsWith("/devices/dev-1/shell-jobs")) {
          return jsonResponse([
            {
              id: "job-dev1",
              device_id: "dev-1",
              shell: "powershell",
              command: "hostname",
              status: "completed",
              stdout: "LAP-FIN-01",
              exit_code: 0,
              created_at: "2026-12-30T03:00:00Z",
            },
          ]);
        }
        if (href.endsWith("/devices/dev-2/shell-jobs")) return jsonResponse([]);
        return jsonResponse({});
      })
    );
    const user = userEvent.setup();

    render(
      <AuthContext.Provider value={mockAuth}>
        <MemoryRouter initialEntries={["/devices/dev-1"]}>
          <nav>
            <Link to="/devices/dev-2">Ke dev-2</Link>
          </nav>
          <Routes>
            <Route path="/devices/:id" element={<DeviceDetailPage />} />
          </Routes>
        </MemoryRouter>
      </AuthContext.Provider>
    );

    expect(
      await screen.findByRole("heading", { name: "LAP-FIN-01" })
    ).toBeInTheDocument();
    expect(await screen.findByText(/hostname/)).toBeInTheDocument();

    const cmdInput = screen.getByLabelText(/Command/i);
    await user.type(cmdInput, "whoami");
    expect(cmdInput).toHaveValue("whoami");

    await user.click(screen.getByRole("link", { name: "Ke dev-2" }));

    expect(
      await screen.findByRole("heading", { name: "LAP-OPS-02" })
    ).toBeInTheDocument();
    expect(screen.queryByText(/hostname/)).not.toBeInTheDocument();
    expect(screen.getByLabelText(/Command/i)).toHaveValue("");
  });

  it("disables shell submission with honest copy for offline devices and disables writes for Auditor", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async (url: RequestInfo | URL) => {
        const href = String(url);
        if (href.endsWith("/devices/dev-2")) return jsonResponse(sampleDevices[1]);
        if (href.endsWith("/devices/dev-1")) return jsonResponse(sampleDevices[0]);
        return jsonResponse([]);
      })
    );

    const { unmount } = render(
      <AuthContext.Provider value={mockAuth}>
        <MemoryRouter initialEntries={["/devices/dev-2"]}>
          <Routes>
            <Route path="/devices/:id" element={<DeviceDetailPage />} />
          </Routes>
        </MemoryRouter>
      </AuthContext.Provider>
    );

    expect(
      await screen.findByText(
        "Perangkat sedang offline. Perangkat harus online untuk menjalankan One-Shot PowerShell."
      )
    ).toBeInTheDocument();
    expect(screen.getByLabelText(/Command/i)).toBeDisabled();
    expect(
      screen.getByRole("button", { name: "Jalankan Command" })
    ).toBeDisabled();

    unmount();

    render(
      <AuthContext.Provider value={mockAuditorAuth}>
        <MemoryRouter initialEntries={["/devices/dev-1"]}>
          <Routes>
            <Route path="/devices/:id" element={<DeviceDetailPage />} />
          </Routes>
        </MemoryRouter>
      </AuthContext.Provider>
    );

    expect(
      await screen.findByText(/Akses baca saja untuk role Auditor/i)
    ).toBeInTheDocument();
    expect(screen.getByLabelText(/Command/i)).toBeDisabled();
    expect(
      screen.getByRole("button", { name: "Jalankan Command" })
    ).toBeDisabled();
    expect(
      screen.getByRole("button", { name: "Revoke Device" })
    ).toBeDisabled();
  });

  it("allows SuperAdmin/ItOperator to change device division group manually", async () => {
    const groups = [
      {
        id: "grp-fin",
        name: "Finance",
        description: null,
        is_system: false,
        device_count: 1,
        token_count: 1,
        created_at: "2026-12-30T00:00:00Z",
      },
    ];
    let patchBody: Record<string, unknown> | null = null;
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async (url: RequestInfo | URL, init?: RequestInit) => {
        const href = String(url);
        if (href.endsWith("/devices/dev-1/group") && init?.method === "PATCH") {
          patchBody = JSON.parse(String(init.body)) as Record<string, unknown>;
          return jsonResponse({
            ...sampleDevices[0],
            group_id: "grp-fin",
            group_name: "Finance",
          });
        }
        if (href.endsWith("/devices/dev-1")) return jsonResponse(sampleDevices[0]);
        if (href.endsWith("/groups")) return jsonResponse(groups);
        return jsonResponse([]);
      })
    );
    const user = userEvent.setup();

    render(
      <AuthContext.Provider value={mockAuth}>
        <MemoryRouter initialEntries={["/devices/dev-1"]}>
          <Routes>
            <Route path="/devices/:id" element={<DeviceDetailPage />} />
          </Routes>
        </MemoryRouter>
      </AuthContext.Provider>
    );

    const groupSelect = await screen.findByLabelText("Grup Divisi Perangkat");
    await waitFor(() =>
      expect(screen.getByRole("option", { name: "Finance" })).toBeInTheDocument()
    );
    await user.selectOptions(groupSelect, "grp-fin");
    await user.click(screen.getByRole("button", { name: "Simpan" }));

    expect(
      await screen.findByText("Grup divisi diperbarui ke Finance.")
    ).toBeInTheDocument();
    expect(patchBody).toEqual({ group_id: "grp-fin" });
  });
});

describe("Division groups auto-assign and filtering", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("supports inline new division group creation in enrollment token modal and Tanpa Grup filtering", async () => {
    const groupedDevices = [
      { ...sampleDevices[0], group_id: "grp-fin", group_name: "Finance" },
      { ...sampleDevices[1], group_id: null, group_name: null },
    ];
    const groups = [
      {
        id: "grp-fin",
        name: "Finance",
        description: null,
        is_system: false,
        device_count: 1,
        token_count: 1,
        created_at: "2026-12-30T00:00:00Z",
      },
    ];
    let createdPayload: Record<string, unknown> | null = null;
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async (url: RequestInfo | URL, init?: RequestInit) => {
        const href = String(url);
        if (href.includes("/enrollment-tokens") && init?.method === "POST") {
          createdPayload = JSON.parse(String(init.body)) as Record<string, unknown>;
          return jsonResponse(
            {
              id: "tok-hr",
              label: "Batch HR",
              token_prefix: "xtk_hr12",
              group_id: "grp-hr",
              group_name: "HR",
              max_uses: 10,
              used_count: 0,
              active: true,
              created_at: "2026-12-30T03:00:00Z",
              token: "xtk_hr_secret",
            },
            201
          );
        }
        if (href.includes("/groups")) return jsonResponse(groups);
        return jsonResponse(groupedDevices);
      })
    );
    const user = userEvent.setup();

    render(
      <AuthContext.Provider value={mockAuth}>
        <MemoryRouter>
          <DevicesPage />
        </MemoryRouter>
      </AuthContext.Provider>
    );

    expect(
      await screen.findByRole("button", { name: "Pilih LAP-FIN-01 untuk inspeksi" })
    ).toBeInTheDocument();

    // Filter to Tanpa Grup -> only LAP-OPS-02 remains.
    await user.selectOptions(
      screen.getByLabelText("Filter grup perangkat"),
      "__unassigned__"
    );
    expect(
      screen.queryByRole("button", { name: "Pilih LAP-FIN-01 untuk inspeksi" })
    ).not.toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Pilih LAP-OPS-02 untuk inspeksi" })
    ).toBeInTheDocument();

    // Open Create Token modal, choose Ya -> Buat grup divisi baru -> HR.
    await user.click(screen.getByRole("button", { name: "Tambah Device" }));
    await user.type(screen.getByLabelText("Label Token"), "Batch HR");
    await user.click(screen.getByLabelText(/Ya, otomatis masuk grup divisi/i));
    await user.selectOptions(
      screen.getByLabelText("Pilih Grup Divisi"),
      "__new_group__"
    );
    await user.type(screen.getByLabelText("Nama Grup Divisi Baru"), "HR");
    await user.click(
      screen.getByRole("button", { name: "Buat Enrollment Token" })
    );

    expect(await screen.findByText("Auto: HR")).toBeInTheDocument();
    expect(createdPayload).toMatchObject({
      label: "Batch HR",
      auto_assign_group: true,
      group_id: null,
      new_group_name: "HR",
    });
  });

  it("lists and creates division groups on SettingsPage", async () => {
    const groups: Array<{
      id: string;
      name: string;
      description: string | null;
      is_system: boolean;
      device_count: number;
      token_count: number;
      created_at: string;
    }> = [
      {
        id: "00000000-0000-0000-0000-000000000001",
        name: "Default",
        description: "Standard managed Windows endpoints",
        is_system: true,
        device_count: 0,
        token_count: 0,
        created_at: "2026-12-30T00:00:00Z",
      },
    ];
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async (url: RequestInfo | URL, init?: RequestInit) => {
        const href = String(url);
        if (href.endsWith("/groups") && init?.method === "POST") {
          const body = JSON.parse(String(init.body)) as { name: string };
          const created = {
            id: "grp-sales",
            name: body.name,
            description: null,
            is_system: false,
            device_count: 0,
            token_count: 0,
            created_at: "2026-12-30T03:00:00Z",
          };
          groups.push(created);
          return jsonResponse(created, 201);
        }
        if (href.endsWith("/groups")) return jsonResponse([...groups]);
        if (href.includes("/enrollment-tokens")) return jsonResponse([]);
        if (href.includes("/users")) return jsonResponse([]);
        return jsonResponse([]);
      })
    );
    const user = userEvent.setup();

    render(
      <AuthContext.Provider value={mockAuth}>
        <MemoryRouter>
          <SettingsPage />
        </MemoryRouter>
      </AuthContext.Provider>
    );

    expect(await screen.findByText("Default")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Hapus grup Default" })).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Tambah Grup" }));
    await user.type(screen.getByLabelText("Nama Grup Divisi"), "Sales");
    await user.click(screen.getByRole("button", { name: "Simpan Grup" }));

    expect(await screen.findByText("Sales")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Hapus grup Sales" })).toBeInTheDocument();
  });
});
