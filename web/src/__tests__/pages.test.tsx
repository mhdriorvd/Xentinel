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
      <MemoryRouter>
        <DevicesPage />
      </MemoryRouter>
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
      <MemoryRouter>
        <DevicesPage />
      </MemoryRouter>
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
      <MemoryRouter initialEntries={["/devices/dev-1"]}>
        <Routes>
          <Route path="/devices/:id" element={<DeviceDetailPage />} />
        </Routes>
      </MemoryRouter>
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
      <MemoryRouter initialEntries={["/devices/dev-1"]}>
        <nav>
          <Link to="/devices/dev-2">Ke dev-2</Link>
        </nav>
        <Routes>
          <Route path="/devices/:id" element={<DeviceDetailPage />} />
        </Routes>
      </MemoryRouter>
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
});
