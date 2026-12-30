import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { ReleasesPage } from "../pages/ReleasesPage";
import { AuthContext, type AuthContextValue } from "../context/AuthContext";
import type { AdminRole } from "../api/client";

function makeAuth(role: AdminRole): AuthContextValue {
  return {
    status: "authenticated",
    user: {
      id: "adm-1",
      email: "admin@company.local",
      display_name: "Admin IT",
      role,
      active: true,
      created_at: "2026-12-30T00:00:00Z",
      last_login_at: "2026-12-30T03:00:00Z",
    },
    error: null,
    setUser: vi.fn(),
    retry: vi.fn(),
    logout: vi.fn().mockResolvedValue(undefined),
  };
}

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

const sampleRelease = {
  version: "0.2.0",
  sha256: "a".repeat(64),
  size_bytes: 2048,
  signature_b64: "b".repeat(88),
  channel: "canary" as const,
  created_by: "root@company.local",
  created_at: "2026-12-30T05:00:00Z",
  counts: {
    pending: 0,
    downloading: 0,
    updated: 1,
    rolled_back: 1,
    total: 2,
  },
  devices: [
    {
      device_id: "dev-1",
      hostname: "LAP-CANARY-01",
      group_name: "Canary",
      state: "updated" as const,
      detail: "post-update check-in confirmed",
      updated_at: "2026-12-30T05:01:00Z",
    },
    {
      device_id: "dev-2",
      hostname: "LAP-OPS-02",
      group_name: "Default",
      state: "rolled_back" as const,
      detail: "60s timeout",
      updated_at: "2026-12-30T05:02:00Z",
    },
  ],
};

describe("ReleasesPage", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("shows upload form and rollout modal workflow for SuperAdmin", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === "/api/v1/admin/releases" && (!init?.method || init.method === "GET")) {
        return jsonResponse([sampleRelease]);
      }
      if (url === "/api/v1/admin/releases/0.2.0/rollout" && init?.method === "POST") {
        return jsonResponse({ ...sampleRelease, channel: "stable" });
      }
      return jsonResponse({ error: "unexpected" }, 500);
    });
    vi.stubGlobal("fetch", fetchMock);
    const user = userEvent.setup();

    render(
      <AuthContext.Provider value={makeAuth("SuperAdmin")}>
        <MemoryRouter>
          <ReleasesPage />
        </MemoryRouter>
      </AuthContext.Provider>
    );

    expect(await screen.findByText("Unggah Signed Agent Release")).toBeInTheDocument();
    expect(screen.getByText("LAP-CANARY-01")).toBeInTheDocument();
    expect(screen.getByText("rolled_back")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Deploy ke Semua Device" }));
    expect(
      screen.getByRole("dialog", { name: "Deploy versi 0.2.0 ke Semua Device?" })
    ).toBeInTheDocument();

    await user.click(
      screen.getByRole("button", { name: "Konfirmasi Deploy ke Semua Device" })
    );

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/v1/admin/releases/0.2.0/rollout",
        expect.objectContaining({
          method: "POST",
          body: JSON.stringify({ target: "all" }),
        })
      );
    });
    expect(await screen.findByText("stable")).toBeInTheDocument();
  });

  it("renders read-only view without upload or deploy buttons for non-SuperAdmin", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(jsonResponse([sampleRelease]))
    );

    render(
      <AuthContext.Provider value={makeAuth("ItOperator")}>
        <MemoryRouter>
          <ReleasesPage />
        </MemoryRouter>
      </AuthContext.Provider>
    );

    expect(await screen.findByText(/Mode baca saja/i)).toBeInTheDocument();
    expect(screen.getByText("LAP-CANARY-01")).toBeInTheDocument();
    expect(screen.queryByText("Unggah Signed Agent Release")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Deploy ke Canary" })).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Deploy ke Semua Device" })
    ).not.toBeInTheDocument();
  });

  it("renders empty state when no releases exist", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse([])));

    render(
      <AuthContext.Provider value={makeAuth("Auditor")}>
        <MemoryRouter>
          <ReleasesPage />
        </MemoryRouter>
      </AuthContext.Provider>
    );

    expect(
      await screen.findByText("Belum ada rilis agen tersimpan.")
    ).toBeInTheDocument();
  });
});
