import { describe, it, expect, vi, beforeEach } from "vitest";
import { useState } from "react";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { AppShell } from "../components/AppShell";
import { DataState } from "../components/DataState";
import { Modal } from "../components/Modal";
import { AuthContext, type AuthContextValue } from "../context/AuthContext";

const mockAuthValue: AuthContextValue = {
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

describe("AppShell navigation and accessibility", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(
          JSON.stringify({
            status: "ok",
            ram_used_mb: 1240,
            ram_total_mb: 6144,
            disk_used_gb: 14,
            disk_total_gb: 80,
            online_devices: 2,
            total_devices: 5,
          }),
          {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }
        )
      )
    );
  });

  function renderShell(initialPath = "/devices") {
    return render(
      <AuthContext.Provider value={mockAuthValue}>
        <MemoryRouter initialEntries={[initialPath]}>
          <AppShell>
            <div>Halaman aktif</div>
          </AppShell>
        </MemoryRouter>
      </AuthContext.Provider>
    );
  }

  it("renders 3 nav groups, labels Phase 2-4 destinations, and has no dead # links", async () => {
    renderShell("/devices");

    expect(screen.getByText("MONITOR")).toBeInTheDocument();
    expect(screen.getByText("CONTROL & AUDIT")).toBeInTheDocument();
    expect(screen.getByText("SYSTEM")).toBeInTheDocument();

    expect(
      screen.getByRole("link", { name: /User Activity/i })
    ).toHaveTextContent("Fase 2");
    expect(screen.getByRole("link", { name: /Policies/i })).toHaveTextContent(
      "Fase 3"
    );
    expect(
      screen.getByRole("link", { name: /Security Audit/i })
    ).toHaveTextContent("Fase 4");
    expect(screen.getByRole("link", { name: /IT Assets/i })).toHaveTextContent(
      "Fase 4"
    );

    const links = screen.getAllByRole("link");
    for (const link of links) {
      const href = link.getAttribute("href");
      expect(href).toBeTruthy();
      expect(href).not.toBe("#");
    }

    await waitFor(() => {
      expect(screen.getByText(/1240 MB/i)).toBeInTheDocument();
    });
  });

  it("toggles sidebar collapse with aria-expanded, retains focus, and keeps active marker", async () => {
    const user = userEvent.setup();
    renderShell("/devices");

    const toggle = screen.getByRole("button", { name: /Ciutkan navigasi/i });
    expect(toggle).toHaveAttribute("aria-expanded", "true");

    await user.click(toggle);

    const expandToggle = screen.getByRole("button", {
      name: /Perluas navigasi/i,
    });
    expect(expandToggle).toHaveAttribute("aria-expanded", "false");
    expect(expandToggle).toHaveFocus();

    const devicesLink = screen.getByRole("link", { name: "Devices" });
    expect(devicesLink).toHaveAttribute("aria-current", "page");
    expect(devicesLink).toHaveAttribute("data-active", "true");

    await user.click(expandToggle);
    expect(
      screen.getByRole("button", { name: /Ciutkan navigasi/i })
    ).toHaveFocus();
  });

  it("opens mobile drawer, traps Tab focus inside, closes on Escape, and returns focus", async () => {
    const user = userEvent.setup();
    renderShell("/");

    const openBtn = screen.getByRole("button", { name: /Buka menu navigasi/i });
    await user.click(openBtn);

    const dialog = screen.getByRole("dialog", {
      name: /Menu navigasi Xentinel/i,
    });
    expect(dialog).toBeInTheDocument();

    const closeBtn = screen.getByRole("button", {
      name: /Tutup menu navigasi/i,
    });
    await waitFor(() => {
      expect(closeBtn).toHaveFocus();
    });

    await user.keyboard("{Shift>}{Tab}{/Shift}");
    expect(dialog.contains(document.activeElement)).toBe(true);

    await user.tab();
    expect(dialog.contains(document.activeElement)).toBe(true);

    await user.keyboard("{Escape}");

    await waitFor(() => {
      expect(
        screen.queryByRole("dialog", { name: /Menu navigasi Xentinel/i })
      ).not.toBeInTheDocument();
    });
    expect(openBtn).toHaveFocus();
  });
});

describe("Modal focus management", () => {
  function ModalHarness() {
    const [open, setOpen] = useState(false);
    const [value, setValue] = useState("");
    return (
      <div>
        <button type="button" onClick={() => setOpen(true)}>
          Buka Modal
        </button>
        <Modal
          open={open}
          title="Form Token"
          onClose={() => setOpen(false)}
        >
          <label htmlFor="modal-token-input">Label</label>
          <input
            id="modal-token-input"
            value={value}
            onChange={(e) => setValue(e.target.value)}
          />
          <button type="button" onClick={() => setOpen(false)}>
            Simpan
          </button>
        </Modal>
      </div>
    );
  }

  it("preserves input focus across keystrokes when parent passes inline onClose", async () => {
    const user = userEvent.setup();
    render(<ModalHarness />);

    await user.click(screen.getByRole("button", { name: "Buka Modal" }));
    const input = screen.getByLabelText("Label");
    await user.click(input);
    await user.type(input, "Batch-Q1");

    expect(input).toHaveValue("Batch-Q1");
    expect(input).toHaveFocus();
  });

  it("traps Tab and Shift+Tab inside dialog boundaries", async () => {
    const user = userEvent.setup();
    render(<ModalHarness />);

    await user.click(screen.getByRole("button", { name: "Buka Modal" }));
    const closeBtn = screen.getByRole("button", { name: "Tutup dialog" });
    const saveBtn = screen.getByRole("button", { name: "Simpan" });

    await waitFor(() => {
      expect(closeBtn).toHaveFocus();
    });

    await user.keyboard("{Shift>}{Tab}{/Shift}");
    expect(saveBtn).toHaveFocus();

    await user.tab();
    expect(closeBtn).toHaveFocus();
  });
});

describe("DataState", () => {
  it("renders empty state with cause and action button", async () => {
    const user = userEvent.setup();
    const onAction = vi.fn();

    render(
      <DataState
        variant="empty"
        title="Belum ada laptop terdaftar."
        description="Unduh installer Windows dan jalankan dengan akun Administrator."
        actionLabel="Buat Enrollment Token"
        onAction={onAction}
      />
    );

    expect(screen.getByText("Belum ada laptop terdaftar.")).toBeInTheDocument();
    expect(
      screen.getByText(
        "Unduh installer Windows dan jalankan dengan akun Administrator."
      )
    ).toBeInTheDocument();

    await user.click(
      screen.getByRole("button", { name: "Buat Enrollment Token" })
    );
    expect(onAction).toHaveBeenCalledTimes(1);
  });

  it("renders loading state with status role and descriptive label", () => {
    render(
      <DataState variant="loading" title="Memuat status perangkat..." rows={3} />
    );

    const status = screen.getByRole("status");
    expect(status).toHaveTextContent("Memuat status perangkat...");
  });

  it("renders error state with alert role, cause, and retry action", async () => {
    const user = userEvent.setup();
    const onAction = vi.fn();

    render(
      <DataState
        variant="error"
        title="Koneksi ke server terputus."
        description="Server tidak merespons dalam batas waktu."
        actionLabel="Coba Lagi"
        onAction={onAction}
      />
    );

    const alert = screen.getByRole("alert");
    expect(alert).toHaveTextContent("Koneksi ke server terputus.");
    expect(alert).toHaveTextContent("Server tidak merespons dalam batas waktu.");

    await user.click(screen.getByRole("button", { name: "Coba Lagi" }));
    expect(onAction).toHaveBeenCalledTimes(1);
  });
});
