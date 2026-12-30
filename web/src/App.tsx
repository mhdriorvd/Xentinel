import { BrowserRouter, Link, Navigate, Route, Routes } from "react-router-dom";
import { AuthProvider, useAuth } from "./context/AuthContext";
import { AppShell } from "./components/AppShell";
import { DataState } from "./components/DataState";
import { LoginPage } from "./pages/LoginPage";
import { DashboardPage } from "./pages/DashboardPage";
import { DevicesPage } from "./pages/DevicesPage";
import { DeviceDetailPage } from "./pages/DeviceDetailPage";
import { AuditLogPage, SettingsPage } from "./pages/AuditSettingsPage";
import { RemoteConsolePage } from "./pages/RemoteConsolePage";
import { ReleasesPage } from "./pages/ReleasesPage";
import { PhasePlaceholderPage } from "./pages/StubPages";
import type { ReactNode } from "react";

function ProtectedLayout({
  children,
  fullscreen = false,
}: {
  children: ReactNode;
  fullscreen?: boolean;
}) {
  const { status, error, retry } = useAuth();

  if (status === "loading") {
    return (
      <div
        className="min-h-screen flex items-center justify-center p-6"
        style={{ backgroundColor: "var(--color-background)" }}
      >
        <div className="card-flat w-full max-w-md">
          <DataState
            variant="loading"
            title="Memeriksa sesi admin Xentinel..."
            rows={3}
          />
        </div>
      </div>
    );
  }

  if (status === "unauthenticated") {
    return <Navigate to="/login" replace />;
  }

  if (status === "error") {
    return (
      <div
        className="min-h-screen flex items-center justify-center p-6"
        style={{ backgroundColor: "var(--color-background)" }}
      >
        <div className="card-flat w-full max-w-lg">
          <DataState
            variant="error"
            title="Sesi admin belum dapat diverifikasi."
            description={
              error ??
              "Server Xentinel belum merespons. Pastikan layanan backend berjalan lalu coba lagi."
            }
            actionLabel="Coba Lagi"
            onAction={() => void retry()}
            secondaryAction={
              <Link to="/login" className="btn btn-secondary no-underline">
                Buka Halaman Sign In
              </Link>
            }
          />
        </div>
      </div>
    );
  }

  if (fullscreen) {
    return <>{children}</>;
  }

  return <AppShell>{children}</AppShell>;
}

export function AppRoutes() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route
        path="/"
        element={
          <ProtectedLayout>
            <DashboardPage />
          </ProtectedLayout>
        }
      />
      <Route
        path="/devices"
        element={
          <ProtectedLayout>
            <DevicesPage />
          </ProtectedLayout>
        }
      />
      <Route
        path="/devices/:id"
        element={
          <ProtectedLayout>
            <DeviceDetailPage />
          </ProtectedLayout>
        }
      />
      <Route
        path="/remote/:id"
        element={
          <ProtectedLayout fullscreen>
            <RemoteConsolePage />
          </ProtectedLayout>
        }
      />
      <Route
        path="/releases"
        element={
          <ProtectedLayout>
            <ReleasesPage />
          </ProtectedLayout>
        }
      />
      <Route
        path="/audit"
        element={
          <ProtectedLayout>
            <AuditLogPage />
          </ProtectedLayout>
        }
      />
      <Route
        path="/settings"
        element={
          <ProtectedLayout>
            <SettingsPage />
          </ProtectedLayout>
        }
      />
      <Route
        path="/activity"
        element={
          <ProtectedLayout>
            <PhasePlaceholderPage
              title="User Activity"
              phase="Fase 2"
              description="Monitoring aktivitas mouse, keyboard, idle, locked, aplikasi aktif, dan transfer file dijadwalkan pada Fase 2 setelah rilis MVP Remote Control terverifikasi pada laptop Canary."
            />
          </ProtectedLayout>
        }
      />
      <Route
        path="/policies"
        element={
          <ProtectedLayout>
            <PhasePlaceholderPage
              title="Policies"
              phase="Fase 3"
              description="Aturan USB & MTP Default-Deny Whitelist, pemblokiran aplikasi, dan filter DNS lokal (>1.000 domain) dijadwalkan pada Fase 3."
            />
          </ProtectedLayout>
        }
      />
      <Route
        path="/security-audit"
        element={
          <ProtectedLayout>
            <PhasePlaceholderPage
              title="Security Audit"
              phase="Fase 4"
              description="Pemeriksaan kepatuhan Windows Defender, Firewall, BitLocker, Windows Update, akun Admin Lokal baru, dan skor kepatuhan dijadwalkan pada Fase 4."
            />
          </ProtectedLayout>
        }
      />
      <Route
        path="/assets"
        element={
          <ProtectedLayout>
            <PhasePlaceholderPage
              title="IT Assets"
              phase="Fase 4"
              description="Inventaris aset lengkap dengan riwayat pemegang, masa garansi, departemen, dan export CSV dijadwalkan pada Fase 4. Inventaris hardware dasar saat ini tersedia di halaman Detail tiap perangkat."
            />
          </ProtectedLayout>
        }
      />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <AppRoutes />
      </BrowserRouter>
    </AuthProvider>
  );
}
