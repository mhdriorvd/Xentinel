import { useState, type FormEvent } from "react";
import { Navigate, useNavigate } from "react-router-dom";
import { SignIn, WarningCircle } from "@phosphor-icons/react";
import { api } from "../api/client";
import { useAuth } from "../context/AuthContext";

export function LoginPage() {
  const navigate = useNavigate();
  const { status, setUser } = useAuth();

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (status === "authenticated") {
    return <Navigate to="/" replace />;
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmedEmail = email.trim();
    if (!trimmedEmail || !password) {
      setError("Masukkan email dan password akun admin.");
      return;
    }

    setSubmitting(true);
    setError(null);
    try {
      const user = await api.login({ email: trimmedEmail, password });
      setUser(user);
      navigate("/", { replace: true });
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Login gagal. Periksa email, password, dan status server."
      );
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div
      className="min-h-screen w-full grid grid-cols-1 lg:grid-cols-[420px_1fr]"
      style={{ backgroundColor: "var(--color-background)" }}
    >
      <aside
        className="hidden lg:flex flex-col justify-between p-10"
        data-theme="navy"
        style={{
          backgroundColor: "var(--color-navy)",
          color: "var(--color-navy-text)",
          borderRight: "1px solid var(--color-navy-border)",
        }}
      >
        <div className="flex items-center gap-3">
          <img
            src="/brand/xentinel-logo-navy.svg"
            alt="Xentinel"
            width={36}
            height={36}
          />
          <span
            className="font-heading fs-4 font-bold"
            style={{
              color: "var(--color-on-primary)",
              letterSpacing: "0.08em",
            }}
          >
            XENTINEL
          </span>
        </div>

        <div className="flex flex-col gap-3">
          <p
            className="fs-1 font-semibold uppercase m-0"
            style={{
              color: "var(--color-navy-muted)",
              letterSpacing: "0.06em",
            }}
          >
            Operations Console
          </p>
          <p
            className="font-heading fs-5 font-semibold m-0"
            style={{ color: "var(--color-on-primary)" }}
          >
            Remote control, Live View, dan inventaris endpoint Windows Home &amp; Pro.
          </p>
          <p className="fs-3 m-0" style={{ color: "var(--color-navy-muted)" }}>
            Koneksi agen berjalan melalui outbound HTTPS/WSS port 443 dengan autentikasi kunci perangkat Ed25519.
          </p>
        </div>

        <div
          className="fs-1 font-mono-tabular"
          style={{ color: "var(--color-navy-muted)" }}
        >
          Phase 1 Core Remote MVP
        </div>
      </aside>

      <main className="flex items-center justify-center p-6 md:p-10">
        <div className="card-flat w-full max-w-md p-6 md:p-8 flex flex-col gap-6">
          <div className="flex items-center gap-3 lg:hidden">
            <img
              src="/brand/xentinel-logo-light.svg"
              alt="Xentinel"
              width={32}
              height={32}
            />
            <span
              className="font-heading fs-4 font-bold"
              style={{
                color: "var(--color-navy)",
                letterSpacing: "0.08em",
              }}
            >
              XENTINEL
            </span>
          </div>

          <div className="flex flex-col gap-2">
            <h1 className="fs-7 font-bold">Sign In ke Console</h1>
            <p
              className="fs-3 m-0"
              style={{ color: "var(--color-muted-foreground)" }}
            >
              Masuk dengan akun admin IT untuk mengelola perangkat Windows perusahaan.
            </p>
          </div>

          {error && (
            <div
              role="alert"
              className="flex items-start gap-2.5 p-3 rounded-md fs-2"
              style={{
                backgroundColor: "var(--color-destructive-bg)",
                color: "var(--color-destructive-text)",
              }}
            >
              <WarningCircle
                size={18}
                weight="regular"
                aria-hidden="true"
                className="shrink-0 mt-0.5"
              />
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={(e) => void handleSubmit(e)} className="flex flex-col gap-4" noValidate>
            <div className="flex flex-col gap-1.5">
              <label
                htmlFor="login-email"
                className="fs-3 font-medium"
                style={{ color: "var(--color-foreground)" }}
              >
                Email Admin
              </label>
              <input
                id="login-email"
                name="email"
                type="email"
                autoComplete="username"
                className="input-field"
                placeholder="admin@perusahaan.local"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                disabled={submitting}
                required
              />
            </div>

            <div className="flex flex-col gap-1.5">
              <label
                htmlFor="login-password"
                className="fs-3 font-medium"
                style={{ color: "var(--color-foreground)" }}
              >
                Password
              </label>
              <input
                id="login-password"
                name="password"
                type="password"
                autoComplete="current-password"
                className="input-field"
                placeholder="Masukkan password admin"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                disabled={submitting}
                required
              />
            </div>

            <button
              type="submit"
              className="btn btn-primary w-full mt-1"
              style={{ minHeight: 42 }}
              disabled={submitting}
            >
              <SignIn size={16} weight="regular" aria-hidden="true" />
              <span>{submitting ? "Memverifikasi kredensial..." : "Sign In ke Console"}</span>
            </button>
          </form>

          <p
            className="fs-1 m-0"
            style={{ color: "var(--color-muted-foreground)" }}
          >
            Sesi menggunakan cookie HTTP-only terverifikasi server. Hubungi SuperAdmin jika akun terkunci atau perlu reset akses.
          </p>
        </div>
      </main>
    </div>
  );
}
