import { Link } from "react-router-dom";
import { ArrowsClockwise } from "@phosphor-icons/react";

export function ReleasesStubPage() {
  return (
    <div className="flex flex-col gap-5 max-w-4xl w-full">
      <div className="flex items-center gap-2">
        <span className="badge badge-primary">Task 9</span>
      </div>

      <h1 className="fs-5 font-bold">Auto-Update Releases (Task 9)</h1>

      <section className="card-flat p-6 flex flex-col gap-4">
        <div className="flex items-start gap-3">
          <ArrowsClockwise
            size={20}
            weight="regular"
            aria-hidden="true"
            style={{ color: "var(--color-primary)", flexShrink: 0 }}
          />
          <div className="flex flex-col gap-2">
            <p
              className="fs-3 m-0"
              style={{ color: "var(--color-muted-foreground)" }}
            >
              Antarmuka unggah rilis agen bertanda tangan Ed25519 + SHA-256, rollout bertahap Deploy ke Canary, pemantauan status rollback 60 detik, dan Deploy ke Semua Device dibangun pada Task 9.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap gap-2 pt-2">
          <Link to="/devices" className="btn btn-primary no-underline">
            <span>Buka Devices</span>
          </Link>
          <Link to="/" className="btn btn-secondary no-underline">
            <span>Kembali ke Dashboard</span>
          </Link>
        </div>
      </section>
    </div>
  );
}

interface PhasePlaceholderProps {
  title: string;
  phase: string;
  description: string;
}

export function PhasePlaceholderPage({
  title,
  phase,
  description,
}: PhasePlaceholderProps) {
  return (
    <div className="flex flex-col gap-5 max-w-4xl w-full">
      <div className="flex items-center gap-2">
        <span className="badge badge-neutral">{phase}</span>
      </div>

      <h1 className="fs-5 font-bold">{title}</h1>

      <section className="card-flat p-6 flex flex-col gap-4">
        <p
          className="fs-3 m-0"
          style={{ color: "var(--color-muted-foreground)" }}
        >
          {description}
        </p>
        <div className="flex flex-wrap gap-2">
          <Link to="/devices" className="btn btn-primary no-underline">
            <span>Buka Devices (Fase 1)</span>
          </Link>
          <Link to="/" className="btn btn-secondary no-underline">
            <span>Kembali ke Dashboard</span>
          </Link>
        </div>
      </section>
    </div>
  );
}
