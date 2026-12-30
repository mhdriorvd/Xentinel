import { Link } from "react-router-dom";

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
