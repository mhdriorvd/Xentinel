import {
  DesktopTower,
  WarningCircle,
  ArrowClockwise,
} from "@phosphor-icons/react";
import type { ReactNode } from "react";

interface DataStateProps {
  variant: "empty" | "loading" | "error";
  title: string;
  description?: string;
  actionLabel?: string;
  onAction?: () => void;
  secondaryAction?: ReactNode;
  rows?: number;
  compact?: boolean;
}

export function DataState({
  variant,
  title,
  description,
  actionLabel,
  onAction,
  secondaryAction,
  rows = 3,
  compact = false,
}: DataStateProps) {
  if (variant === "loading") {
    return (
      <div
        role="status"
        aria-live="polite"
        className={`w-full ${compact ? "p-4" : "p-6"}`}
      >
        <p className="fs-2 mb-3" style={{ color: "var(--color-muted-foreground)" }}>
          {title}
        </p>
        <div className="flex flex-col gap-3" aria-hidden="true">
          {Array.from({ length: rows }).map((_, idx) => (
            <div
              key={idx}
              className="skeleton-line"
              style={{
                height: compact ? 28 : 40,
                width: idx % 2 === 0 ? "100%" : "92%",
              }}
            />
          ))}
        </div>
      </div>
    );
  }

  const isError = variant === "error";

  return (
    <div
      role={isError ? "alert" : undefined}
      className={`flex flex-col items-start gap-3 ${compact ? "p-4" : "p-6"}`}
    >
      <div
        className="flex items-center justify-center rounded-lg"
        style={{
          width: 40,
          height: 40,
          backgroundColor: isError
            ? "var(--color-destructive-bg)"
            : "var(--color-primary-soft)",
          color: isError
            ? "var(--color-destructive-text)"
            : "var(--color-primary-soft-text)",
        }}
      >
        {isError ? (
          <WarningCircle size={20} weight="regular" aria-hidden="true" />
        ) : (
          <DesktopTower size={20} weight="regular" aria-hidden="true" />
        )}
      </div>

      <div className="flex flex-col gap-1 max-w-xl">
        <p
          className="fs-4 font-heading font-semibold m-0"
          style={{ color: "var(--color-foreground)" }}
        >
          {title}
        </p>
        {description && (
          <p
            className="fs-3 m-0"
            style={{ color: "var(--color-muted-foreground)" }}
          >
            {description}
          </p>
        )}
      </div>

      {(actionLabel && onAction) || secondaryAction ? (
        <div className="flex flex-wrap items-center gap-2 pt-1">
          {actionLabel && onAction && (
            <button
              type="button"
              className={isError ? "btn btn-secondary" : "btn btn-primary"}
              onClick={onAction}
            >
              {isError && (
                <ArrowClockwise size={16} weight="regular" aria-hidden="true" />
              )}
              <span>{actionLabel}</span>
            </button>
          )}
          {secondaryAction}
        </div>
      ) : null}
    </div>
  );
}
