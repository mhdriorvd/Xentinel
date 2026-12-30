import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type ComponentType,
  type ReactNode,
} from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import {
  SquaresFour,
  Laptop,
  ChartLine,
  ShieldCheck,
  SlidersHorizontal,
  Package,
  ArrowsClockwise,
  Scroll,
  GearSix,
  List,
  X,
  CaretDoubleLeft,
  CaretDoubleRight,
  SignOut,
  ArrowClockwise,
  type IconProps,
} from "@phosphor-icons/react";
import { api, type VpsHealth } from "../api/client";
import { useAuth } from "../context/AuthContext";

interface NavItem {
  label: string;
  to: string;
  icon: ComponentType<IconProps>;
  phaseBadge?: string;
  matchPrefix?: string[];
}

interface NavGroup {
  heading: string;
  items: NavItem[];
}

const NAV_GROUPS: NavGroup[] = [
  {
    heading: "MONITOR",
    items: [
      { label: "Dashboard", to: "/", icon: SquaresFour },
      {
        label: "Devices",
        to: "/devices",
        icon: Laptop,
        matchPrefix: ["/devices/", "/remote/"],
      },
      {
        label: "User Activity",
        to: "/activity",
        icon: ChartLine,
        phaseBadge: "Fase 2",
      },
    ],
  },
  {
    heading: "CONTROL & AUDIT",
    items: [
      {
        label: "Policies",
        to: "/policies",
        icon: SlidersHorizontal,
        phaseBadge: "Fase 3",
      },
      {
        label: "Security Audit",
        to: "/security-audit",
        icon: ShieldCheck,
        phaseBadge: "Fase 4",
      },
      {
        label: "IT Assets",
        to: "/assets",
        icon: Package,
        phaseBadge: "Fase 4",
      },
    ],
  },
  {
    heading: "SYSTEM",
    items: [
      { label: "Auto-Update", to: "/releases", icon: ArrowsClockwise },
      { label: "Audit Log", to: "/audit", icon: Scroll },
      { label: "Settings", to: "/settings", icon: GearSix },
    ],
  },
];

function isNavActive(pathname: string, item: NavItem): boolean {
  if (item.to === "/") return pathname === "/";
  if (pathname === item.to) return true;
  if (item.matchPrefix) {
    return item.matchPrefix.some((prefix) => pathname.startsWith(prefix));
  }
  return false;
}

export function AppShell({ children }: { children: ReactNode }) {
  const location = useLocation();
  const navigate = useNavigate();
  const { user, logout } = useAuth();

  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [health, setHealth] = useState<VpsHealth | null>(null);
  const [healthState, setHealthState] = useState<"loading" | "ready" | "error">(
    "loading"
  );

  const mobileTriggerRef = useRef<HTMLButtonElement | null>(null);
  const mobileCloseRef = useRef<HTMLButtonElement | null>(null);

  const loadHealth = useCallback(async () => {
    setHealthState("loading");
    try {
      const data = await api.getVpsHealth();
      setHealth(data);
      setHealthState("ready");
    } catch {
      setHealth(null);
      setHealthState("error");
    }
  }, []);

  useEffect(() => {
    void loadHealth();
  }, [loadHealth]);

  useEffect(() => {
    setMobileOpen(false);
  }, [location.pathname]);

  useEffect(() => {
    if (!mobileOpen) return;

    const timer = window.setTimeout(() => {
      mobileCloseRef.current?.focus();
    }, 0);

    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") {
        event.preventDefault();
        setMobileOpen(false);
        mobileTriggerRef.current?.focus();
      }
    }

    window.addEventListener("keydown", handleKeyDown);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener("keydown", handleKeyDown);
    };
  }, [mobileOpen]);

  const closeMobileDrawer = useCallback(() => {
    setMobileOpen(false);
    mobileTriggerRef.current?.focus();
  }, []);

  const handleLogout = useCallback(async () => {
    await logout();
    navigate("/login", { replace: true });
  }, [logout, navigate]);

  const renderSidebarContent = (isCollapsedView: boolean, isMobile = false) => (
    <div
      className="flex flex-col h-full select-none"
      data-theme="navy"
      style={{
        backgroundColor: "var(--color-navy)",
        color: "var(--color-navy-text)",
      }}
    >
      <div
        className="flex items-center justify-between gap-2 px-3 shrink-0"
        style={{
          height: "var(--header-height)",
          borderBottom: "1px solid var(--color-navy-border)",
        }}
      >
        <Link
          to="/"
          className={`flex items-center gap-2.5 no-underline ${
            isCollapsedView ? "mx-auto" : "min-w-0"
          }`}
          aria-label="Xentinel Dashboard"
        >
          <img
            src="/brand/xentinel-logo-navy.svg"
            alt="Xentinel"
            width={28}
            height={28}
            className="shrink-0"
          />
          {!isCollapsedView && (
            <span
              className="font-heading fs-4 font-bold tracking-widest truncate"
              style={{
                color: "var(--color-on-primary)",
                letterSpacing: "0.08em",
              }}
            >
              XENTINEL
            </span>
          )}
        </Link>

        {isMobile ? (
          <button
            ref={mobileCloseRef}
            type="button"
            className="tap-target flex items-center justify-center rounded-md border-0 bg-transparent"
            style={{ color: "var(--color-navy-text)" }}
            aria-label="Tutup menu navigasi"
            onClick={closeMobileDrawer}
          >
            <X size={20} weight="regular" aria-hidden="true" />
          </button>
        ) : (
          !isCollapsedView && (
            <button
              type="button"
              className="flex items-center justify-center rounded-md border-0 bg-transparent shrink-0"
              style={{
                width: 32,
                height: 32,
                color: "var(--color-navy-muted)",
              }}
              aria-expanded={!collapsed}
              aria-label="Ciutkan navigasi"
              title="Ciutkan navigasi"
              onClick={() => setCollapsed(true)}
            >
              <CaretDoubleLeft size={16} weight="regular" aria-hidden="true" />
            </button>
          )
        )}
      </div>

      {!isMobile && isCollapsedView && (
        <div
          className="flex justify-center py-2"
          style={{ borderBottom: "1px solid var(--color-navy-border)" }}
        >
          <button
            type="button"
            className="flex items-center justify-center rounded-md border-0 bg-transparent"
            style={{
              width: 36,
              height: 36,
              color: "var(--color-navy-muted)",
            }}
            aria-expanded={!collapsed}
            aria-label="Perluas navigasi"
            title="Perluas navigasi"
            onClick={() => setCollapsed(false)}
          >
            <CaretDoubleRight size={16} weight="regular" aria-hidden="true" />
          </button>
        </div>
      )}

      <nav
        aria-label="Navigasi utama"
        className="flex-1 overflow-y-auto px-2 py-4 flex flex-col gap-5"
      >
        {NAV_GROUPS.map((group) => (
          <div key={group.heading} className="flex flex-col gap-1">
            {!isCollapsedView && (
              <div
                className="fs-1 px-3 pb-1 font-semibold uppercase"
                style={{
                  color: "var(--color-navy-muted)",
                  letterSpacing: "0.06em",
                }}
              >
                {group.heading}
              </div>
            )}
            {group.items.map((item) => {
              const active = isNavActive(location.pathname, item);
              const Icon = item.icon;
              return (
                <Link
                  key={item.to}
                  to={item.to}
                  className={`sidebar-nav-item ${
                    isCollapsedView ? "justify-center px-0" : "justify-between"
                  }`}
                  data-active={active ? "true" : "false"}
                  aria-current={active ? "page" : undefined}
                  aria-label={
                    isCollapsedView
                      ? item.label
                      : item.phaseBadge
                        ? `${item.label} (${item.phaseBadge})`
                        : item.label
                  }
                  title={
                    item.phaseBadge
                      ? `${item.label} (${item.phaseBadge})`
                      : item.label
                  }
                >
                  <span className="flex items-center gap-3 min-w-0">
                    <Icon
                      size={18}
                      weight="regular"
                      aria-hidden="true"
                      className="shrink-0"
                    />
                    {!isCollapsedView && (
                      <span className="truncate">{item.label}</span>
                    )}
                  </span>
                  {!isCollapsedView && item.phaseBadge && (
                    <span
                      className="fs-1 px-1.5 py-0.5 rounded shrink-0"
                      style={{
                        backgroundColor: "var(--color-navy-inset)",
                        color: "var(--color-navy-muted)",
                        border: "1px solid var(--color-navy-border)",
                      }}
                    >
                      {item.phaseBadge}
                    </span>
                  )}
                </Link>
              );
            })}
          </div>
        ))}
      </nav>

      <div
        className="px-3 py-3 shrink-0 flex flex-col gap-3"
        style={{
          borderTop: "1px solid var(--color-navy-border)",
          backgroundColor: "var(--color-navy-inset)",
        }}
      >
        {!isCollapsedView && (
          <div className="flex flex-col gap-1">
            <div className="flex items-center justify-between gap-2">
              <span
                className="fs-1 font-semibold uppercase"
                style={{
                  color: "var(--color-navy-muted)",
                  letterSpacing: "0.05em",
                }}
              >
                Status VPS
              </span>
              {healthState === "error" && (
                <button
                  type="button"
                  className="bg-transparent border-0 p-0 flex items-center"
                  style={{ color: "var(--color-navy-muted)" }}
                  aria-label="Muat ulang status VPS"
                  onClick={() => void loadHealth()}
                >
                  <ArrowClockwise
                    size={14}
                    weight="regular"
                    aria-hidden="true"
                  />
                </button>
              )}
            </div>

            {healthState === "loading" && (
              <p
                className="fs-1 m-0"
                style={{ color: "var(--color-navy-muted)" }}
              >
                Memuat status VPS...
              </p>
            )}

            {healthState === "error" && (
              <p
                className="fs-1 m-0"
                style={{ color: "var(--color-navy-muted)" }}
              >
                Status VPS tidak tersedia.
              </p>
            )}

            {healthState === "ready" && health && (
              <div className="flex flex-col gap-0.5 font-mono-tabular fs-1">
                <div className="flex items-center justify-between">
                  <span style={{ color: "var(--color-navy-muted)" }}>RAM</span>
                  <span style={{ color: "var(--color-navy-text)" }}>
                    {typeof health.ram_used_mb === "number" &&
                    typeof health.ram_total_mb === "number"
                      ? `${health.ram_used_mb} MB / ${health.ram_total_mb} MB`
                      : "-"}
                  </span>
                </div>
                <div className="flex items-center justify-between">
                  <span style={{ color: "var(--color-navy-muted)" }}>Disk</span>
                  <span style={{ color: "var(--color-navy-text)" }}>
                    {typeof health.disk_used_gb === "number" &&
                    typeof health.disk_total_gb === "number"
                      ? `${health.disk_used_gb}/${health.disk_total_gb} GB`
                      : "-"}
                  </span>
                </div>
                <div className="flex items-center justify-between">
                  <span style={{ color: "var(--color-navy-muted)" }}>
                    Online
                  </span>
                  <span style={{ color: "var(--color-navy-text)" }}>
                    {typeof health.online_devices === "number" &&
                    typeof health.total_devices === "number"
                      ? `${health.online_devices}/${health.total_devices} device`
                      : "-"}
                  </span>
                </div>
              </div>
            )}
          </div>
        )}

        <div
          className={`flex items-center gap-2 ${
            isCollapsedView ? "justify-center" : "justify-between"
          }`}
        >
          {!isCollapsedView && user && (
            <div className="min-w-0">
              <div
                className="fs-2 font-medium truncate"
                style={{ color: "var(--color-on-primary)" }}
              >
                {user.display_name}
              </div>
              <div
                className="fs-1 truncate"
                style={{ color: "var(--color-navy-muted)" }}
              >
                {user.role}
              </div>
            </div>
          )}
          <button
            type="button"
            className="flex items-center justify-center rounded-md border-0 bg-transparent shrink-0"
            style={{
              width: 34,
              height: 34,
              color: "var(--color-navy-text)",
            }}
            aria-label="Logout dari console"
            title="Logout"
            onClick={() => void handleLogout()}
          >
            <SignOut size={16} weight="regular" aria-hidden="true" />
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <div
      className="min-h-screen flex w-full"
      style={{ backgroundColor: "var(--color-background)" }}
    >
      <aside
        className="hidden md:block shrink-0 sticky top-0 h-screen transition-[width]"
        style={{
          width: collapsed ? "var(--sidebar-collapsed)" : "var(--sidebar-width)",
          transitionDuration: "var(--duration-fast)",
          borderRight: "1px solid var(--color-navy-border)",
        }}
      >
        {renderSidebarContent(collapsed, false)}
      </aside>

      {mobileOpen && (
        <div
          className="fixed inset-0 z-50 md:hidden flex"
          style={{ backgroundColor: "var(--color-backdrop)" }}
          onMouseDown={(event) => {
            if (event.target === event.currentTarget) {
              closeMobileDrawer();
            }
          }}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Menu navigasi Xentinel"
            className="h-full flex flex-col"
            style={{ width: "var(--sidebar-width)", maxWidth: "85vw" }}
          >
            {renderSidebarContent(false, true)}
          </div>
        </div>
      )}

      <div className="flex-1 flex flex-col min-w-0">
        <header
          className="md:hidden flex items-center justify-between gap-2 px-3 sticky top-0 z-30"
          data-theme="navy"
          style={{
            height: "var(--header-height)",
            backgroundColor: "var(--color-navy)",
            borderBottom: "1px solid var(--color-navy-border)",
            color: "var(--color-on-primary)",
          }}
        >
          <div className="flex items-center gap-2 min-w-0">
            <button
              ref={mobileTriggerRef}
              type="button"
              className="tap-target flex items-center justify-center rounded-md border-0 bg-transparent shrink-0"
              style={{ color: "var(--color-on-primary)" }}
              aria-label="Buka menu navigasi"
              aria-expanded={mobileOpen}
              onClick={() => setMobileOpen(true)}
            >
              <List size={22} weight="regular" aria-hidden="true" />
            </button>
            <img
              src="/brand/xentinel-logo-navy.svg"
              alt="Xentinel"
              width={24}
              height={24}
              className="shrink-0"
            />
            <span
              className="font-heading fs-4 font-bold truncate"
              style={{ letterSpacing: "0.08em" }}
            >
              XENTINEL
            </span>
          </div>

          <button
            type="button"
            className="tap-target flex items-center justify-center rounded-md border-0 bg-transparent shrink-0"
            style={{ color: "var(--color-navy-text)" }}
            aria-label="Logout"
            onClick={() => void handleLogout()}
          >
            <SignOut size={18} weight="regular" aria-hidden="true" />
          </button>
        </header>

        <main className="flex-1 min-w-0 p-4 md:p-6 overflow-x-hidden">
          {children}
        </main>
      </div>
    </div>
  );
}
