# Xentinel Phase 1 (Tahap 0, Remote Spike, & MVP Pengganti Remote) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build and verify the Phase 1 MVP of Xentinel (Tahap 0 setup, Remote Engine Spike, 100% custom Rust remote desktop + silent Live View + Mode 1 Floating Auto-Hide Bar, Auto-Approve Ed25519 Enrollment, Signed Auto-Update with 60s Rollback, One-Shot Remote PowerShell, basic hardware assets, and VPS Docker deployment) so IT can replace paid remote desktop software across ~50 Windows Home & Pro laptops.

**Architecture:** A 4-crate Rust Cargo workspace (`xentinel-protocol`, `xentinel-server`, `xentinel-service`, `xentinel-helper`) plus a React/TypeScript/Vite/Tailwind SPA (`web/`). On Windows endpoints, `xentinel-service` (`LocalSystem`, Session 0) maintains an outbound TLS/WSS port-443 connection, enforces auto-updates, runs one-shot PowerShell, and spawns `xentinel-helper` inside the active console or `Winlogon` desktop over an ACL-locked Named Pipe for DXGI dirty-tile capture and `SendInput` control. On the Indonesian VPS, `xentinel-server` (Axum + SQLx PostgreSQL 16 behind Caddy Auto-TLS) relays binary remote frames in memory without transcoding and serves the Cobalt Command Admin Web UI.

**Tech Stack:** Rust (`tokio`, `axum`, `sqlx`, `ed25519-dalek`, `argon2`, `windows`, `image`/`webp`), PostgreSQL 16, React 19 + TypeScript + Vite + Tailwind CSS + `@phosphor-icons/react`, Caddy 2 + Docker Compose (VPS), PowerShell (Windows installer packaging).

**Spec:** [PRD.md](../../../PRD.md) (v1.4) and [design.md](../../../design.md) (v2.0)

**Scope Note:** Phases 2 (Activity Monitoring, File Transfer, optional Tauri Side-Edge Dock), 3 (USB/MTP Default-Deny, App Blocking, Local DNS Filter >1,000 domains), and 4 (Full Defender Audit, Full Asset Lifecycle, Automated Backups) will each get their own follow-up plan after Phase 1 is verified on Canary laptops and rolled out so subsequent phases deploy remotely via Xentinel Auto-Update.

## Global Constraints

- **Endpoint OS:** Windows 10 (21H2+) and Windows 11, mixed **Home & Pro** (x86_64), Workgroup/standalone, Windows Defender only; zero GPO/Active Directory dependency.
- **Network & Budget:** Outbound HTTPS/WSS port 443 only; zero RustDesk or paid third-party remote dependency; target VPS is 1x Indonesian Linux VPS (`3 vCPU, 6 GB RAM, 80 GB NVMe`, Rp145.000/mo); Phase 1 developed and tested locally first (Opsi A: Rust + local PostgreSQL 16 + isolated Windows VM/spare laptop).
- **Resource Budgets:** Agent idle RAM `< 40 MB`, active remote RAM `< 95 MB`, idle CPU `< 1%`, active remote CPU `< 12%`, single Windows installer `< 15 MB`.
- **Security & Auth:** Auto-Approve Enrollment via token -> per-device Ed25519 keypair + BIOS Serial/MachineGuid deduplication -> immediate deletion of local `enrollment_token` post-enrollment -> WSS challenge-response auth -> per-device Revoke; `C:\ProgramData\Xentinel` ACL-locked to `SYSTEM` and `Administrators`; Ed25519 + SHA-256 verified auto-update with 60s automatic rollback without Admin login; immutable append-only `audit_logs`.
- **UI & Copy (`design.md` v2.0 + `antislop-ui` `during` mode):** Cobalt Command Modular (`#0B1F3A` Navy, `#2563EB` Cobalt, `#38BDF8` matte accent ONLY on active sidebar rail edge and Floating Bar notch); strict maximum **7 font-size tokens** (`--fs-1`..`--fs-7`: 12, 13, 14, 16, 20, 28, 32px); `Exo 2` + `IBM Plex Sans` + `JetBrains Mono` (`tabular-nums`); **Phosphor Icons** (`regular`) only; zero emojis; zero em dashes (`—`); zero AI buzzwords; Semi-English UI copywriting; flat cards (shadows ONLY on floating layers); static status dots (no endless pulse); 3 mandatory data states (Empty/Loading/Error); Mode 1 Floating Top Bar Auto-Hide (`transform`-only `220ms`/`160ms`, `prefers-reduced-motion`, `inert` when hidden, `Ctrl+Shift+X` and `Escape`); `Crosshair Nexus` SVGs from `assets/brand/`.
- **Engineering Discipline (`ponytail`):** Smallest complete solution, no speculative abstractions, unit/integration checks on non-trivial security/protocol/state logic, `shortcut: <limit>, <upgrade trigger>` comments on deliberate shortcuts.

## Review Focus

1. **Duplicate enrollment on agent/OS reinstall:** A laptop re-enrolling with the same `hardware_fingerprint` (BIOS Serial + MachineGuid) and a valid token must rotate its `public_key` on the existing `device_id` instead of creating a duplicate device entry (tested in Task 5).
2. **Revoked device reconnect attempt:** A laptop marked `revoked = true` attempting WSS connect with its old valid Ed25519 private key must be rejected immediately (`403` / WS close `4403`) before heartbeat or relay registration (tested in Task 5).
3. **Bad signature or crash-on-boot auto-update:** An update with a tampered signature/hash must fail before binary swap, and a newly swapped binary that fails server check-in within 60s must automatically roll back to the previous known-good binary and report `rolled_back` (tested in Task 9).
4. **Multi-monitor & negative virtual-desktop coordinates:** Mouse clicks on a secondary monitor with negative X/Y virtual coordinates or 150% DPI scaling must map accurately into Win32 `MOUSEEVENTF_VIRTUALDESK` `0..65535` space without underflow or offset (tested in Task 2).
5. **Orphaned capture stream on admin tab crash/disconnect:** When an admin WebSocket closes unexpectedly or hits idle timeout during Live View/Remote Control, the server must send `StopCapture` to the agent immediately and write the session end record to `audit_logs` (tested in Task 6).

---

## File Structure

- `.gitignore`: Ignores `target/`, `web/node_modules/`, `web/dist/`, `.env`, `*.key`, `*.pfx`, staging artifacts.
- `Cargo.toml`: Workspace manifest for the 4 Rust crates (`resolver = "2"`).
- `crates/xentinel-protocol/`:
  - `src/auth.rs`: Ed25519 key generation, challenge signing/verification, SHA-256 + Ed25519 release manifest verification.
  - `src/frames.rs`: Compact binary codec for dirty-tile screen frames (`TileFrameHeader`, `DirtyTile`) and remote input events (`RemoteInputEvent`: mouse move/button/wheel, keyboard scancode, special key).
  - `src/messages.rs`: Versioned JSON control messages (`EnrollRequest`, `EnrollResponse`, `AgentMessage`, `ServerMessage`, `HardwareInventory`, `ShellResult`, `UpdateStatus`).
- `crates/xentinel-server/`:
  - `migrations/0001_phase1_init.sql`: Tables `admins`, `admin_sessions`, `enrollment_tokens`, `device_groups`, `devices`, `audit_logs`, `agent_releases`, `device_update_status`, `shell_jobs`.
  - `src/main.rs`: Env config, PostgreSQL pool + auto-migrate, initial Super Admin bootstrap, Axum router + static SPA fallback.
  - `src/db.rs`: Focused SQLx repository functions for devices, tokens, releases, shell jobs, and append-only audit logs.
  - `src/auth.rs`: Argon2id password hashing/verify, HTTP-only signed/DB session cookies, login IP rate limiter, RBAC extractor (`SuperAdmin`, `ItOperator`, `Auditor`).
  - `src/routes_agent.rs`: `POST /api/v1/agent/enroll`, `GET /api/v1/agent/releases/:version/binary`.
  - `src/routes_admin.rs`: Admin REST routes (`/api/v1/admin/*`) for auth, dashboard summary, devices, revoke, enrollment tokens, shell jobs, releases/canary promote, audit logs, and VPS RAM/disk health.
  - `src/ws_hub.rs`: `GET /ws/agent` Ed25519 challenge-response handshake, online device registry, heartbeat tracking, command dispatch.
  - `src/remote_relay.rs`: `GET /ws/admin/remote/:device_id` zero-transcode binary relay bridging admin browser and agent, mode toggle (`LiveView` vs `RemoteControl`), idle/disconnect cleanup + audit logging.
- `crates/xentinel-helper/`:
  - `src/capture.rs`: DXGI Desktop Duplication with GDI `BitBlt` fallback, 64x64 dirty-tile change detector, adaptive JPEG/WebP tile encoder, monitor enumeration.
  - `src/input.rs`: Virtual-desktop coordinate normalization (`map_to_virtual_desktop`) and Win32 `SendInput` dispatcher for mouse and keyboard scancodes.
  - `src/main.rs`: Connects to `\\.\pipe\xentinel-ipc`, handles `StartCapture`/`StopCapture`/`SetQuality`/`InjectInput` loops.
- `crates/xentinel-service/`:
  - `src/config.rs`: Reads/writes `C:\ProgramData\Xentinel\config.json` and Ed25519 keypair, applies Windows DACL restricting directory to `SYSTEM` and `Administrators`.
  - `src/enroll.rs`: Collects BIOS Serial + `MachineGuid` hardware fingerprint, executes `POST /api/v1/agent/enroll`, deletes local `enrollment_token` on success.
  - `src/ws_client.rs`: Outbound WSS client (port 443, honors Windows system proxy), Ed25519 challenge signing, exponential backoff reconnect (`2s..30s`), local FIFO offline queue (100 MB cap).
  - `src/session_mgr.rs`: Monitors active console session and `Winlogon` (UAC/Lock Screen) desktop switches, creates ACL-secured Named Pipe, launches `xentinel-helper.exe` in active/Winlogon session (`CreateProcessAsUserW`), triggers `SendSAS` for `Ctrl+Alt+Del`.
  - `src/shell.rs`: Executes one-shot PowerShell/CMD commands with deterministic timeout and chunked stdout/stderr streaming.
  - `src/inventory.rs`: Collects hostname, OS edition (Home/Pro) + build, BIOS serial, manufacturer/model, CPU, RAM, disks, IP/MAC, uptime.
  - `src/updater.rs`: Downloads release binary, verifies Ed25519 + SHA-256 against embedded public key, performs atomic staging swap, enforces 60s post-restart check-in deadline with automatic rollback.
  - `src/main.rs`: Windows Service control handler (`windows-service` crate) + `--console` dev mode flag.
- `installer/`:
  - `build-installer.ps1`: Generates self-signed internal Root CA (if absent), signs `xentinel-service.exe` and `xentinel-helper.exe`, bundles pre-configured `xentinel-setup.exe` (self-extracting/PowerShell-wrapped installer) embedding `server_url`, `enrollment_token`, and Root CA.
  - `defender-setup-runbook.md`: 30-second IT procedure for Windows Defender Tamper Protection folder exclusions during initial Admin install.
- `deploy/`:
  - `Dockerfile.server`: Multi-stage Rust + Node build producing a minimal Linux server image bundling compiled `web/dist/`.
  - `docker-compose.yml`: Services `caddy`, `xentinel-server`, `postgres:16-alpine` tuned for 6 GB RAM VPS.
  - `Caddyfile`: Auto-TLS HTTPS/WSS port 443 reverse proxy.
- `web/`:
  - `src/styles/tokens.css`: Exact `:root` variables from `design.md` v2.0 (strict 7 font sizes).
  - `src/api/client.ts`: Typed REST client and binary WebSocket remote client.
  - `src/components/AppShell.tsx`: Collapsible 3-group Deep Navy Sidebar, mobile sheet with `Escape`, VPS health footer.
  - `src/components/FloatingRemoteBar.tsx`: Mode 1 Floating Top Bar Auto-Hide (`transform`-only `220ms`/`160ms`, left/center/right position, Pin/Auto-Hide, `Ctrl+Shift+X`, `inert`, white Popovers for Monitor, Special Keys, Quality, Quick Shell).
  - `src/components/DataState.tsx`: Empty, Loading (layout-matched skeleton), and Error states with Semi-English operational copy.
  - `src/pages/`: `LoginPage.tsx`, `DashboardPage.tsx`, `DevicesPage.tsx`, `RemoteConsolePage.tsx`, `DeviceDetailPage.tsx`, `ReleasesPage.tsx`, `AuditSettingsPage.tsx`.

---

### Task 1: Dev Toolchain Prerequisite, Git Init, Cargo Workspace, & `xentinel-protocol`

**Files:**
- Create: `.gitignore`
- Create: `Cargo.toml`
- Create: `crates/xentinel-protocol/Cargo.toml`
- Create: `crates/xentinel-protocol/src/lib.rs`
- Create: `crates/xentinel-protocol/src/auth.rs`
- Create: `crates/xentinel-protocol/src/frames.rs`
- Create: `crates/xentinel-protocol/src/messages.rs`

**Interfaces:**
- Consumes: None (root shared crate).
- Produces:
  - `xentinel_protocol::auth::{generate_keypair, sign_bytes, verify_signature, verify_release_manifest, ReleaseManifest}`
  - `xentinel_protocol::frames::{TileEncoding, DirtyTile, TileFrame, RemoteInputEvent, encode_tile_frame, decode_tile_frame, encode_input_event, decode_input_event}`
  - `xentinel_protocol::messages::{EnrollRequest, EnrollResponse, HardwareInventory, AgentMessage, ServerMessage, RemoteMode, QualityPreset, SpecialKey, UpdateState}`

- [ ] **Step 1: Verify local prerequisites (Tahap 0) and initialize Git repo**

Install Rust (`rustup` with `x86_64-pc-windows-msvc` + MSVC Build Tools) and PostgreSQL 16 native Windows if `rustc`/`psql` are not yet on PATH. Initialize Git in `c:\RIO\Xentinel`, add `.gitignore`, and commit baseline docs (`PRD.md`, `design.md`, `assets/brand/`).

Run: `rustc --version; cargo --version; git status`
Expected: `rustc 1.8x+`, `cargo 1.8x+`, clean working tree on `main`.

- [ ] **Step 2: Create workspace `Cargo.toml` and `crates/xentinel-protocol/Cargo.toml`**

Workspace lists `crates/xentinel-protocol` first (subsequent tasks add `xentinel-helper`, `xentinel-service`, `xentinel-server`). Dependencies for `xentinel-protocol`: `serde`, `serde_json`, `ed25519-dalek` (`rand_core`), `sha2`, `base64`, `uuid`, `chrono`, `thiserror`.

- [ ] **Step 3: Write failing unit tests for Ed25519 auth, manifest verification, and binary tile/input codecs**

In `crates/xentinel-protocol/src/auth.rs` and `frames.rs` `#[cfg(test)]` modules:
```rust
#[test]
fn challenge_sign_and_verify_roundtrip_and_rejects_tampering() {
    let (sk, pk) = generate_keypair();
    let nonce = b"challenge-nonce-32-bytes-minimum";
    let sig = sign_bytes(&sk, nonce);
    assert!(verify_signature(&pk, nonce, &sig).is_ok());
    assert!(verify_signature(&pk, b"wrong-nonce", &sig).is_err());
}

#[test]
fn release_manifest_rejects_sha256_or_signature_mismatch() {
    let (sk, pk) = generate_keypair();
    let payload = b"fake-agent-binary";
    let sha = sha256_hex(payload);
    let mut manifest = ReleaseManifest::signed("1.0.1", &sha, payload.len() as u64, &sk);
    assert!(verify_release_manifest(&manifest, payload, &pk).is_ok());
    assert!(verify_release_manifest(&manifest, b"tampered-binary", &pk).is_err());
    manifest.version = "1.0.2".into();
    assert!(verify_release_manifest(&manifest, payload, &pk).is_err());
}

#[test]
fn dirty_tile_frame_and_input_event_binary_roundtrip() {
    let frame = TileFrame {
        seq: 42,
        monitor_id: 0,
        screen_w: 1920,
        screen_h: 1080,
        encoding: TileEncoding::Jpeg,
        tiles: vec![DirtyTile { x: 64, y: 128, w: 64, h: 64, data: vec![1, 2, 3, 4] }],
    };
    let bytes = encode_tile_frame(&frame).unwrap();
    let decoded = decode_tile_frame(&bytes).unwrap();
    assert_eq!(decoded, frame);

    let ev = RemoteInputEvent::MouseMove { norm_x: 32768, norm_y: 16384, monitor_id: 0 };
    let ev_bytes = encode_input_event(&ev).unwrap();
    assert_eq!(decode_input_event(&ev_bytes).unwrap(), ev);
}
```

- [ ] **Step 4: Run test to verify it fails**

Run: `cargo test -p xentinel-protocol`
Expected: FAIL (unimplemented functions/types).

- [ ] **Step 5: Implement `auth.rs`, `frames.rs`, and `messages.rs`**

Use compact little-endian binary framing in `frames.rs` (1-byte packet tag: `0x01` TileFrame, `0x02` InputEvent; bounded tile count/length checks to prevent OOM on malformed packets). Sign canonical JSON/delimited fields `(version, sha256, size_bytes)` in `auth.rs`. Define serde-tagged `AgentMessage` and `ServerMessage` enums in `messages.rs`.

- [ ] **Step 6: Run tests to verify they pass**

Run: `cargo test -p xentinel-protocol`
Expected: PASS (all unit tests green).

- [ ] **Step 7: Commit**

```bash
git add .gitignore Cargo.toml Cargo.lock crates/xentinel-protocol
git commit -m "chore: init workspace and implement xentinel-protocol crate"
```

---

### Task 2: Remote Spike Part A (`xentinel-helper`: DXGI/GDI Dirty-Tile Capture & `SendInput`)

**Files:**
- Modify: `Cargo.toml` (add `crates/xentinel-helper`)
- Create: `crates/xentinel-helper/Cargo.toml`
- Create: `crates/xentinel-helper/src/capture.rs`
- Create: `crates/xentinel-helper/src/input.rs`
- Create: `crates/xentinel-helper/src/main.rs`

**Interfaces:**
- Consumes: `xentinel_protocol::frames::{TileFrame, DirtyTile, TileEncoding, RemoteInputEvent, encode_tile_frame, decode_input_event}`
- Produces:
  - `xentinel_helper::capture::{MonitorRect, ScreenCapturer, diff_dirty_tiles(prev: &[u8], curr: &[u8], width: u32, height: u32, tile_size: u32) -> Vec<(u16, u16, u16, u16)>}`
  - `xentinel_helper::input::{VirtualDesktopBounds, map_to_virtual_desktop(monitor: MonitorRect, virtual_bounds: VirtualDesktopBounds, norm_x: u16, norm_y: u16) -> (i32, i32), inject_input(ev: &RemoteInputEvent, monitors: &[MonitorRect], bounds: VirtualDesktopBounds) -> anyhow::Result<()>}`
  - Binary `xentinel-helper.exe` accepting `--pipe <pipe_name>` (default `\\.\pipe\xentinel-ipc`) and `--selftest-capture` (captures 1 frame and prints resolution/size for verification).

- [ ] **Step 1: Write failing unit tests for dirty-tile diffing and negative multi-monitor virtual-desktop mapping (Review Focus #4)**

In `crates/xentinel-helper/src/capture.rs` and `input.rs`:
```rust
#[test]
fn dirty_tile_diff_only_emits_changed_64px_blocks() {
    let prev = vec![0u8; 128 * 128 * 4];
    let mut curr = prev.clone();
    // Mutate one pixel inside tile (64, 64)
    let idx = ((70 * 128) + 70) * 4;
    curr[idx] = 255;
    let dirty = diff_dirty_tiles(&prev, &curr, 128, 128, 64);
    assert_eq!(dirty, vec![(64, 64, 64, 64)]);
}

#[test]
fn map_to_virtual_desktop_handles_negative_secondary_monitor_and_dpi() {
    // Secondary monitor to the left of primary: x = -1920..0, y = 0..1080
    // Virtual desktop spans x = -1920..1920 (w=3840), y = 0..1080 (h=1080)
    let secondary = MonitorRect { id: 1, left: -1920, top: 0, width: 1920, height: 1080 };
    let vbounds = VirtualDesktopBounds { left: -1920, top: 0, width: 3840, height: 1080 };
    // Center of secondary monitor (norm_x=32768, norm_y=32768) => virtual x=-960 => 25% of 65535 ~= 16384
    let (vx, vy) = map_to_virtual_desktop(secondary, vbounds, 32768, 32768);
    assert!((vx - 16384).abs() <= 2);
    assert!((vy - 32768).abs() <= 2);
    // Top-left edge clamps cleanly to 0, never underflows
    assert_eq!(map_to_virtual_desktop(secondary, vbounds, 0, 0), (0, 0));
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p xentinel-helper`
Expected: FAIL (crate/functions not defined).

- [ ] **Step 3: Implement `capture.rs` (DXGI Desktop Duplication + GDI fallback + dirty-tile JPEG encoder) and `input.rs` (`SendInput`)**

Implement `ScreenCapturer` using `windows` crate DXGI `IDXGIOutputDuplication` with automatic GDI `BitBlt` fallback on `DXGI_ERROR_ACCESS_LOST` / locked desktop. Encode changed 64x64 tiles (or merged dirty rects) as JPEG (`image` crate, quality `55` low / `75` auto / `88` high-text) and expose `MonitorRect` enumeration via `EnumDisplayMonitors`. Implement `SendInput` with `MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK` and `KEYEVENTF_SCANCODE`. Mark `shortcut: JPEG dirty-tiles for Phase 1, upgrade to WebP/H.264 in Phase 2 if WAN bandwidth exceeds 600 KB/s`.

- [ ] **Step 4: Run unit tests and local screen capture selftest**

Run: `cargo test -p xentinel-helper; cargo run -p xentinel-helper -- --selftest-capture`
Expected: Unit tests PASS; selftest outputs captured monitor dimensions and compressed frame bytes without error.

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml Cargo.lock crates/xentinel-helper
git commit -m "feat(helper): implement DXGI/GDI dirty-tile capture and SendInput engine"
```

---

### Task 3: Remote Spike Part B (ACL Named Pipe Bridge & Local Loopback Spike Proof)

**Files:**
- Modify: `Cargo.toml` (add `crates/xentinel-service`)
- Create: `crates/xentinel-service/Cargo.toml`
- Create: `crates/xentinel-service/src/session_mgr.rs`
- Create: `crates/xentinel-service/src/main.rs`
- Modify: `crates/xentinel-helper/src/main.rs` (wire Named Pipe client loop)

**Interfaces:**
- Consumes: `xentinel_protocol::frames::*`, `xentinel-helper.exe`
- Produces:
  - `xentinel_service::session_mgr::{HelperBridge, HelperCommand, build_pipe_security_sddl() -> &'static str, send_sas() -> anyhow::Result<()>}`
  - Length-prefixed binary IPC framing over `\\.\pipe\xentinel-ipc` with SDDL `D:(A;;GA;;;SY)(A;;GA;;;BA)` when running as `SYSTEM` (and current-user SID in `--console` dev mode).

- [ ] **Step 1: Write failing test for length-prefixed Named Pipe IPC framing and SDDL policy**

In `crates/xentinel-service/src/session_mgr.rs`:
```rust
#[tokio::test]
async fn named_pipe_bridge_transfers_tile_frames_and_input_events() {
    let pipe = format!(r"\\.\pipe\xentinel-test-{}", uuid::Uuid::new_v4());
    // Spawn mock pipe server + client using exact length-prefixed framing
    // Verify TileFrame and RemoteInputEvent arrive intact and reject frames > 8 MiB
}

#[test]
fn pipe_sddl_restricts_access_to_system_and_admins() {
    let sddl = build_pipe_security_sddl();
    assert!(sddl.contains("SY"));
    assert!(sddl.contains("BA"));
    assert!(!sddl.contains("WD")); // Never Everyone
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p xentinel-service session_mgr`
Expected: FAIL.

- [ ] **Step 3: Implement `session_mgr.rs` and `xentinel-helper/src/main.rs` Named Pipe loop**

Implement `HelperBridge` using Tokio Windows Named Pipe (`tokio::net::windows::named_pipe`) with 4-byte little-endian length framing (8 MiB max cap). In `SYSTEM` mode, query active console session (`WTSGetActiveConsoleSessionId`), detect desktop switch (`OpenInputDesktop` -> `Default` vs `Winlogon`), launch `xentinel-helper.exe` via `CreateProcessAsUserW` (with `SYSTEM` token on `Winlogon` desktop so UAC/Lock Screen stay controllable!), and expose `send_sas()` calling `SendSAS(FALSE)` from `sas.dll` for `Ctrl+Alt+Del`. In `--console` dev mode, spawn `xentinel-helper.exe` directly in the current desktop session for easy local debugging.

- [ ] **Step 4: Run tests and Spike verification**

Run: `cargo test -p xentinel-service session_mgr`
Expected: PASS. Verify local `--console` spike starts `xentinel-helper.exe`, streams live dirty tiles over Named Pipe, and stops capture cleanly when idle (CPU drops to `< 1%`).

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml Cargo.lock crates/xentinel-service crates/xentinel-helper
git commit -m "feat(service): add ACL Named Pipe IPC bridge and session/Winlogon manager"
```

---

### Task 4: Server Foundation (`xentinel-server`: PostgreSQL 16 Schema, Admin Auth/RBAC, & Immutable Audit Logs)

**Files:**
- Modify: `Cargo.toml` (add `crates/xentinel-server`)
- Create: `crates/xentinel-server/Cargo.toml`
- Create: `crates/xentinel-server/migrations/0001_phase1_init.sql`
- Create: `crates/xentinel-server/src/main.rs`
- Create: `crates/xentinel-server/src/db.rs`
- Create: `crates/xentinel-server/src/auth.rs`
- Create: `crates/xentinel-server/src/routes_admin.rs`

**Interfaces:**
- Consumes: `xentinel_protocol::messages::*`
- Produces:
  - `xentinel_server::auth::{AdminRole, AuthAdmin, hash_password, verify_password, require_role}`
  - `xentinel_server::db::{Db, append_audit_log}`
  - Endpoints: `POST /api/v1/admin/login`, `POST /api/v1/admin/logout`, `GET /api/v1/admin/me`, `GET /api/v1/admin/audit-logs`, `GET /api/v1/admin/health/vps`, `GET/POST /api/v1/admin/users` (SuperAdmin only).

- [ ] **Step 1: Write failing integration/unit tests for Argon2id auth, RBAC enforcement, login rate-limiting, and append-only audit logs**

In `crates/xentinel-server/tests/auth_rbac.rs`:
```rust
#[tokio::test]
async fn auditor_cannot_create_tokens_or_revoke_devices_and_login_rate_limits() {
    // 1. Verify hash_password / verify_password with Argon2id
    // 2. Verify Auditor session receives 403 on POST /api/v1/admin/enrollment-tokens
    // 3. Verify 6 rapid failed logins from same IP return 429 Too Many Requests
    // 4. Verify append_audit_log inserts row and no DELETE endpoint exists on /api/v1/admin/audit-logs
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p xentinel-server --test auth_rbac`
Expected: FAIL.

- [ ] **Step 3: Create `0001_phase1_init.sql` and implement `db.rs`, `auth.rs`, `routes_admin.rs`, `main.rs`**

Schema includes: `admins` (`id`, `email`, `password_hash`, `role` CHECK `super_admin|it_operator|auditor`, `totp_secret`), `admin_sessions` (`token_hash`, `admin_id`, `expires_at`), `device_groups` (seed `Default` and `Canary`), `enrollment_tokens` (`id`, `token_hash`, `group_id`, `max_uses`, `used_count`, `expires_at`, `revoked`), `devices` (`id`, `hardware_fingerprint` UNIQUE, `public_key`, `hostname`, `os_edition`, `os_build`, `agent_version`, `group_id`, `revoked`, `last_seen_at`, `inventory_json`), `audit_logs` (`id`, `admin_id`, `device_id`, `action`, `details_json`, `created_at`), `agent_releases` (`version` PK, `sha256`, `size_bytes`, `signature_b64`, `channel`, `file_path`, `created_at`), `device_update_status`, `shell_jobs`.
Store admin session in `HttpOnly; SameSite=Lax; Secure` cookie (when TLS). Bootstrap initial Super Admin from env `XENTINEL_INIT_ADMIN_EMAIL` + `XENTINEL_INIT_ADMIN_PASSWORD` if `admins` table is empty. Add `/api/v1/admin/health/vps` reading real host RAM and disk usage via `sysinfo`.

- [ ] **Step 4: Run tests against local PostgreSQL 16**

Run: `cargo test -p xentinel-server --test auth_rbac`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml Cargo.lock crates/xentinel-server
git commit -m "feat(server): add Postgres schema, Argon2id auth, RBAC, and audit logs"
```

---

### Task 5: Auto-Approve Enrollment, Device Revocation, Outbound WSS Hub, & Offline Queue

**Files:**
- Create: `crates/xentinel-server/src/routes_agent.rs`
- Create: `crates/xentinel-server/src/ws_hub.rs`
- Modify: `crates/xentinel-server/src/routes_admin.rs` (add enrollment token CRUD, device list/detail, `POST /api/v1/admin/devices/:id/revoke`)
- Create: `crates/xentinel-service/src/config.rs`
- Create: `crates/xentinel-service/src/enroll.rs`
- Create: `crates/xentinel-service/src/ws_client.rs`

**Interfaces:**
- Consumes: `xentinel_protocol::{auth, messages}`, `xentinel_server::{db, auth}`
- Produces:
  - Server endpoints: `POST /api/v1/agent/enroll`, `GET /ws/agent`, `POST/GET/DELETE /api/v1/admin/enrollment-tokens`, `GET /api/v1/admin/devices`, `POST /api/v1/admin/devices/:id/revoke`
  - `xentinel_server::ws_hub::{AgentHub, send_to_device(device_id, ServerMessage)}`
  - `xentinel_service::config::{AgentConfig, save_and_strip_enrollment_token}`
  - `xentinel_service::ws_client::{OfflineQueue, run_ws_loop}`

- [ ] **Step 1: Write failing tests covering Auto-Approve enrollment, token deletion, reinstall deduplication (Review Focus #1), revoked device rejection (Review Focus #2), and offline FIFO queue cap**

In `crates/xentinel-server/tests/enrollment_and_ws.rs` and `crates/xentinel-service/src/ws_client.rs`:
```rust
#[tokio::test]
async fn enroll_deduplicates_by_hardware_fingerprint_and_rotates_pubkey() {
    // Enroll fingerprint "BIOS-123|GUID-AAA" with pk1 -> returns device_id_1
    // Re-enroll same fingerprint with pk2 and valid token -> returns SAME device_id_1, updates public_key=pk2, devices count remains 1
}

#[tokio::test]
async fn revoked_device_cannot_complete_ws_challenge_handshake() {
    // Enroll device -> admin calls POST /api/v1/admin/devices/:id/revoke
    // Device connects to /ws/agent and signs challenge with valid sk -> rejected with close code 4403
}

#[test]
fn enrollment_deletes_token_from_local_config_and_offline_queue_enforces_fifo_cap() {
    // Verify save_and_strip_enrollment_token sets enrollment_token = None on disk
    // Verify OfflineQueue drops oldest entries once max_bytes cap is exceeded
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p xentinel-server --test enrollment_and_ws; cargo test -p xentinel-service ws_client`
Expected: FAIL.

- [ ] **Step 3: Implement enrollment, WSS challenge-response hub, and agent `config.rs`/`enroll.rs`/`ws_client.rs`**

In `routes_agent.rs`: validate SHA-256 hashed `enrollment_token` (active, unexpired, `used_count < max_uses`), upsert `devices` on `hardware_fingerprint` conflict (rotating `public_key` and un-revoking only if token valid), increment `used_count`, log `device_enrolled`.
In `ws_hub.rs`: on `/ws/agent` connect with `device_id`, verify device exists and `!revoked`, send random 32-byte `Challenge { nonce }`, verify Ed25519 signature against stored `public_key`, mark online, track 30s heartbeat (offline after 90s silence). On admin revoke, immediately drop any live WS handle for that `device_id`.
In `xentinel-service`: read BIOS Serial + Windows `MachineGuid` (`HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`), generate Ed25519 keypair, enroll via HTTPS, strip `enrollment_token` from `C:\ProgramData\Xentinel\config.json`, apply Windows DACL (`SYSTEM` + `Administrators` only), run WSS loop with exponential backoff (`2s -> 4s -> 8s -> 16s -> 30s`) and file-backed FIFO `OfflineQueue` (100 MB cap).

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p xentinel-server --test enrollment_and_ws; cargo test -p xentinel-service`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/xentinel-server crates/xentinel-service
git commit -m "feat: add Auto-Approve Ed25519 enrollment, WSS hub, revocation, and offline queue"
```

---

### Task 6: Zero-Transcode Binary Remote Relay, UAC/`SendSAS`, One-Shot Remote PowerShell, & Basic Hardware Inventory

**Files:**
- Create: `crates/xentinel-server/src/remote_relay.rs`
- Modify: `crates/xentinel-server/src/routes_admin.rs` (add `POST /api/v1/admin/devices/:id/shell`, `GET /api/v1/admin/devices/:id/shell-jobs`)
- Create: `crates/xentinel-service/src/shell.rs`
- Create: `crates/xentinel-service/src/inventory.rs`
- Modify: `crates/xentinel-service/src/ws_client.rs` (wire remote session start/stop, mode switch, `SendSAS`, shell dispatch, periodic inventory push)

**Interfaces:**
- Consumes: `xentinel_server::ws_hub::AgentHub`, `xentinel_service::session_mgr::HelperBridge`, `xentinel_protocol::frames::*`
- Produces:
  - Endpoint `GET /ws/admin/remote/:device_id?mode=live|control` (authenticated `SuperAdmin`/`ItOperator` only; binary frames pass through untouched; JSON text frames toggle `LiveView`/`RemoteControl`, select monitor, set quality, or trigger `SpecialKey::CtrlAltDel`).
  - `xentinel_service::shell::run_oneshot_command(shell: ShellKind, command: &str, timeout_secs: u64, on_chunk: impl FnMut(StreamChunk)) -> ShellOutput`
  - `xentinel_service::inventory::collect_hardware_inventory() -> HardwareInventory`

- [ ] **Step 1: Write failing tests for orphan session StopCapture cleanup (Review Focus #5), Auditor 403 on remote relay, and one-shot PowerShell timeout**

In `crates/xentinel-server/tests/remote_relay.rs` and `crates/xentinel-service/src/shell.rs`:
```rust
#[tokio::test]
async fn admin_disconnect_sends_stop_capture_and_writes_audit_log() {
    // Connect mock agent + SuperAdmin to /ws/admin/remote/:id?mode=live
    // Verify StartCapture sent to agent -> relay binary TileFrame bytes unchanged
    // Drop admin WS abruptly -> assert agent receives StopCapture within 1s
    // Assert audit_logs contains both remote_session_start and remote_session_end
}

#[tokio::test]
async fn auditor_role_is_blocked_from_remote_and_shell() {
    // Assert Auditor receives 403 on /ws/admin/remote/:id and /api/v1/admin/devices/:id/shell
}

#[tokio::test]
async fn oneshot_shell_enforces_timeout_and_captures_exit_code() {
    let ok = run_oneshot_command(ShellKind::PowerShell, "Write-Output 'xentinel-ok'", 10, |_| {}).await.unwrap();
    assert_eq!(ok.exit_code, 0);
    assert!(ok.stdout.contains("xentinel-ok"));

    let timed = run_oneshot_command(ShellKind::PowerShell, "Start-Sleep -Seconds 5", 1, |_| {}).await.unwrap();
    assert!(timed.timed_out);
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p xentinel-server --test remote_relay; cargo test -p xentinel-service shell`
Expected: FAIL.

- [ ] **Step 3: Implement `remote_relay.rs`, `shell.rs`, and `inventory.rs`**

In `remote_relay.rs`: enforce one active interactive control owner per device, drop incoming `RemoteInputEvent` packets when session mode is `LiveView`, log mode escalations (`live -> control`), run a 15-minute idle timeout, and guarantee `StopCapture` + `remote_session_end` audit log via a drop guard.
In `shell.rs`: spawn `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command <cmd>` (or `cmd.exe /C`), stream stdout/stderr chunks capped at 2 MiB, kill process tree on timeout.
In `inventory.rs`: query WMI/Win32/sysinfo for hostname, OS edition (distinguishing Home vs Pro via `GetProductInfo` / Registry `EditionID`), OS build, BIOS serial, manufacturer/model, CPU, total RAM, disks (total/free), IPv4/MAC, uptime, and send on connect + every 6 hours.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p xentinel-server --test remote_relay; cargo test -p xentinel-service`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/xentinel-server crates/xentinel-service
git commit -m "feat: add binary remote relay with orphan cleanup, oneshot PowerShell, and hardware inventory"
```

---

### Task 7: Website Admin Shell & Cobalt Command Pages (`web/` — `design.md` v2.0 + `antislop-ui` `during` mode)

**Files:**
- Create: `web/package.json`, `web/tsconfig.json`, `web/vite.config.ts`, `web/index.html`
- Create: `web/src/styles/tokens.css` (exact `:root` tokens from `design.md` v2.0, strict 7 font sizes `--fs-1`..`--fs-7`)
- Create: `web/src/api/client.ts`
- Create: `web/src/components/AppShell.tsx`
- Create: `web/src/components/DataState.tsx`
- Create: `web/src/pages/LoginPage.tsx`
- Create: `web/src/pages/DashboardPage.tsx`
- Create: `web/src/pages/DevicesPage.tsx`
- Create: `web/src/pages/DeviceDetailPage.tsx`
- Create: `web/src/pages/AuditSettingsPage.tsx`

**Interfaces:**
- Consumes: Server REST API `/api/v1/admin/*`, brand SVGs copied/imported from `assets/brand/xentinel-*.svg`.
- Produces: Built SPA served from `web/dist/` and routes `/login`, `/`, `/devices`, `/devices/:id`, `/remote/:id`, `/releases`, `/audit`, `/settings`.

- [ ] **Step 1: Scaffold `web/` Vite + React + TypeScript + Tailwind + `@phosphor-icons/react` and write failing Vitest component & design-token tests**

Use `npm.cmd` on Windows PowerShell. Write tests in `web/src/__tests__/design_constraints.test.ts` verifying:
- `tokens.css` defines exactly 7 font-size tokens (`--fs-1` through `--fs-7`) and no arbitrary `text-[...px]` classes exist in `web/src/`.
- No em dash (`\u2014`) exists in any user-facing UI string under `web/src/`.
- `AppShell` renders 3 navigation groups (`MONITOR`, `CONTROL & AUDIT`, `SYSTEM`), collapse toggle with `aria-expanded`, mobile sheet closes on `Escape`, and unbuilt Phase 2-4 links are explicitly labeled (`Fase 2`/`Fase 3`/`Fase 4`, never dead links).
- `DataState` renders cause + action button for Empty, Loading, and Error states.

- [ ] **Step 2: Run test to verify it fails**

Run: `npm.cmd --prefix web test -- --run`
Expected: FAIL.

- [ ] **Step 3: Implement `tokens.css`, `api/client.ts`, `AppShell.tsx`, `DataState.tsx`, and Phase 1 pages**

Follow `design.md` v2.0 strictly:
- Exact palette (`#0B1F3A`, `#2563EB`, `#38BDF8` accent only on active sidebar rail edge and Floating Bar notch; flat white cards with `1px solid #E2E8F0` border; static status dots without pulse/glow).
- Phosphor Icons (`regular`) only; every icon-only control carries `aria-label`; decorative icons carry `aria-hidden="true"`.
- Semi-English microcopy from `design.md` §4 (zero AI buzzwords, zero em dashes, zero fake stats/names).
- `DevicesPage`: Master-Detail table (Hostname/User, Status/Last Seen, OS Edition Home/Pro, Agent Version, Quick Actions: **Remote Sekarang**, **Buka Live View**, **Detail**) + Device Inspector + **Tambah Device** modal (create Enrollment Token + download pre-configured installer command/bundle).
- `DeviceDetailPage`: Hardware/Asset overview + **One-Shot Remote PowerShell** runner (streaming stdout/stderr + exit code + history) + Revoke Device confirmation modal.
- `AuditSettingsPage`: Immutable Audit Log table + Admin RBAC user management (`SuperAdmin` only) + Enrollment Token management.

- [ ] **Step 4: Run unit tests, production build, and live browser verification (`R-35`)**

Run: `npm.cmd --prefix web test -- --run; npm.cmd --prefix web run build`
Expected: All tests PASS and Vite builds cleanly to `web/dist/`. Click-verify every route, collapse rail, mobile drawer (`375px` and `1440px`), modals (`Escape`), and console errors = 0.

- [ ] **Step 5: Commit**

```bash
git add web
git commit -m "feat(web): build Cobalt Command Admin SPA shell and Phase 1 pages"
```

---

### Task 8: Unified Remote Canvas & Mode 1 Floating Top Bar Auto-Hide (`RemoteConsolePage.tsx` & `FloatingRemoteBar.tsx`)

**Files:**
- Create: `web/src/components/FloatingRemoteBar.tsx`
- Create: `web/src/pages/RemoteConsolePage.tsx`
- Create: `web/src/__tests__/floating_remote_bar.test.tsx`

**Interfaces:**
- Consumes: `GET /ws/admin/remote/:device_id`, `xentinel_protocol` binary tile frame format (`0x01` header + JPEG dirty tiles) and input packet format (`0x02`).
- Produces: Fullscreen-ready `<canvas>` viewer with instant `Live View` <-> `Remote` switch, normalized mouse/keyboard forwarding, and Mode 1 Floating Top Bar Auto-Hide per `design.md` §7.

- [ ] **Step 1: Write failing tests for Floating Top Bar Auto-Hide interactions & accessibility**

In `web/src/__tests__/floating_remote_bar.test.tsx`:
```tsx
test('auto-hide reveals via notch click and Ctrl+Shift+X, stays open while popover open, Escape closes popover, hidden controls are inert', () => {
  // 1. Default auto-hide state hides bar after pointer leave (650ms) and sets inert on hidden controls
  // 2. Clicking top Cyan notch or pressing Ctrl+Shift+X reveals bar
  // 3. Opening Special Keys popover prevents auto-hide; pressing Escape closes popover and returns focus to trigger button
  // 4. Toggling Pin sets aria-pressed="true" and prevents auto-hide on pointer leave
  // 5. Clicking Grip handle cycles position: center -> right -> left -> center
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npm.cmd --prefix web test -- --run src/__tests__/floating_remote_bar.test.tsx`
Expected: FAIL.

- [ ] **Step 3: Implement `FloatingRemoteBar.tsx` and `RemoteConsolePage.tsx`**

Implement binary WebSocket tile decoder drawing dirty tiles directly onto `<canvas>` using `createImageBitmap` (with explicit intrinsic sizing and aspect preservation). Forward mouse moves normalized `0..65535` relative to canvas rect + mouse buttons/wheel + `KeyboardEvent.code` mapped to Windows hardware scancodes only when mode is `Remote`. Wire **Floating Top Bar Auto-Hide** (`#0B1F3A` capsule, `#38BDF8` matte `48x3px` grab notch, `transform`-only `220ms`/`160ms`, `prefers-reduced-motion`, white Popovers for Monitor, Special Keys including `Ctrl+Alt+Del` `SendSAS`, Quality presets, and Quick PowerShell drawer).

- [ ] **Step 4: Run tests, build, and end-to-end local remote click-through test**

Run: `npm.cmd --prefix web test -- --run; npm.cmd --prefix web run build`
Expected: PASS. Run `xentinel-server` + `xentinel-service --console` locally (or against Windows VM), open `/remote/:id`, verify silent `Live View`, switch to `Remote`, test clicking/typing, verify Floating Bar auto-hide, Popovers, `Escape`, `Ctrl+Shift+X`, and confirm Audit Log recorded session start/mode switch/end.

- [ ] **Step 5: Commit**

```bash
git add web/src/components/FloatingRemoteBar.tsx web/src/pages/RemoteConsolePage.tsx web/src/__tests__/floating_remote_bar.test.tsx
git commit -m "feat(web): implement Remote Console canvas and Mode 1 Floating Top Bar Auto-Hide"
```

---

### Task 9: Signed Auto-Update Engine (Ed25519 + SHA-256), Canary Rollout, & 60s Automatic Rollback

**Files:**
- Create: `crates/xentinel-service/src/updater.rs`
- Modify: `crates/xentinel-server/src/routes_admin.rs` (add `POST /api/v1/admin/releases`, `POST /api/v1/admin/releases/:ver/rollout`, `GET /api/v1/admin/releases`)
- Modify: `crates/xentinel-server/src/routes_agent.rs` (add signed manifest + binary download endpoint)
- Create: `web/src/pages/ReleasesPage.tsx`

**Interfaces:**
- Consumes: `xentinel_protocol::auth::verify_release_manifest`, `AgentHub`, `xentinel_service::config::AgentConfig`
- Produces:
  - `xentinel_service::updater::{apply_staged_update, run_post_update_watchdog, UpdatePaths}`
  - Server endpoints for uploading signed release bundles, targeting `Canary` group first, promoting to `All`, and tracking per-device state (`pending`, `downloading`, `updated`, `rolled_back`).

- [ ] **Step 1: Write failing tests for tampered update rejection and forced-crash 60s automatic rollback (Review Focus #3)**

In `crates/xentinel-service/src/updater.rs`:
```rust
#[tokio::test]
async fn updater_rejects_bad_signature_before_touching_live_binary() {
    // Stage valid old binary -> attempt update with invalid Ed25519 signature -> assert Err and old binary bytes untouched
}

#[tokio::test]
async fn updater_rolls_back_automatically_when_new_version_fails_checkin_deadline() {
    // Swap live binary with a stub that fails health check-in within configurable test deadline (e.g. 200ms in test, 60s in prod)
    // Assert watchdog restores backup binary, clears pending_update marker, and emits UpdateState::RolledBack
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p xentinel-service updater`
Expected: FAIL.

- [ ] **Step 3: Implement `updater.rs`, server release endpoints, and `ReleasesPage.tsx`**

Embed the company release-signing Ed25519 public key in `xentinel-service` (build-time env `XENTINEL_RELEASE_PUBKEY`, with dev test key fallback guarded by `#[cfg(debug_assertions)]`). Update flow in `updater.rs`: download to `C:\ProgramData\Xentinel\staging\`, verify Ed25519 + SHA-256, copy current binaries to `backup\`, write `pending_update.json` (`from_version`, `to_version`, `deadline_epoch`), swap binaries atomically, restart service. On startup, if `pending_update.json` exists, spawn a watchdog task with 60s deadline: if WSS auth succeeds, delete `pending_update.json` and report `Updated`; if timeout expires or crash-loop count >= 2, restore `backup\`, restart, and report `RolledBack`. Build `ReleasesPage.tsx` with Canary-first workflow (`Deploy ke Canary` -> status table -> `Deploy ke Semua Device`).

- [ ] **Step 4: Run tests and forced-crash rollback test on local/VM Windows**

Run: `cargo test -p xentinel-service updater; npm.cmd --prefix web run build`
Expected: All tests PASS, including automated rollback verification.

- [ ] **Step 5: Commit**

```bash
git add crates/xentinel-service crates/xentinel-server web/src/pages/ReleasesPage.tsx
git commit -m "feat(updater): implement Ed25519 signed auto-update with Canary rollout and 60s rollback"
```

---

### Task 10: Unified Windows Installer, Internal Root CA, Defender Runbook, & VPS Docker Deployment

**Files:**
- Create: `installer/build-installer.ps1`
- Create: `installer/install-xentinel.ps1` (packaged into unified installer)
- Create: `installer/defender-setup-runbook.md`
- Create: `deploy/Dockerfile.server`
- Create: `deploy/docker-compose.yml`
- Create: `deploy/Caddyfile`
- Create: `deploy/.env.example`

**Interfaces:**
- Consumes: Release builds of `xentinel-service.exe`, `xentinel-helper.exe`, `xentinel-server`, `web/dist/`, `assets/brand/xentinel-app-icon.svg`.
- Produces:
  - Single pre-configured Windows installer package (`< 15 MB`) installing service, helper, internal Root CA (`LocalMachine\Root` + `TrustedPublisher`), ACL-locked `C:\ProgramData\Xentinel`, and starting `XentinelService` without reboot.
  - Production Docker Compose stack for the Indonesian VPS (`3 vCPU, 6 GB RAM, 80 GB NVMe`).

- [ ] **Step 1: Create `installer/build-installer.ps1`, `installer/install-xentinel.ps1`, and `installer/defender-setup-runbook.md`**

`build-installer.ps1`: builds `--release` Windows binaries (`xentinel-service.exe`, `xentinel-helper.exe`), generates/uses internal company Root CA + Authenticode cert (`New-SelfSignedCertificate` / `signtool`), signs both binaries, verifies total package size `< 15 MB`, and packages with `bootstrap.json` (`server_url`, `enrollment_token`) into a single admin-elevated installer.
`install-xentinel.ps1`: verifies Administrator elevation, imports Root CA, copies binaries to `C:\Program Files\Xentinel\`, locks `C:\ProgramData\Xentinel\` with `icacls` (`SYSTEM:(OI)(CI)F`, `Administrators:(OI)(CI)F`, inheritance removed), registers `XentinelService` with auto-start + failure restart (`sc.exe failure XentinelService reset= 86400 actions= restart/5000/restart/15000/restart/30000`), and starts service immediately.
`defender-setup-runbook.md`: exact 30-second IT checklist for adding `C:\Program Files\Xentinel` and `C:\ProgramData\Xentinel` exclusions in Windows Security UI when Tamper Protection is enabled.

- [ ] **Step 2: Create VPS deployment stack (`deploy/Dockerfile.server`, `deploy/docker-compose.yml`, `deploy/Caddyfile`, `deploy/.env.example`)**

Configure `postgres:16-alpine` with bounded memory (`shared_buffers=256MB`, `max_connections=100`), `xentinel-server` bound internally on `:8080` serving API + WSS + static `web/dist/`, and `caddy:2-alpine` terminating HTTPS/WSS on port `443` with automatic Let's Encrypt certificates and proper WebSocket upgrade headers.

- [ ] **Step 3: Verify release builds, package size budget, and end-to-end Canary test checklist**

Run: `cargo build --release -p xentinel-service -p xentinel-helper; npm.cmd --prefix web run build`
Expected: Release binaries compile cleanly; combined `xentinel-service.exe + xentinel-helper.exe` size `< 15 MB`; install on isolated Windows VM (and later 2 Canary laptops: 1 Windows Home + 1 Windows Pro), verify:
1. Auto-Approve enrollment appears **Online** in Website Admin within 5 seconds and `enrollment_token` is deleted locally.
2. Silent `Live View` + `Remote` full control + UAC prompt click + `Ctrl+Alt+Del` (`SendSAS`) + One-Shot PowerShell all succeed.
3. Canary auto-update succeeds while logged in as a **Standard (non-admin) Windows user**, and forced-crash build triggers 60s automatic rollback.
4. Idle RAM `< 40 MB`, active remote RAM `< 95 MB`.

- [ ] **Step 4: Commit**

```bash
git add installer deploy
git commit -m "chore(deploy): add unified Windows installer, Defender runbook, and VPS Docker stack"
```

---

## Self-Review Check (Completed)

- **Spec Coverage (`PRD.md` v1.4 Fase 1 & `design.md` v2.0):** Every Phase 1 requirement maps cleanly to Tasks 1-10 (Tahap 0 setup + protocol -> Task 1; Remote Spike DXGI/GDI/`SendInput`/Named Pipe -> Tasks 2-3; Auth/RBAC/Audit -> Task 4; Auto-Approve Enrollment + Ed25519 + Revoke + Offline Queue -> Task 5; Binary Relay + Winlogon/UAC + `SendSAS` + One-Shot Shell + Hardware Inventory -> Task 6; Cobalt Command SPA + 7 font sizes + Semi-English copy -> Task 7; Unified Remote Canvas + Mode 1 Floating Top Bar Auto-Hide -> Task 8; Signed Auto-Update + Canary + 60s Rollback -> Task 9; Unified Installer + Root CA + Defender Runbook + VPS Docker Compose -> Task 10). Phases 2-4 intentionally scoped to follow-up plans.
- **Type & Interface Consistency:** `TileFrame`, `DirtyTile`, `RemoteInputEvent`, `HardwareInventory`, `ReleaseManifest`, `AgentHub`, `HelperBridge`, and `UpdateState` signatures align across all consuming tasks.
- **Review Focus:** All 5 high-risk failure modes are explicitly pinned to automated tests in Tasks 2, 5, 6, and 9.
- **Hygiene:** Zero em dashes in user-facing copy, strict 7 font-size enforcement test included in Task 7, and concise proportion maintained (signatures + test assertions without code transcripts).
