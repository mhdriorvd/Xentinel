# Xentinel: Design System & UI/UX Specification (`design.md`)

**Versi Dokumen:** 2.0 (Terkunci, Anti-Slop Verified)  
**Tanggal:** 2026-12-30  
**Referensi Produk:** [PRD.md](PRD.md)  
**Tema Visual:** Cobalt Command Modular (Putih & Biru, Clean Futuristik)  
**Logo Resmi:** Crosshair Nexus (`assets/brand/xentinel-*.svg`)  
**Bahasa Antarmuka (UI Copy):** Semi Bahasa Inggris (istilah teknis IT dalam Bahasa Inggris + kalimat operasional, alert, dan panduan dalam Bahasa Indonesia yang lugas)  
**Target Stack Frontend:** React + TypeScript + Vite + Tailwind CSS (SPA), siap dibungkus Tauri pada Fase 2+

---

## 1. Design Read, Dials, & Alasan Keputusan (`R-31`, `R-37`)

> **Design Read:** Reading this as: internal IT endpoint & remote operations console for Windows fleet administrators, in a Cobalt Command Modular visual language, dial **ENERGY 2 / RHYTHM 2 / MOTION 1**.

### Liveliness Dials (Terkunci)
- **ENERGY 2 (Balanced):** Sidebar komando Deep Navy memberi bobot tegas untuk operasional keamanan, sementara ruang kerja putih menjaga keterbacaan tabel dan log sepanjang jam kerja.
- **RHYTHM 2 (Purposeful Variation):** Shell navigasi tetap konsisten, namun komposisi setiap halaman mengikuti keputusan utama admin di halaman tersebut (Master-Detail pada *Devices*, Queue-First pada *Alerts & Policies*, Fullscreen Canvas pada *Remote Console*, Table + Drawer pada *IT Assets*).
- **MOTION 1 (Functional Only):** Hanya transisi status fungsional (hover, focus, dan geser *Floating Top Bar Auto-Hide*). Tidak ada animasi dekoratif, tidak ada *endless pulse* atau *bounce*.

### Catatan Alasan Keputusan Utama (Wajib 1 Baris per Keputusan, `R-31`)
- **Kenapa palet Navy `#0B1F3A` + Cobalt `#2563EB` + Putih `#FFFFFF` + 1 aksen Cyan `#38BDF8`?** Memisahkan lapisan navigasi/komando dari lapisan data putih agar mata admin langsung membedakan kontrol Xentinel dari layar aplikasi Windows target yang umumnya terang (`R-01`, `R-29`).
- **Kenapa tipografi `Exo 2` + `IBM Plex Sans` + `JetBrains Mono`?** `Exo 2` membawa karakter geometris yang cocok dengan sudut 45 derajat logo *Crosshair Nexus*, `IBM Plex Sans` menjaga keterbacaan tabel padat, dan `JetBrains Mono` (`tabular-nums`) meluruskan angka IP, Serial USB, dan durasi aktivitas secara vertikal (`R-06`).
- **Kenapa ikon `Phosphor Icons` (weight `regular`)?** Stroke geometris Phosphor menyatu dengan bentuk logo *Crosshair Nexus* dan menghindari tampilan generik bawaan Lucide (`R-04`).
- **Kenapa kartu & tabel dibuat datar (tanpa shadow)?** Shadow dibatasi khusus untuk lapisan yang benar-benar melayang (*Floating Top Bar*, *Popover*, *Modal*) agar elevasi punya arti fungsional (`R-12`).
- **Kenapa tanpa background grid/pattern dan tanpa glassmorphism massal?** Kanvas putih polos `#F5F7FB` menjaga fokus pada data perangkat dan mencegah kebisingan visual saat memindai 50 baris perangkat (`R-07`, `R-10`).
- **Kenapa maksimal 7 ukuran font (`--fs-1` s/d `--fs-7`)?** Membatasi skala tipografi mencegah ukuran teks meliar dan menjaga hierarki visual konsisten di seluruh modul.

### 1.1. Identitas Logo Resmi: Crosshair Nexus
- **Bentuk:** Empat bilah modular simetris 90 derajat membentuk huruf **X** dengan siluet pemisah tanda bidik `+` selebar `9px` pada kanvas `100x100`.
- **Identity Motif:** Sudut potong 45 derajat dan garis pemisah tajam pada logo diulang halus pada garis penanda menu aktif (`3px solid #38BDF8`) dan *notch* Floating Top Bar.
- **Aset Vektor Resmi:**
  - Latar terang/putih: `assets/brand/xentinel-logo-light.svg`
  - Latar Deep Navy (Sidebar & Floating Bar): `assets/brand/xentinel-logo-navy.svg`
  - App Icon / Favicon / sumber `.ico` Windows: `assets/brand/xentinel-app-icon.svg`
- **Aturan Penggunaan:** Ukuran minimum `16x16px` (tray/favicon) dan `28-36px` pada lockup bersama wordmark `XENTINEL` (`Exo 2`, bold, `letter-spacing: 0.08em`). Jaga *clearspace* minimal 12% dari lebar logo dan dilarang mengubah proporsi siluet `+`.

---

## 2. Design Tokens (CSS Custom Properties)

Seluruh komponen UI **wajib** memakai variabel `:root` berikut (dilarang menulis warna hex mentah atau ukuran font arbitrer di komponen).

### Batas Palet (`R-29`)
- **2 Warna Inti Brand:** Deep Navy (`#0B1F3A`) dan Cobalt Blue (`#2563EB`)
- **1 Aksen Terukur (`One Deliberate Accent`):** Cyan (`#38BDF8`) dipakai **hanya** pada dua titik kunci: garis penanda menu aktif di Sidebar Navy dan garis *notch* Auto-Hide pada Floating Top Bar (matte, tanpa efek glow berlebihan, `R-13`).
- **Permukaan Netral:** `#FFFFFF`, `#F5F7FB`, `#F8FAFC`, `#E2E8F0`, `#0F172A`, `#475569`.
- **Status Semantik:** Hanya untuk menandai state data nyata (`Success`, `Warning`, `Destructive`).

```css
:root {
  /* === Command Chrome (Deep Navy Core #1) === */
  --color-navy: #0B1F3A;
  --color-navy-elevated: #0F2B52;
  --color-navy-inset: #071529;
  --color-navy-text: #E2E8F0;
  --color-navy-muted: #94A3B8;
  --color-navy-border: rgba(226, 232, 240, 0.14);
  --color-navy-active-bg: rgba(37, 99, 235, 0.32);

  /* === Primary Brand (Cobalt Core #2) === */
  --color-primary: #2563EB;
  --color-primary-hover: #1D4ED8;
  --color-on-primary: #FFFFFF;
  --color-primary-soft: #EFF6FF;
  --color-primary-soft-text: #1D4ED8;
  --color-primary-soft-border: #93C5FD;
  --color-live-blue: #0284C7;

  /* === Single Deliberate Accent (Dose-Capped: Rail Marker & Notch Only) === */
  --color-accent: #38BDF8;

  /* === Neutral Workspace Surfaces === */
  --color-background: #F5F7FB;
  --color-surface: #FFFFFF;
  --color-surface-subtle: #F8FAFC;
  --color-row-hover: #EFF6FF;
  --color-border: #E2E8F0;
  --color-border-strong: #CBD5E1;

  /* === Text Colors (WCAG AA/AAA Verified on #FFFFFF) === */
  --color-foreground: #0F172A;       /* Ratio 17.8:1 */
  --color-body: #1E293B;             /* Ratio 14.7:1 */
  --color-muted-foreground: #475569; /* Ratio 7.5:1 */

  /* === Semantic Status (Real States Only) === */
  --color-success: #16A34A;
  --color-success-bg: #DCFCE7;
  --color-success-text: #166534;
  --color-warning: #D97706;
  --color-warning-bg: #FEF3C7;
  --color-warning-text: #92400E;
  --color-destructive: #DC2626;
  --color-destructive-hover: #B91C1C;
  --color-destructive-bg: #FEE2E2;
  --color-destructive-text: #B91C1C;

  /* === Focus Indicators (R-32) === */
  --ring-light: 0 0 0 2px #FFFFFF, 0 0 0 4px #2563EB;
  --ring-navy: 0 0 0 2px #38BDF8;

  /* === Typography Families === */
  --font-heading: "Exo 2", ui-sans-serif, system-ui, -apple-system, sans-serif;
  --font-body: "IBM Plex Sans", ui-sans-serif, system-ui, -apple-system, sans-serif;
  --font-mono: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;

  /* === STRICT Font Size Scale: MAXIMUM 7 SIZES (No Arbitrary Sizes Allowed) === */
  --fs-1: 0.75rem;    /* 12px: Badge, caption, table metadata, timestamp */
  --fs-2: 0.8125rem;  /* 13px: Table cells, mono technical data, floating bar controls */
  --fs-3: 0.875rem;   /* 14px: Primary body text, sidebar nav, form inputs, buttons */
  --fs-4: 1rem;       /* 16px: Card/panel titles (h2), modal headers, brand wordmark */
  --fs-5: 1.25rem;    /* 20px: Page titles (h1) */
  --fs-6: 1.75rem;    /* 28px: Primary KPI / Compliance score figures */
  --fs-7: 2rem;       /* 32px: Login page heading / major empty-state title only */

  /* === Spacing Scale (Density 8/10) === */
  --space-1: 4px;
  --space-2: 8px;
  --space-3: 12px;
  --space-4: 16px;
  --space-5: 20px;
  --space-6: 24px;
  --space-8: 32px;

  /* === Border Radius Scale (3 Deliberate Tiers, R-11) === */
  --radius-sm: 4px;   /* Status badges, inline code tags */
  --radius-md: 8px;   /* Buttons, inputs, sidebar nav items */
  --radius-lg: 12px;  /* Cards, panels, modals, floating bar shell */

  /* === Elevation Shadows (Floating Layers Only, R-12) === */
  --shadow-flat: none;
  --shadow-floating: 0 12px 32px -8px rgba(11, 31, 58, 0.42);
  --shadow-popover: 0 16px 36px -12px rgba(11, 31, 58, 0.24);

  /* === Layout Dimensions === */
  --sidebar-width: 240px;
  --sidebar-collapsed: 64px;
  --header-height: 56px;
  --table-row-height: 44px;

  /* === Motion Tokens (MOTION 1: Functional Transitions Only, R-19) === */
  --duration-fast: 150ms;
  --duration-hide: 160ms;
  --duration-reveal: 220ms;
  --ease-reveal: cubic-bezier(0.22, 1, 0.36, 1);
  --ease-hide: cubic-bezier(0.4, 0, 1, 1);
}
```

---

## 3. Aturan Tipografi: Maksimal 7 Ukuran Font (Ketat)

Seluruh aplikasi web dan konsol remote **wajib** memetakan setiap teks ke tepat salah satu dari 7 token berikut. Penulisan ukuran kustom seperti `text-[11px]`, `text-[15px]`, atau `text-[22px]` **dilarang**.

| Token | Ukuran | Line-Height | Font Family | Peran Penggunaan |
|---|---:|---:|---|---|
| `--fs-1` | `12px` | `1.35` | `IBM Plex Sans` / `JetBrains Mono` | Badge status, caption, label grup sidebar, timestamp log (ukuran minimum mutlak) |
| `--fs-2` | `13px` | `1.45` | `IBM Plex Sans` / `JetBrains Mono` | Sel tabel perangkat, Hostname, IP, Serial USB, kontrol Floating Top Bar, output Shell |
| `--fs-3` | `14px` | `1.50` | `IBM Plex Sans` | Body text utama, label form, input, item navigasi sidebar, tombol aksi standar |
| `--fs-4` | `16px` | `1.35` | `Exo 2` | Judul kartu/panel (`h2`), judul popover/modal, brand wordmark `XENTINEL` |
| `--fs-5` | `20px` | `1.30` | `Exo 2` | Judul halaman utama (`h1`, tepat satu per halaman) |
| `--fs-6` | `28px` | `1.15` | `JetBrains Mono` | Angka KPI utama dan angka *Compliance Score* (wajib `tabular-nums`) |
| `--fs-7` | `32px` | `1.20` | `Exo 2` | Khusus judul halaman *Sign In* atau heading hero *first-run setup* |

### Import Google Fonts (Produksi)
```html
<link rel="preconnect" href="https://fonts.googleapis.com" />
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
<link href="https://fonts.googleapis.com/css2?family=Exo+2:wght@500;600;700&family=IBM+Plex+Sans:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600;700&display=swap" rel="stylesheet" />
```

---

## 4. Standar Copywriting Anti-Slop & Semi Bahasa Inggris (`R-02`, `R-15`, `R-16`, `R-36`, `R-38`)

### Prinsip Bahasa Semi-Inggris untuk Tim IT
- **Gunakan Bahasa Inggris** untuk nama menu, istilah teknis IT standar, label status singkat, dan aksi operasional singkat yang sudah akrab bagi admin Windows (*Devices, Live View, Remote Control, Security Audit, Policies, IT Assets, Auto-Update, Audit Log, Whitelist, Read-Only, Online, Offline, Idle, Locked, Canary, Rollback*).
- **Gunakan Bahasa Indonesia yang lugas dan langsung** untuk kalimat deskripsi, pesan alert, dialog konfirmasi, *empty state*, pesan error, dan instruksi instalasi.
- **Jangan menerjemahkan istilah teknis secara kaku** (tulis `"Allow ke Whitelist"` bukan `"Izinkan ke Daftar Putih"`, tulis `"Deploy ke Canary"` bukan `"Sebarkan ke Kenari"`).

### Larangan Mutlak Copywriting (`antislop-copywriting`)
1. **Dilarang memakai em dash (`—`)** di seluruh teks UI, notifikasi, tooltip, dan dokumentasi antarmuka (`R-02`). Gunakan titik, koma, titik dua, atau tanda kurung.
2. **Dilarang memakai buzzword AI:** `Seamless`, `Next-Gen`, `Intelligent`, `Revolutionary`, `Cutting-Edge`, `Ultimate`, `Powerful`, `Effortless`, `Unlock`, `Elevate`, `Empower`, `Smart` (`R-16`).
3. **Dilarang memakai CTA generik:** `Get Started`, `Learn More`, `Try Now`, `Explore`, `Discover`, `Submit` (`R-15`). Setiap tombol wajib menyebut aksi nyatanya.
4. **Dilarang memakai emoji dekoratif** pada judul, tombol, badge, atau daftar (`R-04`), dan hindari tanda seru beruntun pada pesan netral.
5. **Dilarang membuat angka, tren delta, atau nama palsu** (`+12% this week`, `John Doe`, `johndoe@example.com`, `99.9% Uptime`) (`R-17`, `R-18`, `R-36`, `R-38`). Kolom kosong tetap kosong atau menampilkan format input jujur (`Contoh: LAP-FIN-01`).
6. **Gunakan Sentence Case** pada pesan, deskripsi, dan daftar item (jangan Title Case di setiap kata pada kalimat biasa).
7. **Judul grafik wajib menyatakan pertanyaan yang dijawabnya** (contoh: `"Durasi Active vs Idle per Jam (Hari Ini)"`, bukan `"Overview"` atau `"Performance"`).

### Kamus Microcopy Resmi Xentinel (Siap Pakai di Kode)

| Konteks | Copy yang Salah (AI Slop) | Copy Resmi Xentinel (Semi-Inggris, Lugas) |
|---|---|---|
| **Navigasi Sidebar** | *Seamless Overview, Smart Devices, Powerful Rules* | Grup `MONITOR`: **Dashboard**, **Devices**, **User Activity** · Grup `CONTROL & AUDIT`: **Policies**, **Security Audit**, **IT Assets** · Grup `SYSTEM`: **Auto-Update**, **Audit Log**, **Settings** |
| **Tombol Aksi (CTA)** | *Get Started, Manage, Submit, Learn More* | **Remote Sekarang**, **Buka Live View**, **Allow ke Whitelist**, **Push Policy**, **Run Security Scan**, **Deploy ke Canary**, **Tambah Device**, **Disconnect** |
| **Status Perangkat** | *Connected & Thriving!* | **Online**, **Idle (8m)**, **Locked**, **Offline**, **Live View Active** |
| **Alert USB / MTP** | *Warning! Unauthorized threat detected!* | **USB storage diblokir di LAP-SLS-08.** Perangkat: SanDisk Ultra 32GB (`SN: 4C530001`). Aksi: **Allow (Read-Only)** atau **Allow (Read-Write)**. |
| **Alert DNS Website** | *Smart policy blocked a site!* | **Akses situs terlarang diblokir di PC-OPS-14.** Domain: `example-blocked.com` (kategori: File Sharing). User: `dimas.p`. |
| **Empty State: Belum Ada Device** | *No data available.* | **Belum ada laptop terdaftar.** Unduh installer Windows dan jalankan dengan akun Administrator menggunakan Enrollment Token perusahaan. Aksi: **Buat Enrollment Token**. |
| **Empty State: Filter Kosong** | *Nothing found.* | **Tidak ada perangkat yang cocok dengan filter ini.** Ubah kata kunci pencarian atau reset filter grup. Aksi: **Reset Filter**. |
| **Loading State** | *(Spinner polos tanpa teks)* | **Memuat status 50 perangkat...** / **Menghubungkan sesi Live View ke LAP-FIN-01...** |
| **Error State: Koneksi Putus** | *Oops! Something went wrong.* | **Koneksi ke LAP-FIN-01 terputus.** Perangkat mungkin offline atau sedang berpindah jaringan. Aksi: **Coba Hubungkan Ulang**. |
| **Konfirmasi Auto-Update** | *Elevate your fleet now!* | **Deploy Agent v1.5.0 ke 48 perangkat?** Grup Canary (2 perangkat) sudah berjalan stabil tanpa rollback. Aksi: **Deploy ke Semua Device**. |

---

## 5. Sistem Ikon & Indikator Status (`R-04`, `R-19`, `R-31`)

- **Pustaka Ikon:** **Phosphor Icons** (`@phosphor-icons/react`, weight `regular`) sebagai satu-satunya keluarga ikon di seluruh aplikasi agar konsisten dengan geometri tegas logo *Crosshair Nexus*. Dilarang memakai emoji atau ikon generik AI (*sparkle, magic, rocket, robot*).
- **Ukuran Ikon:** `16px` untuk sidebar/tombol/tabel, `14px` pada Floating Top Bar, `20px` untuk header halaman atau empty state.
- **Aksesibilitas (`R-39`):** Ikon di samping label teks wajib `aria-hidden="true"`. Tombol ikon-saja wajib memiliki `aria-label` dan state `aria-pressed` / `aria-expanded`.
- **Indikator Status (Tanpa Glow, Tanpa Endless Pulse, `R-13`, `R-19`):**
  - Gunakan **titik solid statis (`8px`) + teks eksplisit**. Tidak boleh ada animasi *pulse* tak berujung pada titik status.
  - `Online`: titik `#16A34A` + `"Online"`
  - `Idle`: titik `#D97706` + `"Idle"`
  - `Locked / Offline`: titik `#64748B` + `"Locked"` / `"Offline"`
  - `Live View Active`: titik `#0284C7` + `"Live View"`
  - `Alert / Blocked`: ikon `WarningCircle` atau `Prohibit` `#DC2626` + teks kondisi spesifik.

---

## 6. Arsitektur Shell & Komposisi Halaman (`C-3`, `R-05`, `R-24`, `R-26`, `R-27`)

### 6.1. Navigation Shell (Dirancang Utuh, Bukan Scaffold Default)
1. **Sidebar Navy (`240px`, dapat diciutkan menjadi `64px`):**
   - Header: Logo `xentinel-logo-navy.svg` (`28px`) + wordmark `XENTINEL` + tombol **Collapse Sidebar** (`aria-expanded`, `aria-label="Ciutkan navigasi"`).
   - **3 Grup Navigasi dengan label tenang (`--fs-1`, `--color-navy-muted`):**
     - `MONITOR`: **Dashboard**, **Devices**, **User Activity**
     - `CONTROL & AUDIT`: **Policies**, **Security Audit**, **IT Assets**
     - `SYSTEM`: **Auto-Update**, **Audit Log**, **Settings**
   - Penanda halaman aktif: latar `--color-navy-active-bg`, garis kiri `3px solid #38BDF8`, font weight `600`, teks `#FFFFFF`. Penanda ini **tetap terlihat saat rail diciutkan ke mode ikon** (setiap item ikon menyimpan `aria-label` dan tooltip teks).
   - Setiap menu di sidebar **wajib mengarah ke halaman yang benar-benar ada** (`R-24`). Fitur fase berikutnya tidak dipasang sebagai link mati; bila ditampilkan sebelum selesai, wajib diberi label eksplisit `"Fase 2"` / `"Coming soon"` (`R-26`).
   - Footer Sidebar: status ringkas koneksi server & VPS (angka nyata dari endpoint kesehatan server, atau `"Memuat status VPS..."` saat loading, `R-17`).
   - **Mobile (`< 768px`):** Sidebar menjadi *slide-over sheet* dengan tombol pemicu di top bar (`44x44px` tap target, `R-03`), dapat ditutup dengan tombol `Escape` dan mengembalikan fokus ke tombol pemicu (`R-32`).

### 6.2. Komposisi Halaman Berdasarkan Keputusan Admin (`RHYTHM 2`)
Setiap halaman disusun dari **satu keputusan utama** (bukan mengulang pola 4 kartu stat + chart + tabel di semua halaman):
- **Dashboard:** Fokus pada **triage harian**. Bagian atas menampilkan **Action Queue (Alert USB/MTP & DNS terbaru yang perlu tindakan)** berdampingan dengan **Fleet Health Strip** (angka real Online/Offline, perangkat butuh perhatian Defender/Disk, status Canary Update).
- **Devices (Master-Detail):** Fokus pada **pencarian perangkat dan aksi Remote/Live View cepat**. Tabel perangkat berada di kolom utama (`7/12`) dengan kolom yang menentukan tindakan (*Hostname & User*, *Status & Last Seen*, *USB Policy*, *Compliance Score*, *Quick Actions: Remote / Live View*); kolom kanan (`5/12`) menampilkan **Device Inspector** (pratinjau *Live View* on-demand, ringkasan aktivitas hari ini, dan 4 cek audit cepat).
- **Policies (USB / App / DNS):** Fokus pada **persetujuan & aturan aktif**. Tab tegas: **USB & MTP Whitelist** (didahului antrean perangkat storage yang baru diblokir dengan tombol 1-klik *Allow*), **Blocked Apps**, dan **DNS Blocklist (>1.000 Domain & Kategori)**.
- **Security Audit:** Fokus pada **perangkat paling berisiko dulu**. Daftar diurutkan dari *Compliance Score* terendah ke tertinggi, menyoroti kegagalan spesifik Windows Defender, BitLocker, Firewall, atau akun Admin Lokal baru.
- **IT Assets:** Fokus pada **inventaris dan riwayat pemegang**. Tabel aset lengkap dengan filter departemen/status/garansi, tombol **Export CSV**, dan *detail drawer* untuk riwayat serah terima.
- **Auto-Update:** Fokus pada **rilis aman bertahap**. Alur 2 tahap yang jelas: unggah rilis tertandatangani -> **Deploy ke Canary** -> pantau status perangkat -> **Deploy ke Semua Device** (beserta status `rolled_back` jika terjadi kegagalan).

### 6.3. Wajib 3 State Data di Setiap Layar (`R-27`)
Setiap tabel, panel inspektor, dan daftar wajib mengimplementasikan:
1. **Empty State:** Menyebutkan penyebab kosong (belum ada data vs hasil filter kosong vs belum punya izin akses) dan 1 tombol aksi lanjutan.
2. **Loading State:** Skeleton sejajar tinggi baris/kartu + label teks apa yang sedang dimuat (mencegah *layout shift*, `R-40`).
3. **Error State:** Menyebutkan kegagalan secara spesifik + tombol **Coba Lagi**.

---

## 7. Konsol Remote: Mode 1 Floating Top Bar Auto-Hide *(TERKUNCI UNTUK FASE 1)*

Saat admin membuka sesi **Remote Control** atau **Live View**, layar penuh didedikasikan untuk kanvas Windows target. Seluruh kontrol sesi berada pada **Floating Top Bar Auto-Hide** di tepi atas layar.

### 7.1. Anatomi & Gaya Visual
- **Wadah Kapsul:** Menempel di tepi atas (`border-radius: 0 0 12px 12px`), latar solid `--color-navy` (`#0B1F3A`), border bawah/samping `1px solid rgba(56, 189, 248, 0.30)`, shadow `--shadow-floating` (salah satu dari hanya dua elemen yang diizinkan memakai elevasi shadow, `R-12`).
- **Urutan Kontrol (Kiri ke Kanan, semua font `--fs-2` / `13px`):**
  1. **Grip Posisi (`DotsSixVertical`):** Menggeser posisi bar antara **Kiri / Tengah / Kanan** agar tidak menutup tombol aplikasi target.
  2. **Identitas & Telemetri Sesi:** Titik status statis (`#0284C7` Live View / `#16A34A` Remote Control) + Hostname (`JetBrains Mono`) + metrik nyata `latensi ms · FPS`.
  3. **Mode Toggle (`Live View` | `Remote`):** Segmented switch pada latar `--color-navy-inset` (`#071529`).
  4. **Tombol Popover (membuka panel putih datar/terangkat `#FFFFFF` border `#CBD5E1` shadow `--shadow-popover`):**
     - **Monitor:** Pilih Monitor 1, Monitor 2, atau Semua Monitor beserta resolusi.
     - **Special Keys:** `Ctrl+Alt+Del` (*SendSAS*), `Alt+Tab`, `Win+R`, `Task Manager`, `Lock Screen (Win+L)`.
     - **Quality:** *Auto (Adaptif)*, *High Text (Excel/ERP)*, *Low Bandwidth*.
     - **Tools:** **Remote PowerShell**, **Sync Clipboard**, dan **File Transfer** *(label: Fase 2)*.
  5. **Pin / Auto-Hide Toggle:** `aria-pressed` (`Auto-Hide` vs `Pinned`).
  6. **Disconnect (`#DC2626`):** Mengakhiri sesi dan menyimpan log durasi ke Audit Log.
- **Auto-Hide Grab Notch:** Tonjolan ramping `14px` di bawah kapsul (`#0B1F3A`) dengan garis aksen Cyan matte `48x3px` (`#38BDF8`) di tengahnya.

### 7.2. Aturan Interaksi & Aksesibilitas Auto-Hide (`R-19`, `R-32`, `R-39`)
- **Animasi Compositor-Only (`transform` saja):**
  - Muncul: `transform: translateY(0)` dalam `220ms cubic-bezier(0.22, 1, 0.36, 1)`.
  - Sembunyi: `transform: translateY(calc(-100% + 14px))` dalam `160ms cubic-bezier(0.4, 0, 1, 1)`.
  - Di bawah `prefers-reduced-motion: reduce`: transisi dinonaktifkan (langsung ke posisi akhir).
- **Tidak Bergantung Hover Saja:** Dapat dibuka lewat *hover* pada tepi atas, **klik** pada *notch*, **Tab fokus** pada tombol *notch*, atau pintasan keyboard **`Ctrl + Shift + X`**.
- **Tutup Otomatis Aman:** Hanya sembunyi setelah kursor keluar `650ms`, mode `Pinned` tidak aktif, dan **tidak ada popover putih yang sedang terbuka**.
- **Focus Trap & Escape:** Tombol `Escape` menutup popover aktif dan mengembalikan fokus ke tombol pemicunya. Saat bar tersembunyi, kontrol internal diberi `inert` / `tabindex="-1"` agar fokus keyboard tidak pernah terjebak di area tersembunyi (*Focus Not Obscured*).

---

## 8. Rencana Lanjutan Fase 2+: Mode 2 Side-Edge Auto-Hide Dock

Disimpan untuk **Xentinel Admin Desktop App (Tauri)** pada Fase 2+:
- Tab vertikal `34px` di tepi kanan Windows (`#0B1F3A`, garis aksen Cyan `#38BDF8`, teks vertikal `XENTINEL`, badge angka alert nyata tanpa *pulse*).
- Geser `transform: translateX(calc(100% - 34px))` saat *auto-hide*, terbuka via klik/hover/shortcut menjadi panel putih `320px` berisi alert USB/DNS (tombol 1-klik **Allow ke Whitelist**) dan daftar akses cepat **Remote / Live View**.

---

## 9. Standar Visualisasi Data & Chart (`C-3`, `R-25`)

- Setiap grafik wajib punya **judul berupa pertanyaan spesifik** dan hanya ditampilkan bila menjawab keputusan nyata.
- **Aktivitas User (Mouse / Keyboard / Idle / Locked):**
  - Ringkasan Inspektor: *Stacked Horizontal Bar* (`#2563EB` Mouse, `#0284C7` Keyboard, `#D97706` Idle, `#94A3B8` Locked) dengan rasio kontras tetangga minimal `3:1` dan legenda angka `tabular-nums`.
  - Tren Harian/Mingguan: *Line/Area Chart* (judul: `"Durasi Active vs Idle per Jam"`) memakai gaya garis berbeda (solid vs dashed) + label langsung + tabel ringkas aksesibel.
- **Compliance Score (`0-100`):** Progress bar semantik (`#16A34A` >=85, `#D97706` 65-84, `#DC2626` <65) disertai angka monospaced `--fs-6` dan daftar item pemeriksaan Defender/Firewall/BitLocker/Update/Admin Lokal.

---

## 10. Delivery Gate & Anti-Slop UI Checklist (Wajib Sebelum Rilis)

Setiap layar atau komponen frontend wajib lulus seluruh poin berikut:
- [ ] **Maksimal 7 ukuran font:** Hanya memakai `--fs-1` s/d `--fs-7` (12, 13, 14, 16, 20, 28, 32px), tanpa ukuran font kustom lain.
- [ ] **Copywriting Semi-Inggris bersih (`R-02`, `R-15`, `R-16`):** Nol em dash (`—`), nol buzzword AI, nol CTA generik, nol emoji dekoratif, dan bahasa semi-Inggris konsisten dengan kamus §4.
- [ ] **Data nyata / placeholder jujur (`R-17`, `R-36`, `R-38`):** Tidak ada statistik palsu, delta tren palsu, atau nama fiktif; seluruh status error, loading, dan empty state menyebutkan penyebab dan aksi berikutnya (`R-27`).
- [ ] **Palet & elevasi disiplin (`R-01`, `R-11`, `R-12`, `R-13`, `R-29`):** Maksimal 2 warna inti + 1 aksen Cyan terukur, kartu/tabel datar tanpa shadow, shadow hanya pada elemen melayang, nol *endless pulse*, nol *glow* massal.
- [ ] **Shell & interaksi lengkap (`R-03`, `R-24`, `R-26`, `R-32`, `R-35`, `R-39`):** Sidebar terkelompok dengan collapse + mobile drawer, tap target minimal `44px` di mobile, nol overflow horizontal di `375px/768px/1024px/1440px`, semua tombol bekerja nyata, navigasi keyboard lengkap (`Tab`/`Enter`/`Escape`) dengan focus ring jelas, `cursor: pointer` pada semua kontrol aktif, dan `prefers-reduced-motion` dipatuhi.
- [ ] **Aksesibilitas & performa (`R-25`, `R-40`):** Kontras teks >= `4.5:1` (normal) dan >= `3:1` (besar), seluruh media/ikon memiliki dimensi eksplisit, dan verifikasi klik langsung dilakukan sebelum rilis (`R-35`).
