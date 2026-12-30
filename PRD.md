# Product Requirements & Design Document (PRD) — Xentinel

**Versi Dokumen:** 1.4 (Final Terkunci — Siap Implementasi)  
**Tanggal:** 2026-12-30  
**Status:** Disetujui & Terkunci (Disertai `design.md` v2.0 & Aset Logo `Crosshair Nexus`)  
**Cakupan Pekerjaan:** Proyek Penuh Multi-Modul (dirancang bertahap dalam 4 fase + Spike Remote awal)

---

## 1. Latar Belakang & Tujuan (*Intent & Why*)

Kantor saat ini menanggung biaya langganan aplikasi remote desktop berbayar yang sangat mahal untuk operasional IT harian pada sekitar **50 laptop/PC Windows**. Selain memangkas biaya lisensi menjadi Rp0, tim IT membutuhkan platform internal milik sendiri untuk memitigasi risiko penyalahgunaan perangkat kantor—baik saat perangkat terhubung di jaringan kantor maupun saat digunakan dari luar/WFH melalui internet.

**Xentinel** dibangun sebagai platform *All-in-One Endpoint Management, Custom Remote Desktop, Monitoring, Policy Control, Security Audit, dan IT Asset Management* **100% buatan sendiri** yang:
- **Menggantikan aplikasi remote berbayar sepenuhnya** tanpa ketergantungan software remote pihak ketiga (biaya operasional hanya 1 VPS Indonesia **Rp145.000/bulan**).
- **Ringan di laptop/PC karyawan** karena seluruh agent Windows dan server backend dibangun menggunakan **Rust**.
- **Berjalan penuh secara online** (outbound TLS port 443) dan mampu melakukan **update otomatis tanpa perlu login user administrator** setelah instalasi awal oleh tim IT.
- **Memiliki tampilan Website Admin yang clean, berwibawa, dan futuristik** bergaya **Cobalt Command Modular** (sidebar *Deep Navy* dengan aksen *Cyan* + ruang kerja serba putih bersih dengan tombol biru kobalt).

---

## 2. Goals, Non-Goals, dan Anti-Goals

### Goals (Target Keberhasilan)
1. **100% Mandiri & Biaya Operasional Rendah:** Seluruh sistem—termasuk mesin remote desktop, relay streaming, monitoring, database, dan website admin—dibangun sendiri dan berjalan stabil di 1 VPS Indonesia (`3 vCPU, 6 GB RAM, 80 GB NVMe`) untuk ~50 perangkat Windows (dengan kapasitas cadangan hingga ~150–200 perangkat) tanpa biaya lisensi per perangkat.
2. **Satu Agent Ringan & Satu Portal Admin:** Hanya **1 installer tunggal Xentinel** di laptop Windows, tanpa aplikasi pihak ketiga. Admin dapat masuk mode **Live View (intip layar diam-diam)** maupun langsung beralih ke **Remote Kendali Penuh (*unattended*)** dari layar Xentinel yang sama.
3. **Zero-Touch Auto-Update:** Setelah dipasang sekali via akun Administrator, agent Xentinel memperbarui dirinya sendiri secara otomatis dan aman (verifikasi tanda tangan Ed25519 + *rollback* otomatis) meskipun karyawan login sebagai user biasa (non-admin).
4. **Kontrol Kebijakan Ketat di Windows Home & Pro:** Mendukung kebijakan *default-deny* penyimpanan eksternal (setiap USB storage, SSD eksternal, maupun transfer file HP/MTP wajib memiliki izin *whitelist*, sambil tetap mengizinkan *charging*, *USB tethering*, mouse, keyboard, dan printer), blokir aplikasi tertentu, serta blokir website berskala besar (>1.000 domain) lengkap dengan **notifikasi alert pelanggaran real-time**.
5. **Visibilitas Aktivitas, Keamanan, & Aset Lengkap:** Monitoring waktu aktif/idle mouse, keyboard, monitor, dan aplikasi aktif; audit keamanan berbasis Windows Defender & OS; serta manajemen aset IT lengkap dengan riwayat serah terima.

### Non-Goals (Di Luar Ruang Lingkup)
- **Bukan Multi-OS Endpoint:** Agent hanya menargetkan **Windows** (Windows 10/11 Home & Pro, 64-bit) — tidak mencakup macOS, Linux, Android, atau iOS untuk laptop karyawan.
- **Bukan Streaming Gaming/Audio 60 FPS pada Rilis Awal:** Mesin remote buatan sendiri dioptimalkan untuk **ketajaman teks dan kelancaran kerja IT kantor** (10–30 FPS adaptif untuk setting Windows, aplikasi kantor, ERP, browser, troubleshooting), bukan *video editing* atau *audio streaming* berat.
- **Bukan Keylogger / Pengambil Kredensial:** Tidak merekam karakter ketikan, password, atau isi clipboard sensitif karyawan.
- **Bukan Kernel Filter Driver Berbayar (WHQL):** Demi menjaga biaya Rp0 dan bebas risiko *Blue Screen (BSOD)*, seluruh kontrol USB/MTP/DNS/Proses berjalan murni di *user-mode* Rust dengan hak `NT AUTHORITY\SYSTEM`.
- **Bukan SSL MITM / Deep Packet Inspection:** Blokir website menggunakan *Local DNS Filtering Proxy* resmi tanpa injeksi sertifikat SSL palsu yang merusak situs perbankan/kantor.
- **Bukan SaaS Multi-Tenant:** Khusus untuk satu organisasi/perusahaan internal.

### Anti-Goals (Kondisi Gagal Meskipun Secara Teknis Berjalan)
- Agent dikarantina Windows Defender saat instalasi atau sesaat setelah auto-update karena *hook* berbahaya atau strategi *exclusion/signing* yang tidak disiapkan.
- Update otomatis gagal dan memutus koneksi 50 laptop secara permanen sehingga tim IT harus mendatangi satu per satu perangkat dengan login admin.
- Fitur blokir website (*Local DNS Proxy*) merusak koneksi internet laptop karyawan saat pindah Wi-Fi kantor/rumah/hotspot atau saat membuka *captive portal* (wajib *fail-open* dan adaptif).
- Fitur blokir USB/MTP ikut mematikan mouse, keyboard, webcam, headset, printer, pengisian daya HP (*charging*), atau **USB Tethering** yang dipakai saat WFH.
- Disk VPS 80 GB NVMe penuh karena log aktivitas atau frame remote tidak dibatasi retensinya.
- Akses remote/Live View berjalan tanpa jejak audit siapa admin yang mengakses dan kapan.

---

## 3. Batasan & Lingkungan Target (*Constraints*)

| Aspek | Ketentuan |
|---|---|
| **Jumlah Perangkat** | ~50 laptop/PC kantor (dirancang nyaman hingga 150–200 unit). |
| **Sistem Operasi Endpoint** | Khusus **Windows** — campuran **Windows 10/11 Home dan Windows 10/11 Pro** (64-bit x86_64). Karena ada Windows Home, seluruh fitur pembatasan **tidak boleh bergantung pada Group Policy (GPO) / Active Directory**. |
| **Pengelolaan & Antivirus** | Perangkat beroperasi **Workgroup / standalone** (tetap kompatibel jika sebagian Pro terhubung AD) dan seluruhnya hanya menggunakan **Windows Defender bawaan**. |
| **Hak Akses Harian Endpoint** | Instalasi awal dilakukan sekali via akun **Administrator**; penggunaan harian oleh karyawan memakai akun **Standard User** (non-admin). |
| **Konektivitas** | Wajib **online lewat internet** (LAN kantor, Wi-Fi rumah, tethering HP/CGNAT). Seluruh trafik agent (kontrol, telemetri, Live View, Remote Desktop) bersifat **outbound HTTPS/WSS melalui port 443** (menghormati system proxy Windows). |
| **Infrastruktur Server** | 1x VPS Indonesia: **3 vCPU, 6 GB RAM, 80 GB NVMe** (~Rp145.000/bulan), IPv4 publik, dan domain kustom dengan HTTPS. *(Usulan desain: Linux Ubuntu 24.04 LTS + Docker Compose).* |
| **Perangkat Admin IT** | Browser modern untuk Website Admin Xentinel (semua fitur termasuk Live View & Remote Kendali Penuh langsung jalan di browser; opsional di Fase 2+ dapat dibungkus menjadi aplikasi desktop admin tipis berbasis Tauri bila dibutuhkan). |
| **Biaya Lisensi** | **Rp0** — 100% kode internal & pustaka open-source permisif (MIT/Apache-2.0). |

---

## 4. Evaluasi Pendekatan Arsitektur (*Approaches Considered*)

Tiga pendekatan arsitektur telah dievaluasi bersama pemilik proyek:

### Pendekatan 1 — Full-Custom All-in-One: 100% Rust Agent + Rust Server + Mesin Remote Sendiri *(DIPILIH)*
Membangun seluruh ekosistem Xentinel secara mandiri—termasuk mesin tangkap layar DXGI, streaming adaptif via relay WSS VPS, injeksi input mouse/keyboard, kontrol layar UAC/Lock Screen, serta Website Admin bertema Cobalt Command dalam satu sistem utuh.
- **Kelebihan:**
  - **Cuma 1 aplikasi & 1 installer** di laptop karyawan (nol ketergantungan software remote pihak ketiga, nol kendala lisensi AGPL).
  - **100% kendali atas tampilan & perilaku:** desain seragam putih-biru, bisa berpindah mulus dari *Live View* (diam-diam) ke *Kendali Penuh* dalam satu layar tanpa memunculkan jendela *Disconnect* pihak ketiga.
  - **Jaringan paling simpel:** semua trafik (termasuk remote desktop) melewati HTTPS/WSS port 443.
  - Paling hemat RAM di laptop karyawan dan di VPS.
- **Trade-off:**
  - Waktu pengerjaan modul remote lebih panjang dibanding menempel ke produk jadi, sehingga kualitas streaming remote dibangun tajam dan stabil dulu untuk kerja IT kantor (10–30 FPS adaptif *dirty-tile*), lalu dioptimasi bertahap.

### Pendekatan 2 — Hybrid: Agent Xentinel (Rust) + Mesin Remote RustDesk Self-Hosted *(TIDAK DIPILIH)*
Memakai binary open-source RustDesk (`hbbs`/`hbbr`) sebagai mesin remote terpisah.
- **Alasan Tidak Dipilih:** Pemilik proyek menginginkan solusi remote **100% dibangun sendiri** dalam satu sistem utuh tanpa menempel ke aplikasi pihak ketiga dan tanpa jendela status/putus koneksi bawaan pihak ketiga.

### Pendekatan 3 — Adaptasi RMM Open-Source (misal MeshCentral) + Agent Rust Tambahan *(DITOLAK)*
Menggabungkan platform RMM Node.js dengan agent Rust terpisah.
- **Alasan Ditolak:** Arsitektur campur-aduk (Node.js + Rust), duplikasi sinkronisasi perangkat, dan UI bawaan kaku.

**Keputusan Akhir:** Memilih **Pendekatan 1 (100% Custom All-in-One Rust + Website Admin)** dengan rilis bertahap 4 fase agar fungsi remote pengganti aplikasi berbayar tersedia secepat mungkin di Fase 1.

---

## 5. Arsitektur Sistem

```mermaid
flowchart LR
    subgraph ENDPOINT["Laptop / PC Kantor (Windows 10/11 Home & Pro)"]
        SVC["xentinel-service.exe\n(Windows Service - SYSTEM · Session 0)\n• Outbound WSS Client & Offline Queue\n• Signed Auto-Updater (Ed25519 + Rollback)\n• Default-Deny USB/UASP & MTP Guard (SetupAPI)\n• Process Guard (App Blocking)\n• Local DNS Filter (127.0.0.1:53 · >100k Domains + Alerts)\n• Defender Security Audit & Asset Collector\n• Remote PowerShell & SendSAS (Ctrl+Alt+Del)"]
        HLP["xentinel-helper.exe\n(Interactive User / Winlogon Session)\n• DXGI Screen Capture (Dirty-Tile Adaptive)\n• Remote Input Injection (SendInput)\n• Mouse / Keyboard / Monitor Tracker\n• Active Window & App Tracker"]
        SVC <-->|"ACL-Locked Named Pipe"| HLP
    end

    subgraph VPS["VPS Indonesia (3 vCPU · 6 GB RAM · 80 GB NVMe)"]
        CADDY["Caddy Reverse Proxy\n(HTTPS / WSS Auto-TLS · Port 443)"]
        API["Xentinel Core Server (Rust / Axum)\n• REST API & Admin Auth/RBAC\n• Agent WebSocket Hub (50–200+ Devices)\n• Zero-Transcode Binary Remote/LiveView Relay\n• Remote Shell & File Relay\n• Signed Agent Release & Blocklist Sync Server"]
        DB[("PostgreSQL 16\nAssets, Policies, DNS Lists,\nAudits, Activity Buckets, Immutable Logs")]
        CADDY --> API
        API --> DB
    end

    subgraph ADMIN["Workstation Admin IT"]
        WEB["Website Admin Xentinel (Browser)\nDesain: Cobalt Command Modular (Navy + Putih-Biru)\n• Remote Penuh & Live View Canvas\n• Monitoring Aktivitas & Audit Defender\n• Kebijakan USB/MTP/App/DNS & Aset\n• Auto-Update Canary Console"]
    end

    SVC <-->|"Outbound WSS (TLS 443)"| CADDY
    WEB <-->|"HTTPS / Binary WSS (TLS 443)"| CADDY
```

### Mengapa Agent Windows Memakai 2 Proses (`service` + `helper`)?
Windows menerapkan *Session 0 Isolation*: sebuah *Windows Service* (`LocalSystem`) tidak bisa langsung menangkap layar desktop user aktif atau menyuntikkan input mouse/keyboard ke sesi interaktif. Oleh karena itu:
1. **`xentinel-service.exe`** berjalan di Session 0 sebagai `NT AUTHORITY\SYSTEM` — aktif sejak Windows boot (bahkan sebelum user login), menjaga koneksi online, melakukan auto-update tanpa login admin, menegakkan blokir USB/MTP/app, menjalankan Local DNS Filter, mengaudit Windows Defender & OS, mengeksekusi *Remote Shell*, serta mengirim sinyal `Ctrl+Alt+Del` (`SendSAS`).
2. **`xentinel-helper.exe`** diluncurkan dan diawasi otomatis oleh `xentinel-service.exe` di sesi interaktif user aktif (serta beralih otomatis ke desktop aman `Winlogon` saat muncul layar **UAC** atau **Lock Screen** menggunakan token `SYSTEM`) untuk menangani *DXGI screen capture*, injeksi mouse/keyboard saat remote, dan pelacakan aktivitas mouse/keyboard/monitor/jendela aktif. Keduanya berkomunikasi melalui *Windows Named Pipe* yang dikunci ACL khusus `SYSTEM` dan proses *helper*.

---

## 6. Spesifikasi Kebutuhan Fungsional

### 6.1. Instalasi, Enrollment & Auto-Update (Tanpa Login Admin)
- **Single Unified Installer (Pre-Configured / Zero Ketik Manual):** Admin membuat **Enrollment Token** di Website Admin (dengan grup awal, masa berlaku, dan batas kuota perangkat) lalu mengunduh paket installer siap pakai (`xentinel-setup.exe` + konfigurasi awal berisi URL server & token). Tim IT cukup klik kanan *Run as Administrator* sekali per laptop tanpa mengetik ulang alamat server atau login admin di tiap perangkat. Installer memasang `xentinel-service.exe` dan `xentinel-helper.exe` ke `C:\Program Files\Xentinel\`, memasang **Sertifikat Root CA Internal Perusahaan** ke *Trusted Root / Trusted Publishers*, mengunci folder `C:\ProgramData\Xentinel\` dengan ACL khusus `SYSTEM`/`Administrators`, dan menyalakan service tanpa restart.
- **Catatan Instalasi Windows Defender Tamper Protection:** Karena seluruh perangkat menggunakan Windows Defender bawaan (dengan *Tamper Protection* aktif secara default yang memblokir skrip *exclusion* otomatis), prosedur instalasi satu kali oleh IT menyertakan langkah ringkas (~30 detik) menambahkan pengecualian folder `C:\Program Files\Xentinel` dan `C:\ProgramData\Xentinel` di Windows Security UI agar pembaruan biner otomatis (*auto-update*) ke depan tidak pernah dikarantina.
- **First-Boot Enrollment (Auto-Approve) & Autentikasi Perangkat:**
  1. Saat service menyala pertama kali, agent membuat **pasangan kunci kriptografis Ed25519 unik** lokal (`private key` tidak pernah keluar dari laptop) serta membaca **Hardware Fingerprint** (BIOS/Motherboard Serial Number + MachineGuid Windows) agar laptop yang di-reinstall tidak tercatat ganda.
  2. Agent mengirim `POST /api/v1/agent/enroll` (HTTPS port 443) berisi `enrollment_token`, `device_public_key`, dan `hardware_fingerprint`.
  3. Dengan mode **Auto-Approve (Opsi 1)**, server memvalidasi token, menerbitkan `device_id` unik, menyimpan `device_public_key`, dan mengembalikan kebijakan awal. Token dapat langsung dinonaktifkan/di-expire oleh admin setelah 50 laptop selesai dipasang.
  4. Agent langsung **menghapus `enrollment_token` lokal** setelah terdaftar. Seluruh koneksi harian memakai koneksi **outbound WSS port 443** dengan verifikasi *challenge-response* Ed25519 (heartbeat 30 detik, auto-reconnect *exponential backoff*). Perangkat hilang/dicuri dapat langsung dicabut (*Revoke Device*) satu per satu dari Website Admin tanpa mengganggu perangkat lainnya.
- **Auto-Update Aman & Tahan Gagal (*Zero Admin Login*):**
  1. Admin mengunggah binary rilis baru (sudah ditandatangani *Authenticode* internal) beserta manifest tertandatangani kunci privat **Ed25519** di Website Admin.
  2. Mendukung **Canary / Staged Rollout** (*usulan desain*): update diuji terlebih dahulu di grup *Canary* (misal 2 laptop IT) sebelum didorong ke seluruh 50 perangkat.
  3. `xentinel-service` (`SYSTEM`) mengunduh paket di latar belakang, memverifikasi tanda tangan Ed25519 + hash SHA-256 terhadap kunci publik tertanam, menerapkan pergantian binary secara atomik, dan me-restart service tanpa perlu login admin.
  4. **Rollback Otomatis:** Jika versi baru gagal menyala atau gagal terhubung kembali dalam 60 detik, *watchdog* otomatis mengembalikan versi stabil sebelumnya dan melaporkan status `rolled_back` ke Website Admin.
- **Offline Buffering:** Saat offline, agent tetap menegakkan seluruh kebijakan lokal (*cached USB whitelist, app blocklist, DNS blocklist*) dan menyimpan data aktivitas/audit/pelanggaran ke antrean lokal terenkripsi (maksimum 100 MB FIFO) untuk disinkronkan otomatis saat kembali online.

### 6.2. Mesin Remote Desktop & Live View (100% Buatan Sendiri)
Berjalan dalam **satu layar terpadu di Website Admin** dengan perpindahan mode instan:
- **Mode 1 — Live View (*Pantau Layar / View-Only*):**
  - Berjalan **on-demand saja** (0 bandwidth & 0 beban capture saat tidak ditonton).
  - Menangkap layar via **Windows DXGI Desktop Duplication** (fallback GDI bila diperlukan), mengirim *dirty-tile* WebP/JPEG adaptif pada 1–5 FPS melalui relay biner WSS VPS ke `<canvas>` browser admin.
  - **100% diam-diam** (tidak menggerakkan kursor, tanpa pop-up di layar karyawan).
- **Mode 2 — Remote Kendali Penuh (*Unattended Interactive Control*):**
  - Admin beralih dari *Live View* atau langsung klik **"Remote"** di tabel perangkat tanpa menunggu karyawan menekan *Accept*.
  - *Frame rate* naik otomatis ke **10–30 FPS adaptif** (hanya mengirim *dirty tiles* bagian layar yang berubah agar teks aplikasi kantor tetap tajam dan hemat bandwidth).
  - **Injeksi Input & Floating Auto-Hide Control Bar (Mode 1 — Terkunci untuk Fase 1):** Meneruskan mouse (koordinat multi-monitor akurat), klik, *scroll*, dan keyboard (`SendInput` *scancode*). Seluruh kontrol sesi dibungkus dalam **Floating Top Bar Auto-Hide** bergaya *Cobalt Command* di tepi atas layar (otomatis meluncur sembunyi menjadi *cyan notch* tipis saat kursor menjauh agar tidak menutupi title bar/tab Windows target, dapat di-**Pin** dan digeser **Kiri / Tengah / Kanan**), lengkap dengan popover putih Bento untuk pemilih Monitor 1/2/Semua, **Tombol Khusus Windows** (`Ctrl+Alt+Del` via `SendSAS`, `Win`, `Alt+Tab`, `Task Manager`, `Lock Screen`), Kualitas/FPS adaptif, *Sync Clipboard*, dan akses cepat *Remote Shell*.
  - **Dukungan Layar UAC & Lock Screen:** `xentinel-service` (`SYSTEM`) mendeteksi perpindahan ke desktop aman `Winlogon` dan mengalihkan sesi *helper* sementara ke desktop tersebut agar admin dapat mengklik prompt UAC Administrator maupun membuka Lock Screen dari jarak jauh.
  - **Pengaman Sesi:** Otomatis berhenti saat tab ditutup atau *idle*; setiap sesi & perpindahan mode tercatat di **Log Audit Admin** permanen.
  - *(Rencana Lanjutan Fase 2+ — Mode 2 Side-Edge Auto-Hide Dock):* Halaman remote & monitor alert yang sama dapat dibungkus menjadi **Xentinel Admin Desktop App (Tauri)** dengan **Side-Edge Auto-Hide Dock** yang menempel di tepi kanan Windows admin untuk menerima alert USB/DNS (1-klik *Izinkan*) dan loncat cepat *Remote / Live View* tanpa membuka browser.
- **Alat Troubleshooting Tambahan (*usulan desain*):**
  - **Remote PowerShell / CMD (One-Shot Command Runner):** Kirim perintah/skrip -> output `stdout`/`stderr` mengalir real-time dengan *timeout* deterministik -> tersimpan rapi di audit log sebagai `(command, exit_code, stdout, stderr)`.
  - **Transfer File (Fase 2):** Jelajah direktori, unggah file perbaikan/installer, dan unduh file log (dengan batas ukuran dan audit log).

### 6.3. Monitoring Aktivitas User (Mouse, Monitor, Keyboard)
- **Prinsip Privasi & Bersih dari Defender:** Tidak memakai *low-level keyboard hook* (`SetWindowsHookEx`) dan tidak merekam karakter ketikan/password.
- **Mekanisme Deteksi Bersih (*usulan desain*):**
  - `xentinel-helper` mengecek `GetLastInputInfo()` dan `GetCursorPos()` tiap 1 detik di sesi user aktif:
    - Pergerakan kursor -> **waktu aktif mouse**.
    - Perubahan *timestamp* input tanpa pergerakan kursor -> **waktu aktif keyboard**.
    - Tanpa input melewati ambang *idle* (default: **5 menit**, dapat diatur) -> **waktu idle**.
  - Memantau status layar & sesi (`WTSRegisterSessionNotification` + *power broadcast*): **Aktif**, **Idle**, **Layar Terkunci (Lock Screen)**, **Display Off / Sleep**, atau **Offline / Logged Off**.
  - Mencatat nama proses aplikasi & judul jendela aktif (`GetForegroundWindow`) beserta durasi pemakaiannya.
- **Agregasi & Pelaporan:** Diringkas per **1 menit** di sisi agent dan dikirim ke server tiap 1–5 menit. Website Admin menampilkan timeline harian, total jam aktif vs *idle* vs terkunci, tren mingguan/bulanan, dan daftar aplikasi teratas.

### 6.4. Pembatasan Penggunaan (*Policy Enforcement* — Kompatibel Windows Home & Pro)
Kebijakan diterapkan per **Grup Perangkat** dengan opsi **override per perangkat**. Karena armada mencampur **Windows Home dan Pro**, seluruh mekanisme penegakan dijalankan langsung oleh `xentinel-service` (`SYSTEM`) tanpa bergantung pada GPO.

#### A. Kontrol USB Storage & HP MTP (*Default-Deny — Setiap Storage Wajib Memiliki Izin*)
- **Postur Default:** **Semua penyimpanan eksternal diblokir secara default** kecuali terdaftar dan diizinkan pada **Daftar Whitelist Storage** di Website Admin (mendukung mode kebijakan per grup: *Wajib Izin/Whitelist [Default]*, *Blokir Total Tanpa Pengecualian*, *Read-Only Global*, atau *Izinkan Semua* khusus grup IT).
- **Perangkat yang Selalu Diizinkan (Tidak Pernah Diblokir):** Mouse, keyboard, headset/audio USB, webcam, dongle presentasi, printer USB, **pengisian daya (charging) HP**, serta **USB Tethering HP (RNDIS / NCM)**.
- **Penegakan USB Mass Storage & SSD/HDD Eksternal (UASP) — Murni User-Mode Rust (Home & Pro):**
  - `xentinel-service` memantau kedatangan perangkat secara real-time (`CM_Register_Notification` / PnP event + rekonsiliasi berkala) dan memeriksa **Hardware/Device Instance ID & USB Serial Number**:
    - **Tidak ada di Whitelist:** Langsung menonaktifkan *device node* penyimpanan lewat Windows Configuration Manager / SetupAPI (`CM_Disable_DevNode` / `DICS_DISABLE`) dan me-offline-kan volume bila sempat ter-mount (`IOCTL_VOLUME_OFFLINE`), lalu mengirim **Alert Pelanggaran USB** ke Website Admin.
    - **Ada di Whitelist (Mode *Read-Write*):** Dibiarkan aktif dan dapat dibaca/tulis penuh.
    - **Ada di Whitelist (Mode *Read-Only*):** Menerapkan atribut *Read-Only* pada disk target (`IOCTL_DISK_SET_DISK_ATTRIBUTES` dengan `DISK_ATTRIBUTE_READ_ONLY` + `StorageDevicePolicies\WriteProtect` untuk flashdisk standar). *(Catatan teknis user-mode: bekerja konsisten pada flashdisk standar & mayoritas HDD/SSD eksternal tanpa kernel driver WHQL berbayar; jika sebuah perangkat UASP menolak atribut read-only secara hardware/driver, kebijakan fallback-nya otomatis memblokir perangkat tersebut demi keamanan data).*
- **Penegakan Blokir Transfer File HP via Kabel USB (MTP / PTP — WPD):**
  - Karena HP tersambung sebagai *composite USB device*, `xentinel-service` secara selektif menonaktifkan **hanya child interface Windows Portable Devices (`WPD` / kelas `{eec5ad98-8080-425f-922a-dabf3de3f69a}` untuk MTP/PTP)** kecuali ID perangkat HP tersebut secara eksplisit diizinkan oleh admin.
  - Interface daya (*charging*) dan interface jaringan (*RNDIS / NCM USB Tethering*) pada kabel yang sama tetap aktif normal.
- **Alur Cepat Izin Storage (UX Admin):** Setiap alert perangkat storage/HP yang terblokir menampilkan **Nama Perangkat, VID/PID, dan Serial Number** disertai tombol **1-Klik "Izinkan ke Whitelist"** (pilih *Read-Write* atau *Read-Only*, berlaku untuk 1 laptop atau grup tertentu) sehingga admin tidak perlu menyalin Device ID secara manual.

#### B. Blokir Aplikasi Tertentu
- Aturan blokir berdasarkan **nama executable** (misal `anydesk.exe`, `teamviewer.exe`, `utorrent.exe`), **pola path**, atau **hash SHA-256** (mencegah bypass dengan ganti nama file).
- `xentinel-service` memantau proses baru di sesi user, langsung menghentikan proses terlarang, mengirim log pelanggaran ke Website Admin, dan *(usulan desain)* menampilkan notifikasi ringan bahwa aplikasi diblokir oleh kebijakan IT kantor.

#### C. Blokir Website Skala Besar (>1.000 Domain) & Alert Pelanggaran Real-Time
- **Mekanisme Utama — Local DNS Filtering Proxy di `xentinel-service.exe` (Rust):**
  - `xentinel-service` menjalankan DNS resolver ringan lokal pada `127.0.0.1:53` (UDP/TCP) dengan struktur pencocokan domain *radix/trie* di memori yang mampu menangani **>1.000 hingga 100.000+ domain dan wildcard subdomain** (`*.domain.com`) dengan penggunaan RAM < 10 MB dan latensi sub-milidetik.
  - Mendukung **daftar kurasi admin** sekaligus **impor daftar kategori besar** (misal: *Judi Online, Media Sosial, File Sharing Eksternal, Streaming, Konten Dewasa, Malware*) yang disinkronkan secara terkompresi (delta/Zstd) dari VPS.
  - **Pencegahan Bypass DNS-over-HTTPS (DoH):** Agent menulis kebijakan resmi browser Chrome, Edge, dan Firefox (`DnsOverHttpsMode = off`) agar browser selalu melewati resolver sistem (`127.0.0.1:53`) dan tidak diam-diam memintas blokir.
  - **Alert & Log Pelanggaran Website:** Setiap kali browser atau aplikasi mencoba mengakses domain yang diblokir:
    1. Resolver langsung mengembalikan `NXDOMAIN` / `0.0.0.0` (memblokir HTTP & HTTPS tanpa SSL MITM).
    2. Agent mencatat **Event Pelanggaran Website** (`timestamp`, `device_id`, `logged_in_user`, `domain`, `kategori`) dan mengirim **Alert Real-Time** ke Website Admin (dengan *deduplication/rate-limit* per domain per menit agar 1 halaman web yang memuat banyak sub-domain tidak membanjiri alert).
  - **Keamanan Koneksi & Fail-Open (Wajib):**
    - Agent memantau perubahan adapter jaringan secara dinamis (`NotifyIpInterfaceChange`) saat laptop berpindah Wi-Fi kantor, Wi-Fi rumah, atau tethering HP, lalu meneruskan query domain legal ke upstream DNS asli dari DHCP/ISP (sehingga nama host internal kantor dan *captive portal* Wi-Fi publik tetap berjalan).
    - **Fail-Open Otomatis:** Saat service dihentikan/di-uninstall secara bersih atau terjadi kegagalan upstream lokal, konfigurasi DNS adapter otomatis dikembalikan ke DHCP bawaan agar laptop karyawan tidak pernah terputus dari internet.

### 6.5. Audit Keamanan Laptop (Dioptimalkan untuk Windows Defender)
Pemindaian otomatis berkala (default: tiap 6 jam + saat boot + pemicu manual dari Website Admin):
1. **Audit Windows Defender Mendalam:** Query langsung ke WMI `MSFT_MpComputerStatus` (`root\Microsoft\Windows\Defender`) — memeriksa *Real-Time Protection*, *Behavior Monitoring*, *Tamper Protection*, versi & usia definisi virus (alert jika > 3 hari tidak update), serta tanggal *Quick/Full Scan* terakhir.
2. **Status Windows Firewall:** Memeriksa status aktif pada profil *Domain*, *Private*, dan *Public*.
3. **Status Enkripsi Disk (BitLocker / Device Encryption):** Memeriksa status enkripsi drive sistem (`C:`) dan drive lokal lainnya (menyesuaikan kemampuan Windows Home Device Encryption vs Windows Pro BitLocker).
4. **Status Windows Update:** Versi/build OS, tanggal update terakhir, dan pembaruan keamanan tertunda.
5. **Audit Akun Administrator Lokal:** Memantau seluruh anggota grup lokal `Administrators` — memicu **Alert Keamanan** bila muncul akun admin tak dikenal.
6. **Perubahan Software Terpasang (*Software Diff*):** Mendeteksi software yang baru dipasang atau dihapus sejak pemindaian terakhir (Registry Uninstall 32/64-bit & per-user).
7. **Skor Kepatuhan (*Compliance Score* 0–100):** Dihitung otomatis per perangkat untuk menyoroti laptop berisiko tinggi.

### 6.6. Manajemen Aset IT
- **Data Otomatis dari Agent:** Hostname, Serial Number BIOS/Motherboard, Merek & Model, CPU, RAM, Disk (kapasitas total, sisa ruang, status kesehatan dasar), versi & edisi Windows (Home/Pro + build), IP lokal/publik & MAC Address, user Windows terakhir login, *uptime*, dan daftar software terpasang.
- **Metadata Aset di Website Admin:** Kode/Tag Aset perusahaan, nama karyawan pemegang, departemen/divisi, lokasi/cabang, tanggal beli, masa garansi, status aset (`Aktif`, `Stok/Cadangan`, `Servis`, `Rusak/Pensiun`), catatan fisik, dan **riwayat serah terima**.
- **Ekspor & Pengingat:** Ekspor daftar aset ke CSV/Excel serta notifikasi garansi mendekati habis atau kapasitas disk kritis (<10%).

---

## 7. Sistem Desain Visual & UI/UX: **Cobalt Command Modular** *(TERKUNCI)*

Desain Website Admin & Konsol Remote mengunci **Cobalt Command Modular** (clean, terang, futuristik dengan warna putih dan biru) dengan logo resmi **Crosshair Nexus** (`assets/brand/xentinel-*.svg`). Spesifikasi lengkap token CSS, batas maksimal 7 ukuran font, kamus copywriting semi-Inggris anti-slop, aksesibilitas, dan interaksi *Floating Top Bar Auto-Hide* terdokumentasi di **[design.md](design.md)** (v2.0).

### 7.1. Ringkasan Palet & Dials (`antislop-ui` Verified)
- **Dials:** `ENERGY 2` (Balanced) / `RHYTHM 2` (komposisi per halaman sesuai keputusan admin) / `MOTION 1` (transisi fungsional saja, nol *endless pulse*).
- **2 Warna Inti + 1 Aksen Terukur:** Deep Navy (`#0B1F3A`, Sidebar & Floating Bar), Cobalt Blue (`#2563EB`, CTA utama), dan aksen tunggal Cyan (`#38BDF8`, khusus penanda menu aktif sidebar & *notch* auto-hide), di atas permukaan netral putih (`#FFFFFF` / `#F5F7FB`) dengan kartu datar (`shadow` khusus elemen melayang).
- **Status Semantik:** Hijau `#16A34A` (Online/Aman), Kuning `#D97706` (Idle/Peringatan), Merah `#DC2626` (Blokir/Kritis).

### 7.2. Tipografi (Maksimal 7 Ukuran Font), Ikon, & Copywriting
- **Tipografi:** `Exo 2` (Heading/Brand), `IBM Plex Sans` (Body/Tabel), `JetBrains Mono` (`tabular-nums` untuk angka KPI, IP, Serial USB, Shell), dikunci ketat pada **maksimal 7 token ukuran font** (`--fs-1` s/d `--fs-7`: `12, 13, 14, 16, 20, 28, 32px`).
- **Ikon & Aksesibilitas:** 100% **Phosphor Icons** (`regular` weight, tanpa emoji), indikator status berupa titik solid + teks (tanpa glow/pulse), kontras minimal WCAG AA `4.5:1`, navigasi keyboard penuh, dan mematuhi `prefers-reduced-motion`.
- **Copywriting UI (Anti-Slop, Semi Bahasa Inggris):** Istilah teknis IT standar memakai Bahasa Inggris (*Devices, Live View, Remote Control, Policies, Whitelist, Security Audit, IT Assets, Auto-Update, Canary, Rollback*), sedangkan kalimat alert, instruksi, empty/loading/error state memakai Bahasa Indonesia yang lugas tanpa buzzword AI dan tanpa em dash.

---

## 8. Kebutuhan Non-Fungsional & Anggaran Kapasitas VPS

### 8.1. Target Ringan di Laptop Windows (Agent Rust)
- **RAM:** < 40 MB saat *idle* (termasuk *Local DNS Filter* in-memory); < 95 MB saat sesi Remote/Live View aktif.
- **CPU:** < 1% rata-rata saat *idle*; < 12% saat sesi Remote interaktif aktif.
- **Ukuran Installer:** < 15 MB untuk 1 file installer tunggal Xentinel.

### 8.2. Anggaran Sumber Daya VPS (`3 vCPU · 6 GB RAM · 80 GB NVMe`)
| Komponen di VPS | Estimasi RAM | Estimasi Disk | Catatan |
|---|---:|---:|---|
| OS Ubuntu + Docker Engine | ~500 MB | ~8 GB | Sistem dasar & image container |
| PostgreSQL 16 | ~700 MB | ~3–6 GB / tahun | Termasuk log alert DNS/USB + kebijakan retensi |
| Xentinel Core Server (Rust) | ~180 MB | ~2 GB | Relay WSS remote, daftar blokir DNS, & rilis agent |
| Caddy Reverse Proxy + TLS | ~50 MB | ~100 MB | HTTPS/WSS otomatis Let's Encrypt (port 443) |
| Backup Harian DB (14 hari) | — | ~2 GB | Dump terkompresi lokal (rotasi otomatis) |
| **Total Terpakai** | **~1,43 GB / 6 GB** | **~15–18 GB / 80 GB** | **Sisa >4,5 GB RAM & >60 GB NVMe lega** |

*Estimasi Bandwidth Remote Relay:* Relay biner WSS bersifat *zero-transcode* (CPU VPS <3% untuk 1–5 sesi remote bersamaan; bandwidth rata-rata 150–600 KB/detik per sesi aktif).

### 8.3. Kebijakan Retensi Data (*Usulan Desain*)
- **Streaming Remote & Live View:** Murni *pass-through* di memori (tidak direkam ke disk VPS).
- **Aktivitas Detail (per 1 menit) & Event Alert DNS/USB:** Disimpan **90 hari**, lalu diringkas menjadi rekap harian yang disimpan **365 hari**.
- **Snapshot Audit Keamanan & Perubahan Software:** Disimpan **365 hari**.
- **Log Audit Admin (Remote, Live View, Shell, Kebijakan):** Disimpan minimal **365 hari** (*append-only*, tidak bisa dihapus dari UI).

### 8.4. Keamanan & RBAC
- **Autentikasi Website Admin (*usulan desain*):** Password ter-hash Argon2id + dukungan **2FA (TOTP)** + *rate-limiting* login + 3 peran (`Super Admin`, `IT Operator`, `Auditor Read-Only`).
- **Anti-Tamper Standar Enterprise:** Service DACL dan folder `C:\ProgramData\Xentinel` dikunci hanya untuk `SYSTEM` dan `Administrators` agar karyawan tidak dapat menghentikan service, mematikan Local DNS Filter, atau menghapus agent.

---

## 9. Peta Halaman Website Admin (Information Architecture)

1. **Dashboard Ringkasan:** Status online/offline armada, skor keamanan rata-rata, feed alert real-time (percobaan USB/MTP tidak berizin + tombol 1-klik *Whitelist*, akses website terlarang, aplikasi diblokir, Defender nonaktif, admin lokal baru), dan sesi remote terakhir.
2. **Armada Perangkat:** Tabel 50 perangkat dengan pencarian, filter grup/edisi Windows/status/kepatuhan, serta aksi cepat: **Remote**, **Live View**, **Shell**, dan **Detail**.
3. **Konsol Remote & Live View (Unified Viewport + Floating Top Bar Auto-Hide):** Layar remote *fullscreen-ready* dengan **Floating Top Bar Auto-Hide** di tepi atas (otomatis menyusut menjadi garis *cyan* tipis, mendukung *Pin* dan posisi Kiri/Tengah/Kanan), saklar instan **Live View ↔ Kendali Penuh**, serta popover putih Bento untuk pemilih monitor, pengatur kualitas/FPS adaptif, tombol khusus (`Ctrl+Alt+Del`, `Win`, `Alt+Tab`, `Lock Screen`), *Sync Clipboard*, dan *Remote Shell*.
4. **Halaman Detail Perangkat (Tab):** Ringkasan & Aset · Live View · Aktivitas User (Mouse/Keyboard/Monitor/Aplikasi) · Audit Windows Defender & Keamanan · Kebijakan Aktif · Remote Shell & Transfer File · Riwayat Event & Pelanggaran.
5. **Manajemen Kebijakan & Grup:** Grup perangkat, **Whitelist USB & Storage Resmi** (termasuk antrean perangkat baru yang minta izin), Daftar Blokir Aplikasi, serta **Daftar Blokir Website & Kategori DNS (>1.000 domain + impor daftar)**.
6. **Manajemen Aset IT:** Inventaris keseluruhan, riwayat serah terima, pengingat garansi, ekspor CSV/Excel.
7. **Rilis & Auto-Update:** Unggah paket rilis tertandatangani Ed25519, uji di grup *Canary*, pantau status per perangkat (`pending`, `downloading`, `updated`, `rolled_back`), lalu promosikan ke seluruh armada.
8. **Audit Log & Pengaturan:** Log permanen aksi admin, manajemen user/RBAC, generator *Enrollment Token*, kesehatan VPS, dan pengaturan retensi.

---

## 10. Prosedur Pengerjaan & Rencana Pengembangan Bertahap (*Phased Delivery*)

Pengembangan dijalankan dengan pendekatan **Local-First (Opsi A)**: dibangun dan diuji terlebih dahulu secara lokal di PC Windows dev (Rust + PostgreSQL 16 lokal) bersama lingkungan uji terisolasi (VM Windows atau 1-2 laptop cadangan Home & Pro) sebelum menyewa/deploy ke VPS Indonesia saat Fase 1 siap masuk uji *Canary*.

- **Tahap 0 — Persiapan Lingkungan & Repositori:** Inisialisasi Git monorepo, pemasangan toolchain Rust (`rustup` + MSVC Build Tools) dan PostgreSQL 16 lokal, serta penyiapan 1 VM/laptop uji Windows terisolasi.
- **Tahap 1 — Spike Teknis Remote Engine:** Validasi awal bagian paling berisiko (komunikasi 2 proses `xentinel-service <-> xentinel-helper` via ACL Named Pipe, DXGI *dirty-tile* capture, relay WebSocket biner lokal ke `<canvas>` browser, `SendInput` mouse/keyboard, dan **Floating Top Bar Auto-Hide Mode 1**) sebelum membangun halaman CRUD penuh.
- **Fase 1 — Fondasi, Auto-Update & Xentinel Remote Engine v1 (MVP Pengganti Remote Mahal):**
  - Stack VPS (Caddy Auto-TLS, Xentinel Rust Server, PostgreSQL 16, Website Admin **Cobalt Command** + Auth/RBAC + Audit Log).
  - Installer tunggal Windows + Sertifikat Root CA internal + `xentinel-service` + `xentinel-helper` (enrollment, koneksi WSS 443, offline queue, auto-update tertandatangani Ed25519 dengan *Canary* + *Rollback*).
  - **Xentinel Custom Remote & Live View Engine v1:** Capture DXGI (fallback GDI), streaming *dirty-tile* adaptif WSS, mode *Live View* (diam-diam) & *Kendali Penuh* (mouse/keyboard/multi-monitor + **Floating Top Bar Auto-Hide Mode 1** + dukungan UAC/Lock Screen/`SendSAS`), Remote PowerShell (*one-shot* real-time), dan data aset hardware dasar.
  - *Target Hasil:* Tim IT dapat langsung mengganti aplikasi remote berbayar dengan sistem 100% buatan sendiri.
- **Fase 2 — Monitoring Aktivitas User & Penyempurnaan Remote v1.5:**
  - Pelacakan durasi aktif mouse, keyboard, idle, status layar/terkunci (`GetLastInputInfo` + `GetCursorPos`), serta aplikasi & judul jendela aktif + grafik laporan harian/mingguan.
  - Penyempurnaan Remote: Transfer File lewat web, sinkronisasi clipboard teks, optimasi jaringan lambat, dan *(lanjutan)* aplikasi desktop admin tipis berbasis **Tauri** dengan **Side-Edge Auto-Hide Floating Dock (Mode 2)**.
- **Fase 3 — Mesin Pembatasan Penggunaan (USB/MTP Default-Deny, Aplikasi, & Local DNS Filter):**
  - Kontrol USB/UASP & HP MTP *default-deny* kompatibel Windows Home & Pro (SetupAPI/PnP guard, tetap izinkan *charging*, *USB tethering*, dan periferal non-storage) + alur 1-klik *Whitelist* (Read-Write / Read-Only) + alert pelanggaran.
  - Blokir aplikasi (nama/path/hash SHA-256).
  - **Local DNS Filtering Proxy (`127.0.0.1:53`)** untuk >1.000–100.000+ domain + impor kategori + kebijakan nonaktif DoH browser + alert pelanggaran real-time + pengaman *fail-open* & *captive portal*.
- **Fase 4 — Audit Keamanan Defender, Manajemen Aset Penuh & Pemantapan Produksi:**
  - Mesin Audit Keamanan lengkap berbasis Windows Defender (`MSFT_MpComputerStatus`), Firewall, BitLocker/Device Encryption, Windows Update, Admin Lokal, Software Diff, dan Compliance Score.
  - Alur Manajemen Aset penuh (riwayat serah terima, pengingat garansi, ekspor CSV/Excel).
  - Backup otomatis PostgreSQL, uji ketahanan 50+ perangkat simultan, serta panduan *deployment* & *Defender Tamper Protection setup* untuk tim IT.

---

## 11. Ringkasan Keputusan & Batas Kewenangan Builder

### Keputusan yang Ditetapkan Pemilik Proyek
- Target khusus **Windows (campuran Windows Home & Pro)**, ~50 perangkat, Workgroup/standalone, antivirus **Windows Defender saja**, wajib **online** lewat internet.
- **100% bangun sendiri tanpa RustDesk (Pendekatan 1):** agent Rust ringan, server Rust, Website Admin, dan mesin Remote Desktop/Live View buatan sendiri dalam 1 sistem utuh.
- Instalasi sekali via Administrator + **auto-update otomatis tanpa login admin**.
- Monitoring aktivitas mencatat durasi aktif/idle mouse, keyboard, status layar, dan aplikasi aktif (**bukan** keylogger/perekam password).
- Pembatasan: **USB & HP MTP wajib berizin (*default-deny* + *Whitelist* / *Read-Only*)** dengan tetap mengizinkan *charging*, *USB tethering*, dan periferal non-storage; **blokir aplikasi tertentu**; serta **blokir website >1.000 domain lengkap dengan alert pelanggaran ke admin**.
- Audit keamanan & manajemen aset mengikuti cakupan standar Windows yang disepakati.
- Hosting di **1 VPS Indonesia (`3 vCPU, 6 GB RAM, 80 GB NVMe`)**.
- Desain visual Website Admin & Konsol Remote: **Cobalt Command Modular** (clean & futuristik, Navy Rail + ruang kerja putih-biru) dengan **Mode 1 — Floating Top Bar Auto-Hide** untuk Fase 1 dan **Mode 2 — Side-Edge Auto-Hide Dock (Tauri)** disimpan untuk pengembangan lanjutan Fase 2+ (detail di `design.md`).

### Keputusan Desain yang Kami Ambil *(Silakan Koreksi Jika Ada yang Berbeda)*
1. **Arsitektur 2 proses Windows** (`xentinel-service` + `xentinel-helper`) dengan perpindahan desktop `Winlogon` agar Remote tetap bisa mengklik layar UAC & Lock Screen.
2. **Kontrol USB/MTP murni *user-mode* Rust** (SetupAPI/PnP + `IOCTL_DISK_SET_DISK_ATTRIBUTES`) agar berjalan di Windows Home & Pro tanpa biaya sertifikat *kernel driver* WHQL dan tanpa risiko BSOD (dengan fallback blokir penuh jika perangkat UASP tertentu menolak mode *Read-Only*).
3. **Alur 1-klik "Izinkan ke Whitelist"** langsung dari alert USB/MTP di Website Admin agar IT tidak perlu mengetik Device ID secara manual.
4. **Local DNS Filtering Proxy (`127.0.0.1:53`) + menonaktifkan DoH browser** dengan proteksi *fail-open* & deteksi *captive portal* agar mendukung >1.000–100.000+ domain dan alert pelanggaran real-time tanpa merusak koneksi Wi-Fi karyawan.
5. **Strategi Windows Defender Tamper Protection:** *Internal Authenticode Root CA signing* (Rp0) + langkah 30 detik pengecualian folder di Windows Security saat instalasi awal oleh admin agar auto-update tidak pernah dikarantina.
6. **Remote PowerShell model *One-Shot Command Runner*** dengan output real-time dan audit log terstruktur (lebih aman dan rapi diaudit di Fase 1 dibanding terminal interaktif *ConPTY*).
7. **Deteksi mouse vs keyboard via `GetLastInputInfo` + `GetCursorPos`** (tanpa *keyboard hook* berisiko Defender).
8. **Stack Server VPS:** Ubuntu 24.04 LTS + Docker Compose + Caddy Auto-TLS + Rust (`Axum`) + PostgreSQL 16 + React/TypeScript/Tailwind SPA.
9. **Tata Kelola:** RBAC 3 tingkat (`Super Admin`, `IT Operator`, `Auditor`), 2FA TOTP, log audit permanen, retensi data otomatis (90/365 hari), serta *Canary Rollout + Auto-Rollback* untuk auto-update.

### Diserahkan kepada Builder (Keputusan Teknis Implementasi)
- Struktur workspace Cargo monorepo, pemilihan crate Rust spesifik (`tokio`, `axum`, `sqlx`, `windows`, `ed25519-dalek`, `hickory-proto`, dll.), protokol biner WSS internal, dan skema migrasi database detail.
- Skema enkripsi penyimpanan antrean offline lokal, detail komponen UI Cobalt Command, serta konfigurasi build/CI untuk kompilasi binary Windows.
