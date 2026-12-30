# Windows Defender Exclusion Runbook (30-Second Setup)

Prosedur singkat ini dijalankan IT saat instalasi awal Xentinel pada laptop Windows 10 (21H2+) atau Windows 11 (Home maupun Pro) dengan **Tamper Protection** aktif.

## Mengapa Dilakukan Manual di UI?

Ketika Tamper Protection aktif, Windows Defender memblokir perubahan pengecualian folder melalui skrip otomatis (`Add-MpPreference -ExclusionPath`). Penambahan dua folder Xentinel langsung lewat Windows Security UI hanya membutuhkan sekitar 30 detik dan dilakukan **sekali saja** saat setup laptop.

## Langkah 30 Detik (Sebelum atau Segera Setelah Install)

1. Tekan tombol `Win`, ketik **Windows Security**, lalu tekan `Enter`.
2. Klik **Virus & threat protection**.
3. Di bawah **Virus & threat protection settings**, klik **Manage settings**.
4. Scroll ke **Exclusions**, lalu klik **Add or remove exclusions**.
5. Setujui prompt UAC jika muncul.
6. Klik **+ Add an exclusion** -> **Folder**, lalu tambahkan:
   - `C:\Program Files\Xentinel`
7. Klik **+ Add an exclusion** -> **Folder**, lalu tambahkan:
   - `C:\ProgramData\Xentinel`
8. Tutup jendela Windows Security.

> Catatan: Jangan mematikan **Real-time protection** atau **Tamper Protection**. Biarkan semua proteksi Windows Defender tetap aktif.

## Verifikasi Cepat (Opsional)

Jalankan PowerShell **Run as administrator**:

```powershell
Get-MpPreference | Select-Object -ExpandProperty ExclusionPath
```

Pastikan output memuat kedua path berikut:

- `C:\Program Files\Xentinel`
- `C:\ProgramData\Xentinel`

## Instalasi Agen & Validasi Canary

1. Klik kanan `xentinel-setup.exe`, pilih **Run as administrator**.
2. Installer otomatis:
   - Memasang internal Root CA ke `LocalMachine\Root` dan `LocalMachine\TrustedPublisher`.
   - Menyalin `xentinel-service.exe` dan `xentinel-helper.exe` ke `C:\Program Files\Xentinel`.
   - Mengunci `C:\ProgramData\Xentinel` agar hanya bisa diakses `SYSTEM` dan `Administrators`.
   - Mendaftarkan dan menjalankan `XentinelService` (tanpa reboot) dengan restart otomatis saat crash maupun exit update.
3. Lakukan checklist verifikasi pada 2 laptop Canary (1 Windows Home + 1 Windows Pro):
   - [ ] Laptop muncul **Online** di Website Admin dalam <= 5 detik setelah service jalan.
   - [ ] Field `enrollment_token` sudah terhapus dari `C:\ProgramData\Xentinel\config.json`.
   - [ ] Silent **Live View** menampilkan layar tanpa prompt ke user.
   - [ ] Mode **Remote** dapat mengklik dialog UAC, mengirim `Ctrl+Alt+Del` (`SendSAS`), dan menjalankan one-shot PowerShell.
   - [ ] Auto-update Canary berhasil saat user login sebagai akun **Standard (non-admin)**.
   - [ ] Build uji crash otomatis rollback ke versi sebelumnya dalam <= 60 detik dan melaporkan status `rolled_back`.
   - [ ] Konsumsi RAM agen memenuhi budget: `< 40 MB` saat idle, `< 95 MB` saat sesi remote aktif.
