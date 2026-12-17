# Changelog

Semua perubahan penting fork Samsung ini dicatat di sini.

## samsung-v2.11 — 2026-12-17

### Diperbaiki

- **Pin modul selama branch site RKP hidup** (`kernel/compat/rkp.c`, PR #10): tiap branch site yang terpasang memegang referensi modul dan baru melepasnya setelah restore berhasil, sehingga restore yang gagal tidak lagi meninggalkan branch ke teks modul yang sudah dibebaskan. `selinux_hide` kini mempertahankan pointer `orig_*` saat restore gagal supaya unhook bisa dicoba lagi.
- **Late-load idempotent per boot** (`userspace/ksud`, PR #11): late-load yang sudah selesai di boot yang sama di-skip total (marker `/data/adb/ksu/.late_load_done` berisi boot id), tidak lagi me-replay stage script dan mount metamodule. Marker hilang/basi tetap menjalankan stage sebagai jalur pemulihan.
- **Snapshot SELinux status memakai nilai capture asli** (`kernel/feature/selinux_hide.c`, PR #12): nilai `sequence`/`policyload` tidak lagi dipaksa 4/1; capture yang konsisten disajikan apa adanya, nilai paksa lama hanya fallback untuk capture tidak konsisten (mis. permissive).

### Diuji

- CI hijau di ketiga PR (15/15, 16/16, 15/15) termasuk LKM android16-6.12 dan Build Manager.
- Uji perangkat Samsung SM-X115: PR Manager 32812, 32816, dan 32819 lolos (late-load, root, modul, satu soft reboot, Zygisk Next, Wi-Fi, Morphe). Late-load kedua terbukti langsung selesai tanpa replay. SELinux hide terverifikasi: aplikasi melihat sequence=4/policyload=1/enforcing=1, status asli kernel sequence=14/policyload=6/enforcing=1.

## samsung-v2.10 — 2026-12-17

### Diperbaiki

- **KDP `assign_pgd` di bawah `task_lock`** (`kernel/compat/kdp.c`): penggantian page table kini terserialisasi dengan instalasi cred, sehingga tidak ada celah pasangan cred/pgd dari dua generasi berbeda.
- **Urutan exit `ksu_cred`** (`kernel/core/init.c`): cred dilepas sebelum `exit_jailbreak()` mematikan jalur KDP, sehingga pelepasannya memakai jalur KDP yang benar untuk cred read-only.

### Diuji

- CI hijau 15/15 termasuk LKM android16-6.12 dan Build Manager.
- Uji perangkat Samsung SM-X115 (PR Manager 32805): aman, semua bagus.

### Diubah

- **Refactor upstream `6f02d301`** (tiann #4099): tanda KSU dipisahkan dari `TIF_SYSCALL_TRACEPOINT`. Konflik `tp_marker.c` mempertahankan `ksu_put_cred()` jalur KDP Samsung. Uji perangkat PR Manager 32808: aman semua (late-load, su, umount, Zygisk Next, Wi-Fi, Morphe, satu soft reboot).

## samsung-v2.9 — 2026-12-17

### Diperbaiki

- **KDP `old_cred` reference** (`kernel/compat/kdp.c`): cred lama sekarang diambil referensinya saat antre (`get_cred`) dan dilepas tepat sekali di semua jalur keluar worker, menutup celah ABA/use-after-free pada jalur su/escape di kernel KDP.
- **Soft reboot teardown barrier** (`userspace/ksud`): stage `emulated-soft-reboot` sekarang dijalankan dua kali — sebelum `stop` dan sekali lagi setelah userspace berhenti, sebelum `post-fs-data` — supaya daemon modul (mis. monitor Zygisk Next) benar-benar mati sebelum daemon baru start. Ini memperbaiki Zygisk Next "User requested to exit" setelah soft reboot.
- Timeout stage `emulated-soft-reboot` dinaikkan 5 detik → 30 detik.
- Soft reboot mengekspor `KSU_EMULATED_SOFT_REBOOT=1` ke script modul.
- `stop`/`start` memakai path absolut `/system/bin/stop` dan `/system/bin/start`.
- `start` selalu dicoba walaupun `post-fs-data` gagal, jadi userspace tidak tertinggal dalam keadaan berhenti.

### Diuji

- CI hijau 17/17 (clippy, rustfmt, clang-format, build ksud/Manager, LKM semua target termasuk android16-6.12).
- Uji perangkat Samsung SM-X115 (Android 16, late-load DirtyFrag): ksud 32801, soft reboot dari Manager normal, Zygisk Next hidup sendiri tanpa perbaikan manual, WiFi normal, YouTube Morphe normal.

### Catatan

- Refactor upstream tiann `6f02d301` (Separate KSU marks from TIF_SYSCALL_TRACEPOINT) sengaja belum diambil; akan jadi commit terpisah dengan uji perangkat sendiri.
- Soft reboot kedua dalam satu sesi root masih bisa mentok logo/blank dan memaksa boot normal (root hilang). Lakukan satu soft reboot per sesi; tunggu 5 menit sebelum menyimpulkan bootloop.

## samsung-v2.8

Rilis sebelumnya; lihat riwayat commit dan tag untuk detailnya.
