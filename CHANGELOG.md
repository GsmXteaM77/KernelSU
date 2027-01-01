# Changelog

Semua perubahan penting fork Samsung ini dicatat di sini.

## Belum dirilis

<a id="samsung-v2.18"></a>

## [samsung-v2.18](https://github.com/GsmXteaM77/KernelSU/releases/tag/samsung-v2.18) — 2027-01-01

### Diperbaiki

- **Audit menyeluruh pertama**: overflow buffer JNI Manager pada profil aplikasi, SusFS `inode_permission` yang melewati SELinux selama jendela init, kebocoran FD driver `su` ke shell tujuan, parser `module.prop` yang bisa membuat penghapusan keluar direktori modul, bridge root WebUI yang bocor ke situs eksternal, parser payload OTA, dan password signing yang tercetak ke log CI.
- **Audit menyeluruh lanjutan** (56 file): leak dan use-after-free `add_type()` sepolicy, `tp_marker` yang tidur di atomic context, `ksu_patch_text` yang belum chunk per-page, backup boot gagal yang kini membatalkan flash, parser sepolicy yang tidak lagi menelan rule gagal diam-diam, shell injection magica, nilai persisten feature yang terhapus saat init, hardening parser OTA/Manager, dan kredensial Telegram hardcoded di ksubot yang dipindah ke environment.
- Perbaikan compile sesudahnya: header `linux/mm.h` untuk LKM kernel lama, pattern `Ok` dan trait `Read` di ksud, serta pengenalan fd driver `anon_inode:[ksu_driver]` agar status root Manager terdeteksi.

### Diuji

- Build Manager run #119 hijau semua, termasuk ksud, ksuinit, dan LKM 9 varian KMI.
- Uji perangkat Samsung Galaxy Tab A9 4G SM-X115 lolos lengkap: status root aktif, simpan profil aplikasi, tautan eksternal WebUI terbuka di browser, install modul dari ZIP, dan `su` turun UID 0 ke 2000 dengan shell tetap jalan.

### Catatan

- Kredensial Telegram lama yang pernah ada di kode wajib dirotasi pemilik karena masih ada di riwayat git; workflow harus menyediakan secret environment baru.
- Manager rilis terpasang menimpa Manager sebelumnya; late-load `android16-6.12_kernelsu.ko` dari rilis ini untuk fitur kernel terbaru.

<a id="samsung-v2.17"></a>

## [samsung-v2.17](https://github.com/GsmXteaM77/KernelSU/releases/tag/samsung-v2.17) — 2026-12-31

### Ditambahkan

- **Penghitung bukti spoof + pemicu selftest** (PR #21): baris status `/proc/susfs_spoof_uname` kini diakhiri `cmdline_hits=N avc_hits=N selftest=none|ok|off|fail`. Root menulis `selftest=1` ke node itu untuk menjalankan jalur snapshot spoof yang sama seperti bacaan uid aplikasi, sehingga spoof cmdline/AVC bisa dibuktikan di SM-X115 walau SELinux menolak bacaan aplikasi ke `/proc/cmdline`.

### Diperbaiki

- Format kode: satu baris kosong ganda di `kernel/feature/susfs.c` dihapus, pemeriksaan ClangFormat kini bersih.

### Diuji

- Uji perangkat Samsung Galaxy Tab A9 4G SM-X115: spoof uname terbukti dari sisi aplikasi (release tampil `6.12.58-android16-6-perf`); spoof cmdline terbukti lewat selftest (`cmdline_hits` naik 0→2 sesudah `selftest=1`).
- AVC spoof aktif tetapi belum terbukti di perangkat ini: `avc_hits` tetap 0 dan `selftest=fail` karena kmsg SM-X115 tidak memuat konteks root, jadi tidak ada yang perlu disamarkan. Ini batas pembuktian di perangkat ini, bukan bukti fitur gagal.
- CI hijau 15/15 pada PR #21, termasuk ClangFormat, Build Manager, dan LKM 9 varian KMI.

<a id="samsung-v2.16"></a>

## [samsung-v2.16](https://github.com/GsmXteaM77/KernelSU/releases/tag/samsung-v2.16) — 2026-12-30

### Ditambahkan

- **Spoof uname/cmdline + avc_spoof** (Batch C lanjutan, pekerjaan tertunda sejak samsung-v2.13): sub-toggle `spoof_uname=1` via `/proc/susfs_spoof_uname` (konfigurasi `release=`/`version=`), `spoof_cmdline=1` via `/proc/susfs_spoof_cmdline`, dan `avc_spoof=1` via `/proc/susfs_avc_spoof`. Semua default OFF, hanya saat SusFS utama ON, hanya uid aplikasi >= 10000; root melihat nilai asli. uname release/version ditulis ulang di buffer pengguna, `/proc/cmdline` dan `/proc/bootconfig` dinormalisasi token verified-boot-nya, `/proc/version` mengikuti release spoof, dan bacaan kmsg aplikasi menyamarkan konteks root di baris AVC menjadi konteks shell.
- Batas jujur avc_spoof: upstream menulis ulang tcontext di dalam `avc_audit()` saat log dibuat, yang butuh patch kernel permanen; di model LKM ini itu berarti patch teks kernel, dilarang aturan desain RKP/PXN. Subset yang layak di sini adalah penyaringan jalur baca kmsg untuk uid aplikasi; baris AVC yang sudah dikonsumsi logd/audit netlink tidak ditulis ulang.
- **Tiga toggle Manager** di bawah toggle SusFS utama (Spoof uname, Spoof cmdline, AVC spoof) lewat jalur fitur kernel (ioctl), status tersimpan lewat ksud; node `/proc/susfs_*` tetap ada untuk pemakaian manual root.

### Diuji

- Uji perangkat Samsung Galaxy Tab A9 4G SM-X115 (Manager PR 32904): spoof uname lolos (aplikasi melihat release hasil spoof, root melihat nilai asli); toggle Manager terverifikasi dua arah (ON → kernel `spoof_uname=1 spoof_cmdline=1 avc_spoof=1`, OFF → ketiganya `0`).
- Spoof cmdline tidak terverifikasi dari uid aplikasi karena SELinux perangkat menolak membaca `/proc/cmdline` dan `/proc/bootconfig`.
- CI hijau pada PR #20 dan main, termasuk LKM 9 varian KMI dan Build Manager.

<a id="samsung-v2.15"></a>

## [samsung-v2.15](https://github.com/GsmXteaM77/KernelSU/releases/tag/samsung-v2.15) — 2026-12-30

### Diperbarui

- **Sinkronisasi upstream KernelSU v3.3.2** (PR [#18](https://github.com/GsmXteaM77/KernelSU/pull/18), 15 commit dari tiann/KernelSU main `747fc27a`): perbaikan locking SELinux status file, optimasi SELinux hide context/access (parse-once), preserve SELinux callbacks saat hook rollback, pemisahan flag KSU dari `TIF_SYSCALL_TRACEPOINT`, MO support berdasarkan versi kernel, sync filesystem saat soft reboot, perbaikan WebUI insets/payload/bridge, dan update Miuix 0.9.5-rc07. Konflik merge di `selinux_hide.c`, `setuid_hook.c`, `syscall_hook_manager.c`, `tp_marker.c`, dan `sepolicy.rs` diselesaikan dengan mempertahankan call-through RKP, marking/hook SusFS, Smart Module Banner, dan workflow rilis Samsung.

### Diuji

- CI hijau 17/17 pada PR #18, termasuk LKM 9 varian KMI dan Build Manager.
- Uji perangkat Samsung Galaxy Tab A9 4G SM-X115 (Manager 32887): Manager terpasang menimpa versi lama tanpa root ulang, root aktif, Smart Module Banner bekerja, tombol SusFS ON/OFF normal. SusFS ON: mount kernelsu tidak terlihat di `/proc/mounts`, folder `/data/adb/ksu` normal dari root, tidak ada log error SusFS. SusFS OFF: log kernel mencatat `KernelSU: susfs: set to 0`.

### Catatan

- Konten fork sinkron penuh dengan upstream `747fc27a`; riwayat 15 commit upstream tidak ikut ter-merge (port konten), jadi sinkronisasi berikutnya mungkin konflik lagi di titik yang sama.
- SusFS tetap default OFF.

<a id="samsung-v2.14"></a>

## [samsung-v2.14](https://github.com/GsmXteaM77/KernelSU/releases/tag/samsung-v2.14) — 2026-12-28

### Ditambahkan

- **Smart Module Banner** (PR [#16](https://github.com/GsmXteaM77/KernelSU/pull/16)): setiap modul terpasang mendapat banner otomatis di kartu modul pada UI Material dan Miuix. Warna gradasi dan pola dibuat deterministik dari id modul, lengkap dengan kategori otomatis (sistem, keamanan, identitas, tampilan, audio, kamera, performa, jaringan, generik) dan chip status AKTIF/NONAKTIF/AKAN DIHAPUS/UPDATE/META/WEBUI. Modul nonaktif atau akan dihapus tampil redup.
- **Mode dan gaya banner** di Pengaturan: mode Besar/Kompak/Mati dan gaya Otomatis/Cyber/Minimal/Glass, berubah langsung tanpa restart.
- **Banner bawaan modul** diprioritaskan di atas banner otomatis dengan urutan `banner.webp` > `banner.png` > `banner.jpg/jpeg` > `banner.svg` di folder modul. Bitmap maksimal 8 MB; SVG maksimal 2 MB digambar dengan renderer aman tanpa script/referensi eksternal. Banner rusak atau terlalu besar otomatis kembali ke banner buatan. Gambar di-decode di latar dengan sampling dan cache terbatas agar daftar modul tetap ringan.
- **Signing PR stabil untuk repo sendiri**: build Manager PR dari branch repo ini memakai kunci rilis yang sama, sehingga APK uji berikutnya bisa install menimpa tanpa root ulang selama root aktif. PR dari fork tetap memakai kunci sementara.

### Diuji

- CI hijau pada PR #16, termasuk Build Manager, Clippy, dan Rustfmt.
- Uji perangkat Samsung Galaxy Tab A9 4G SM-X115: banner muncul di semua modul, mode Besar/Kompak/Mati bekerja, gaya Minimal dan Glass jelas berbeda, banner SVG contoh terbaca otomatis, tidak ada teks/tombol tumpang tindih, scroll lancar, UI Material dan Miuix keduanya normal.

### Catatan

- Kategori banner berbasis kata kunci nama/deskripsi modul, jadi sesekali bisa salah klasifikasi.
- SVG dengan script, CSS style, gambar tertanam, atau referensi eksternal tidak digambar dan kembali ke banner otomatis.

<a id="samsung-v2.13"></a>

## [samsung-v2.13](https://github.com/GsmXteaM77/KernelSU/releases/tag/samsung-v2.13) — 2026-12-28

### Ditambahkan

- **SusFS terintegrasi dalam modul KernelSU yang sama** (PR [#15](https://github.com/GsmXteaM77/KernelSU/pull/15)), di belakang fitur `KSU_FEATURE_SUSFS` default **OFF**. Aturan `sus_path` dan `sus_mount` menyembunyikan entri terdaftar dari aplikasi non-root, termasuk dari daftar direktori induknya; akses langsung ditolak, root tetap melihat dan mengakses, fitur dan aturan bertahan sesudah soft-reboot, dan toggle OFF mengembalikan perilaku normal.
- **sus_kstat** (sub-toggle sendiri, default OFF): aplikasi non-root menerima metadata stat palsu yang konsisten untuk path terdaftar pada stat/statx/fstat; root menerima metadata asli dan sub-toggle OFF mengembalikan metadata asli.
- **open_redirect** (sub-toggle sendiri, default OFF): aplikasi non-root yang membuka path sumber terdaftar diarahkan ke berkas target pengganti, termasuk lewat path relatif; root tetap membuka sumber asli.
- **Penutupan celah alias dan proc**: listing lewat bind-mount folder induk tidak lagi membocorkan entri tersembunyi, isi mountpoint tersembunyi tidak dapat di-listing aplikasi secara langsung, hardlink dengan inode sama ikut tersembunyi, dan `/proc/self/mounts` serta `mountinfo` aplikasi tidak memuat mount tersembunyi. Hybrid Mount aktif tidak terlihat aplikasi di mountinfo pada perangkat uji.

### Diuji

- CI hijau 17/17 pada PR #15, termasuk LKM 9 varian KMI dan Build Manager.
- Uji perangkat Samsung Galaxy Tab A9 4G SM-X115, Android 16, kernel 6.12.58-android16-6, DirtyFrag late-load, dari Termux uid 10660 dan root: Batch B PASS 11/11 dan soft-reboot PASS 11/11; sus_kstat PASS 16/16; open_redirect PASS 21/21; verifikasi hybrid_mount/dentry alias/dmesg PASS 37/37; hardlink PASS 12/12. Dmesg bersih dari avc denied, denial RKP/DEFEX, dan panic pada pengujian tersebut.

### Catatan

- Semua fitur SusFS baru default OFF dan hanya berlaku untuk aplikasi uid >= 10000; root melihat keadaan asli. Implementasi tidak menambal teks kernel.
- Aplikasi 32-bit belum terjangkau jalur penyaringan syscall. Aturan /proc belum dapat dihapus satu per satu; bersih total memerlukan reboot penuh. Nilai metadata palsu sus_kstat masih tetap dan isi berkas tidak dipalsukan. `/proc/self/mountstats` belum disaring.
- Spoof uname/cmdline dan avc_spoof ditunda, tidak terverifikasi, dan tidak termasuk rilis ini.

<a id="samsung-v2.12"></a>

## [samsung-v2.12](https://github.com/GsmXteaM77/KernelSU/releases/tag/samsung-v2.12) — 2026-12-17

### Diperbaiki

- **Stages lock tidak lagi terwarisi daemon modul** (PR [#13](https://github.com/GsmXteaM77/KernelSU/pull/13), [#14](https://github.com/GsmXteaM77/KernelSU/pull/14)): flock yang dipegang selama replay stage bisa terwarisi daemon modul/background subshell sehingga late-load/soft-reboot berikutnya diam-diam melewatkan stage (Morphe/YouTube rusak). Diganti mkdir lock `/data/adb/ksu/.stages.lock.d` dengan token `pid:boot_id:starttime`, reclaim lock basi terverifikasi, dan Drop hanya menghapus lock milik sendiri.
- **Audit RKP/SELinux/syscall** (PR [#13](https://github.com/GsmXteaM77/KernelSU/pull/13)): refcount site RKP hanya dikurangi setelah restore berhasil, unhook via alias `.cfi_jt` diterima, static key tidak dimatikan bila restore gagal, `fake_status` SELinux tidak di-free saat fd masih terbuka, kegagalan dispatcher syscall tidak ditelan, late-load/soft-reboot punya lock re-entrancy, marker late-load hanya ditulis setelah stage kritis sukses, `wait_for_boot_completed` punya timeout.
- **PRFM literal + SELinux hide exit race** (PR [#14](https://github.com/GsmXteaM77/KernelSU/pull/14)): `ksu_insn_is_pc_relative()` mengenali PRFM; `feature_set` menolak `-ENODEV` saat exit berjalan.
- **KDP cred RO dilepas via jalur KDP dua kali** (`kernel/compat/kdp.c`, PR [#14](https://github.com/GsmXteaM77/KernelSU/pull/14)): `abort_creds()` pada cred RO menulis refcount terproteksi KDP; diganti `ksu_put_cred()` dua kali sesuai use-count awal 2.
- **ksud batch8** (PR [#14](https://github.com/GsmXteaM77/KernelSU/pull/14)): `clean_trash` hanya menghapus trash dari boot berbeda (penanda boot-id), install/ensure binary atomik (temp+fsync+rename, validasi ukuran), update modul aman crash (flag sebelum swap, dir lama ke trash), waitsys fail-safe dengan barrier sebelum teardown dan timeout signal 1 15 detik.
- **Label SELinux cacerts tmpfs** (PR [#14](https://github.com/GsmXteaM77/KernelSU/pull/14)): setelah metamodule mount, file cacerts berlabel `tmpfs` di-relabel ke `system_file` sehingga aplikasi bisa membacanya setelah soft reboot berulang (sebelumnya `avc denied`, trust anchor tidak ditemukan di Morphe/YouTube).

### Diuji

- CI hijau 17/17 di PR [#13](https://github.com/GsmXteaM77/KernelSU/pull/13) dan [#14](https://github.com/GsmXteaM77/KernelSU/pull/14) (clippy, rustfmt, clang-format, Manager, ksud, ksuinit, LKM 9 varian KMI).
- Uji perangkat Samsung SM-X115 (Manager 32836): late-load via DirtyFrag, soft reboot 4x berturut-turut, Morphe/YouTube normal tanpa perbaikan manual, Zygisk Next dan modul normal.

<a id="samsung-v2.11"></a>

## [samsung-v2.11](https://github.com/GsmXteaM77/KernelSU/releases/tag/samsung-v2.11) — 2026-12-17

### Diperbaiki

- **Pin modul selama branch site RKP hidup** (`kernel/compat/rkp.c`, PR [#10](https://github.com/GsmXteaM77/KernelSU/pull/10)): tiap branch site yang terpasang memegang referensi modul dan baru melepasnya setelah restore berhasil, sehingga restore yang gagal tidak lagi meninggalkan branch ke teks modul yang sudah dibebaskan. `selinux_hide` kini mempertahankan pointer `orig_*` saat restore gagal supaya unhook bisa dicoba lagi.
- **Late-load idempotent per boot** (`userspace/ksud`, PR [#11](https://github.com/GsmXteaM77/KernelSU/pull/11)): late-load yang sudah selesai di boot yang sama di-skip total (marker `/data/adb/ksu/.late_load_done` berisi boot id), tidak lagi me-replay stage script dan mount metamodule. Marker hilang/basi tetap menjalankan stage sebagai jalur pemulihan.
- **Snapshot SELinux status memakai nilai capture asli** (`kernel/feature/selinux_hide.c`, PR [#12](https://github.com/GsmXteaM77/KernelSU/pull/12)): nilai `sequence`/`policyload` tidak lagi dipaksa 4/1; capture yang konsisten disajikan apa adanya, nilai paksa lama hanya fallback untuk capture tidak konsisten (mis. permissive).

### Diuji

- CI hijau di ketiga PR (15/15, 16/16, 15/15) termasuk LKM android16-6.12 dan Build Manager.
- Uji perangkat Samsung SM-X115: PR Manager 32812, 32816, dan 32819 lolos (late-load, root, modul, satu soft reboot, Zygisk Next, Wi-Fi, Morphe). Late-load kedua terbukti langsung selesai tanpa replay. SELinux hide terverifikasi: aplikasi melihat sequence=4/policyload=1/enforcing=1, status asli kernel sequence=14/policyload=6/enforcing=1.

<a id="samsung-v2.10"></a>

## [samsung-v2.10](https://github.com/GsmXteaM77/KernelSU/releases/tag/samsung-v2.10) — 2026-12-17

### Diperbaiki

- **KDP `assign_pgd` di bawah `task_lock`** (`kernel/compat/kdp.c`): penggantian page table kini terserialisasi dengan instalasi cred, sehingga tidak ada celah pasangan cred/pgd dari dua generasi berbeda.
- **Urutan exit `ksu_cred`** (`kernel/core/init.c`): cred dilepas sebelum `exit_jailbreak()` mematikan jalur KDP, sehingga pelepasannya memakai jalur KDP yang benar untuk cred read-only.

### Diuji

- CI hijau 15/15 termasuk LKM android16-6.12 dan Build Manager.
- Uji perangkat Samsung SM-X115 (PR Manager 32805): aman, semua bagus.

### Diubah

- **Refactor upstream `6f02d301`** (tiann [#4099](https://github.com/tiann/KernelSU/pull/4099)): tanda KSU dipisahkan dari `TIF_SYSCALL_TRACEPOINT`. Konflik `tp_marker.c` mempertahankan `ksu_put_cred()` jalur KDP Samsung. Uji perangkat PR Manager 32808: aman semua (late-load, su, umount, Zygisk Next, Wi-Fi, Morphe, satu soft reboot).

<a id="samsung-v2.9"></a>

## [samsung-v2.9](https://github.com/GsmXteaM77/KernelSU/releases/tag/samsung-v2.9) — 2026-12-17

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

<a id="samsung-v2.8"></a>

## [samsung-v2.8](https://github.com/GsmXteaM77/KernelSU/releases/tag/samsung-v2.8)

Rilis sebelumnya; lihat catatan rilis untuk detailnya.

<a id="samsung-v2.7"></a>

## [samsung-v2.7](https://github.com/GsmXteaM77/KernelSU/releases/tag/samsung-v2.7)

Rilis sebelumnya; lihat catatan rilis untuk detailnya.

<a id="samsung-v2.6"></a>

## [samsung-v2.6](https://github.com/GsmXteaM77/KernelSU/releases/tag/samsung-v2.6)

Rilis sebelumnya; lihat catatan rilis untuk detailnya.

<a id="samsung-v2.5"></a>

## [samsung-v2.5](https://github.com/GsmXteaM77/KernelSU/releases/tag/samsung-v2.5)

Rilis sebelumnya; lihat catatan rilis untuk detailnya.

<a id="samsung-v2.4"></a>

## [samsung-v2.4](https://github.com/GsmXteaM77/KernelSU/releases/tag/samsung-v2.4)

Rilis sebelumnya; lihat catatan rilis untuk detailnya.

<a id="samsung-v2.3"></a>

## [samsung-v2.3](https://github.com/GsmXteaM77/KernelSU/releases/tag/samsung-v2.3)

Rilis sebelumnya; lihat catatan rilis untuk detailnya.
