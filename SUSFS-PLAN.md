# Rencana dan Catatan Integrasi SusFS ke KernelSU Samsung

Tanggal mulai: 2026-12-27. Status terkini (2026-12-30): seluruh batch di dokumen ini
sudah terimplementasi, ter-merge, dan terilis — Batch B/C di samsung-v2.13,
spoof uname/cmdline + avc_spoof di samsung-v2.16. Bagian-bagian bertanggal di
bawah adalah catatan historis per tahap; status "DITUNDA"/"belum teruji" di
bagian lama sudah digantikan bagian Batch C lanjutan di akhir dokumen.
Target perangkat: Samsung SM-X115, Android 16, kernel 6.12, KMI android16-6.12,
root late-load sementara (bootloader terkunci).

## 1. Struktur kernel/ saat ini

- `kernel/core/init.c` — entry init/exit LKM; memanggil `init_jailbreak()`
  lalu `ksu_selinux_hide_init()` (baris 137–169), exit urutan terbalik.
- `kernel/feature/` — sucompat, kernel_umount, module_blacklist, sulog,
  adb_root, shell_su_adb_only, selinux_hide (1.706 baris).
- `kernel/hook/` — lsm_hook.c/.h (475 baris), syscall_hook_manager,
  setuid_hook, tp_marker, patch_memory per arsitektur.
- `kernel/compat/` — jailbreak.c/.h, kdp.c (235), defex.c (25), rkp.c (545).
- `kernel/selinux/`, `kernel/policy/` (allowlist, app_profile, feature),
  `kernel/supercall/` (dispatch/perm), `kernel/runtime/`, `kernel/infra/`
  (symbol_resolver, btf_parser), `kernel/preinit/`.
- Build: `kernel/Kbuild` daftar `kernelsu-objs`, satu `kernelsu.o` →
  `obj-$(CONFIG_KSU)`. `kernel/Kconfig` hanya KSU, KSU_DEBUG,
  KSU_DISABLE_MANAGER, KSU_DISABLE_POLICY, KSU_X86_PATCH_SYSCALL_DISPATCHER.
  Belum ada CONFIG_KSU_SUSFS apa pun.
- CI: `.github/workflows/build-lkm.yml` matrix KMI termasuk android16-6.12;
  `ddk-lkm.yml` build kernelsu.ko per KMI; release.yml rilis dari tag.
- UAPI feature: `uapi/feature.h` KSU_FEATURE_* 0–6 (SU_COMPAT,
  KERNEL_UMOUNT, SULOG, ADB_ROOT, SELINUX_HIDE=4, …, SHELL_SU_ADB_ONLY=6),
  toggle lewat KSU_IOCTL_GET/SET_FEATURE.

## 2. Titik hook LSM dan selinux_hide (inti konflik)

- `kernel/hook/lsm_hook.h`: dua API.
  1. `ksu_lsm_hook()` — patch slot hook LSM yang sudah ada: mencari entry
     yang menunjuk target_name, mengganti replacement, menyimpan original.
     Kernel 6.12 memakai `struct lsm_static_calls_table`.
  2. `ksu_register_lsm_hook()` — chaining lewat slot BPF LSM
     (`bpf_lsm_<hook>`), replacement bisa memanggil original.
  Registry global, `ksu_lsm_hook_exit()` restore urutan terbalik.
- `kernel/feature/selinux_hide.c` sudah memiliki DUA slot LSM:
  - `setprocattr` → target `selinux_setprocattr` (baris 215, init 647)
  - `inode_setxattr` → target `selinux_inode_setxattr` (baris 453, init 660)
  Keduanya memakai `ksu_lsm_hook()` (patch slot SELinux langsung), dan
  call-through-nya wajib lewat stub RKP bila `ksu_rkp_key` aktif
  (`ksu_rkp_get_stub(original)`, baris 652–667), kalau tidak EIO/no
  call-through dan init gagal.
- Ini persis kegagalan uji 2026-12-17: SusFS modul terpisah mencoba
  mengambil slot inode_setxattr yang sudah ditempati KernelSU → EINVAL.
  Kesimpulan: SusFS TIDAK boleh jadi LKM terpisah di perangkat ini;
  handler SusFS untuk inode_setxattr/post_setxattr harus didispatch dari
  dalam `my_inode_setxattr` yang sudah ada (satu pemilik slot), atau
  memakai jalur BPF chaining `ksu_register_lsm_hook()` bila slot BPF
  tersedia — opsi pertama lebih pasti karena sudah terbukti di SM-X115.

## 3. RKP / KDP / DEFEX

- `kernel/compat/rkp.c`: branch-patch teks kernel dengan stub pool,
  owner token, restore; `ksu_rkp_branch_patch()`, `ksu_rkp_get_stub()`,
  static key `ksu_rkp_key`. Setiap hook baru yang memanggil fungsi kernel
  asli yang dilindungi RKP WAJIB call-through lewat stub, pola sama
  seperti selinux_hide. Hook SusFS yang menyentuh teks/fs kernel
  (sus_path, sus_mount, kstat) berisiko ditolak/di-panic RKP bila
  patch-nya tidak lewat mekanisme ini.
- `kernel/compat/kdp.c`: proteksi cred, `ksu_kdp_key`; jalur su/escape
  sudah KDP-aware. SusFS tidak boleh mengubah cred di luar jalur ini.
- `kernel/compat/defex.c`: patch `task_defex_enforce` → allow, lewat
  `ksu_rkp_branch_patch`. Kecil, tapi membuktikan DEFEX aktif dan
  branch-patch adalah satu-satunya jalur patch teks yang diterima.
- `kernel/compat/jailbreak.c`: orkestrasi init rkp/kdp/defex.

## 4. SusFS v2.4.0 dan model LKM (riset)

- Upstream simonpunk/susfs4ksu v2.4.0, branch gki-android16-6.12 cocok
  KMI perangkat; sinkron KernelSU v3.3.1+, Manager ≥32620 (kita 32837).
  CATATAN AKSES: gitlab.com terblokir kebijakan fetch di sesi ini, jadi
  kode upstream belum dibaca langsung; pemetaan ini dari dokumentasi
  publik. Batch pertama wajib mengambil source-nya (clone manual oleh
  pengguna/CI) sebelum porting.
- Arsitektur upstream: patch kernel (fs/susfs.c, include/linux/susfs.h,
  hook fs/exec/open/stat) + patch sisi KernelSU
  (10_enable_susfs_for_ksu.patch) + tool userspace ksu_susfs.
  Model patch kernel permanen TIDAK bisa di SM-X115 (bootloader terkunci).
- Model LKM yang terbukti di komunitas: inforcqb/susfs4ksu-for-lkm,
  `susfs_guard_lkm.ko` per KMI termasuk android16-6.12, dimuat lewat
  `ksud insmod`, kontrol via node /proc/susfs_* (path, kstat,
  hide_mounts, hide_modules, map, opath, open_redirect, priority_uid,
  avc_spoof, enable_log). KernelSU-Next mengadopsinya (PR #1738):
  backend LSM terpusat `ksu_register_lsm_hook`, kprobe/kretprobe per
  fitur, inline hook dengan fallback LSM.
- Peringatan Samsung dari PR itu: kernel vendor Samsung punya PXN di
  area vmalloc trampoline dan perbedaan va_bits/page-table yang pernah
  bikin hook install gagal EINVAL. SM-X115 kernel 6.12 harus diverifikasi
  khusus, tidak bisa diasumsikan sama GKI murni.

## 5. Keputusan arsitektur yang diusulkan

Integrasi menyatu di LKM KernelSU Samsung yang sama (bukan .ko terpisah),
mengikuti pola feature/ yang ada:

- Direktori baru `kernel/feature/susfs/` (susfs.c, sus_path.c,
  sus_mount.c, sus_kstat.c, susfs.h) diporting dari susfs4ksu-for-lkm
  v2.4.0-r7 / upstream v2.4.0, lisensi GPL dipertahankan, kredit simonpunk
  dan inforcqb dicantumkan.
- inode_setxattr: dispatch SusFS di dalam `my_inode_setxattr`
  selinux_hide.c, satu pemilik slot. setprocattr tidak disentuh.
- Hook lain (inode_permission, vfs_getattr, xattr family) lewat
  `ksu_register_lsm_hook()` yang sudah ada; kprobe hanya bila LSM tidak
  cukup, dan wajib rollback bersih.
- Semua call-through fungsi asli lewat stub RKP bila ksu_rkp_key aktif.
- Toggle fitur baru `KSU_FEATURE_SUSFS = 7` di uapi/feature.h +
  policy/feature.c, default OFF. Kontrol aturan: node /proc/susfs_*
  kompatibel tool ksu_susfs, atau supercall baru — putuskan di batch 2.
- Kconfig `CONFIG_KSU_SUSFS` default n; Kbuild tambah objek bersyarat.
  Build tanpa flag harus identik perilaku samsung-v2.12.

## 6. File yang akan disentuh (per batch)

Batch A (skeleton, fitur mati):
- baru: kernel/feature/susfs/{susfs.c,susfs.h}
- kernel/Kconfig, kernel/Kbuild, uapi/feature.h, kernel/policy/feature.c
- kernel/core/init.c (init/exit bersyarat, default tidak jalan)

Batch B (sus_path + sus_mount):
- kernel/feature/susfs/{sus_path.c,sus_mount.c}
- kernel/feature/selinux_hide.c (dispatch inode_setxattr)
- kernel/hook/lsm_hook.c hanya bila registry perlu diperluas

Batch C (kstat, open_redirect, spoof uname/cmdline, avc_spoof):
- kernel/feature/susfs/*.c tambahan, userspace/ksud bila supercall dipilih
- manager/ hanya bila toggle UI ditambah

Tidak disentuh: kernel/compat/{rkp,kdp,defex}.c kecuali terbukti perlu,
dan perubahan di sana wajib batch tersendiri.

## 7. Urutan batch dan gerbang uji

1. Batch A: skeleton + CI hijau semua KMI, perilaku identik v2.12.
   Uji SM-X115: late-load, soft reboot 2x, modul aktif normal.
2. Batch B: sus_path + sus_mount, default OFF, diaktifkan manual.
   Uji: path/mount tersembunyi dari aplikasi non-root, root tetap lihat,
   SELinux hide tetap policyload bersih, tidak ada panic/denial baru.
3. Batch C: fitur sisa satu per satu, tiap fitur toggle sendiri.
4. Rilis samsung-v2.13 hanya sesudah Batch B lolos; changelog ditulis.

## 8. Kriteria uji SM-X115 (tiap batch, satu kali jalan)

- Late-load sukses, `su -c id` uid=0, Manager status normal.
- Soft reboot 1x per sesi root normal, modul 7 aktif, YouTube normal.
- SELinux hide: aplikasi melihat policy bersih seperti v2.12.
- SusFS ON: `ksu_susfs show version` v2.4.0, sus_path menyembunyikan
  path uji dari aplikasi, sus_mount menyembunyikan mount modul.
- Tidak ada panic, bootloop, atau log RKP/DEFEX baru di dmesg.
- Rollback: matikan toggle / reboot tanpa late-load = kembali bersih,
  karena root sementara ini justru pengaman utama eksperimen.

## 9. Risiko terbuka

- Source upstream GitLab belum terakses di sesi ini (fetch terblokir);
  porting tidak boleh mulai sebelum source v2.4.0 gki-android16-6.12
  dan/atau susfs4ksu-for-lkm dibaca langsung.
- RKP menolak patch teks SusFS di luar stub pool → fitur tertentu
  mungkin harus dibuang, bukan dipaksa.
- PXN/va_bits Samsung 6.12 belum terverifikasi untuk trampoline inline;
  utamakan LSM hook, inline hanya fallback terukur.
- Konflik dengan hybrid_mount (metamodule aktif) pada sus_mount.
- Ukuran LKM naik; pastikan libksud.so tetap memuat varian android16-6.12.

## Batch B (2026-12-27, ter-push dan terverifikasi di perangkat)
- Gerbang source lolos: upstream gitlab simonpunk/susfs4ksu branch
  gki-android16-6.12 terbaca, SUSFS_VERSION v2.4.0; model LKM
  inforcqb/susfs4ksu-for-lkm terbaca (sus_path.c/sus_mount.c besar,
  kontrol /proc). Implementasi ini adaptasi in-LKM, bukan port verbatim.
- sus_path + sus_mount default OFF di kernel/feature/susfs.c; aturan via
  /proc/susfs_path dan /proc/susfs_mount (root, hide_mounts=0/1).
- inode_permission satu pemilik slot, call-through original via stub RKP
  bila aktif; tanpa call-through hook dibatalkan dan fitur tidak bisa ON.
- Tanpa trampoline inline (hindari PXN/va_bits Samsung).
- Directory-listing hiding selesai di kode (2026-12-27): hook getdents64
  lewat syscall dispatcher menyaring record linux_dirent64 untuk
  uid >= 10000 saat fitur ON, pencocokan sama persis dengan
  inode_permission (helper bersama susfs_path_hidden). Menyalakan fitur
  menandai proses aplikasi agar dispatcher menjangkaunya; mematikan
  mengembalikan set tanda standar. Tugas compat 32-bit tidak terfilter
  (redirect sys_enter melewatinya). Logika penyaringan teruji di
  userspace (pemadatan, ekor buffer dinolkan, record rusak fail-open);
  chunk yang habis tersaring mengambil chunk berikutnya, bukan EOF palsu.
- Gerbang uji perangkat Batch B lolos 2026-12-27 di Samsung Galaxy
  Tab A9 4G SM-X115 (Android 16, kernel 6.12.58-android16-6, root
  sementara DirtyFrag late-load, Manager PR 32854), commit branch
  `susfs` 08c99b50, CI Build Manager run 52129290873 hijau:
  - test2 PASS=11 FAIL=0 SKIP=0: baseline terlihat/terbaca aplikasi;
    sesudah aturan sus_path + sus_mount, entri hilang dari listing
    aplikasi (uid 10660), akses langsung ditolak, root tetap
    melihat/membaca, entri biasa tetap terlihat, cleanup bersih.
  - test2-softreboot PASS=11 FAIL=0 SKIP=0: fitur dan aturan bertahan
    sesudah soft-reboot, baseline tetap bersih.
  - Toggle OFF: path yang sebelumnya disembunyikan aturan terlihat
    lagi di listing aplikasi dan bisa dibaca; perilaku normal kembali
    saat fitur mati.
  Perbaikan directory-listing hiding dengan ini terverifikasi di
  perangkat (Final Fix untuk perbaikan ini).
- Sisa pekerjaan sesudah Batch B pada titik itu: konflik
  hybrid_mount, dentry alias path untuk mountpoint, kriteria bagian 8
  di luar laporan di atas, Batch C satu per satu, dan rilis
  samsung-v2.13 + changelog. Status terkininya dicatat di bagian
  Batch C dan verifikasi hybrid_mount/dentry alias/dmesg di bawah.

## Batch C — sus_kstat (2026-12-27, terverifikasi di perangkat)
- Fitur pertama Batch C sesuai urutan plan: sus_kstat. Sub-toggle sendiri
  `kstat=1` via `/proc/susfs_kstat` (pola sama seperti hide_mounts,
  default OFF, hanya aktif bila toggle utama SusFS ON); aturan path
  ditulis ke node yang sama, satu path absolut per baris. Toggle utama
  tetap satu-satunya toggle Manager; sub-toggle per fitur Batch C
  menghindari churn UAPI/Manager tiap fitur.
- Mekanisme: tanpa patch teks kernel. Target diresolusi dulu
  (user_path_at dirfd+pathname, AT_SYMLINK_NOFOLLOW dihormati,
  AT_EMPTY_PATH = dirfd itu sendiri), syscall asli dijalankan, lalu
  struct di user buffer ditulis ulang. newfstatat dirantai sesudah
  sucompat di syscall_event_bridge.c (slot dispatcher sudah milik
  sucompat); statx dan fstat didaftarkan langsung ke dispatcher.
  Kegagalan resolusi/copy = fail-open hasil asli. Hanya uid >= 10000;
  root melihat nilai asli; OFF = perilaku identik.
- Nilai palsu konsisten antar newfstatat/statx/fstat: ino 40961,
  dev 253:0, nlink 1 (2 untuk direktori), size 4096, blocks 8,
  blksize 4096, atime/mtime/ctime (+btime statx) 1700000000.
  Mode dan uid/gid dipertahankan dari hasil asli. Pencocokan path
  memakai helper yang sama dengan sus_path (path persis atau direktori
  induk terdaftar). Aplikasi 32-bit tidak terjangkau dispatcher
  (sama seperti listing filter).
- Logika penulisan ulang teruji userspace dengan layout struct stat
  arm64 (128 byte) dan statx (256 byte): konsistensi antar-struct
  PASS.
- Gerbang uji perangkat sus_kstat lolos 2026-12-27 di SM-X115
  (DirtyFrag late-load, Manager PR 32860), commit branch `susfs`
  088dad19, CI Build Manager run 52134965995 hijau: paket test3
  PASS=16 FAIL=0 SKIP=0 — baseline metadata asli, aplikasi menerima
  metadata palsu konsisten stat/statx/fstat, root tetap asli,
  sub-toggle OFF mengembalikan metadata asli, dan semua cek Batch B
  tetap lolos. sus_kstat dengan ini terverifikasi di perangkat
  (Final Fix untuk fitur ini).

## Batch C — open_redirect (2026-12-28, terverifikasi di perangkat)
- Fitur kedua Batch C: aplikasi uid >= 10000 yang membuka path sumber
  terdaftar lewat openat/openat2 menerima fd berkas target pengganti;
  root membuka sumber asli. Sub-toggle sendiri `open_redirect=1` via
  `/proc/susfs_open_redirect` (default OFF, hanya aktif bila toggle
  utama SusFS ON); aturan satu per baris format `<sumber> <target>`,
  keduanya path absolut tanpa spasi. Sumber yang sama didaftarkan ulang
  mengganti targetnya.
- Mekanisme: tanpa patch teks kernel. Hook openat/openat2 di syscall
  dispatcher yang sama; pencocokan path persis (bukan prefix direktori)
  pertama secara tekstual (dirfd/cwd digabung, `.`/`..` dilipat, sumber
  yang belum ada pun bisa dialihkan, mis. dengan O_CREAT), lalu path
  kanonis kern_path (symlink diikuti kecuali O_NOFOLLOW) agar membuka
  symlink ke sumber ikut teralihkan. Target dibuka filp_open dengan
  kredensial pemanggil sendiri (cek izin/SELinux persis seperti membuka
  target langsung) + get_unused_fd_flags/fd_install — API yang sudah
  dipakai modul ini (sucompat, supercall). O_CLOEXEC diteruskan ke
  alokasi fd; O_CREAT/O_TRUNC/O_APPEND/O_DIRECTORY/O_PATH/O_NOFOLLOW
  berlaku pada target. Flags tak dikenal, mode akses invalid, O_TMPFILE,
  dan openat2 dengan resolve restriction/ukuran tak lazim menjalankan
  syscall asli. Sesudah aturan cocok, error membuka target dikembalikan
  apa adanya (tidak fail-open ke sumber, agar berkas sumber tidak
  bocor); kegagalan alokasi internal sebelum cocok fail-open.
- Aplikasi 32-bit tidak terjangkau dispatcher (sama seperti fitur
  sebelumnya).
- Gerbang uji perangkat open_redirect lolos 2026-12-28 di SM-X115
  (DirtyFrag late-load, Manager PR 32863), commit branch `susfs`
  0e2e7d9b, CI Build Manager run 52139953918 hijau: paket test4
  PASS=21 FAIL=0 SKIP=0 — baseline isi asli, aplikasi membaca isi
  target pengganti lewat path absolut dan relatif, root tetap isi
  asli, sub-toggle OFF mengembalikan isi asli, dan semua cek Batch B
  + sus_kstat tetap lolos. open_redirect dengan ini terverifikasi di
  perangkat (Final Fix untuk fitur ini).

## Batch C — spoof uname/cmdline (DITUNDA, dikeluarkan dari rilis final)
- Fitur ini ditunda atas keputusan pengguna sebelum uji perangkat dan
  tidak terverifikasi. Kode implementasinya dikeluarkan dari branch
  rilis final samsung-v2.13 agar rilis hanya memuat fitur yang sudah
  terverifikasi di perangkat; avc_spoof juga ditunda dan tidak ada
  dalam rilis ini.

## Verifikasi sisa Batch B — hybrid_mount, dentry alias, dmesg (2026-12-28, terverifikasi pada verify2)
- Spoof uname/cmdline DITUNDA atas keputusan pengguna; tidak diuji dan
  tidak diumumkan. Paket verifikasi ini sengaja memakai build test4
  (commit 0e2e7d9b, Manager PR 32863) yang tidak memuat spoof, agar
  bersih dari fitur tertunda.
- hybrid_mount tidak ada di repo ini: itu metamodule eksternal
  (ksud hanya mengelola metamodule generik, symlink
  /data/adb/metamodule). Kode SusFS tidak menyaring /proc/mounts atau
  /proc/self/mountinfo, jadi mount terdaftar berpotensi bocor ke
  aplikasi lewat proc walaupun listing parent bersih — ini yang
  dibuktikan skrip verifikasi di perangkat.
- Dentry alias: inode_permission memakai d_find_any_alias +
  dentry_path_raw (mount-relative, suffix match), getdents64 memakai
  path tekstual parent+nama. Alias bind-mount parent, hardlink, dan
  akses langsung isi mountpoint berpotensi melewati pencocokan
  tekstual — skrip verifikasi menguji symlink, hardlink, bind parent,
  bind file, dan isi mountpoint dari uid aplikasi vs root.
- Dmesg: skrip mengumpulkan ringkasan terbatas sebagai root
  (hitungan susfs/avc denied/policyload/rkp/defex/panic + baris
  relevan terbatas), PASS/FAIL/SKIP jujur.
- Status awal bagian ini menunggu laporan uji perangkat; hasil
  verify1, perbaikan, dan gerbang verify2 dicatat di bagian berikut.

## Hasil verify1 + perbaikan verify2 (2026-12-28, terverifikasi di perangkat)
- verify1 di SM-X115: PASS=30 FAIL=7 SKIP=2. Regresi Batch B,
  sus_kstat, open_redirect lolos. Hybrid Mount metamodule aktif
  (/data/adb/modules/hybrid_mount) dan mount metamodule/hybrid tidak
  terlihat aplikasi di mountinfo (overlay=2, data-adb=0,
  metamodule=0). SELinux Enforcing, avc denied=0, policyload=0,
  tidak ada denial/error RKP/DEFEX, dmesg susfs normal.
- Celah nyata verify1: (1) listing lewat bind-mount parent alias
  masih menampilkan sus_path dan sus_mount (akses lewat alias dan
  symlink/bind-file sudah ditolak); (2) aplikasi masih bisa
  me-listing isi mountpoint sus_mount langsung (membaca berkas di
  dalamnya ditolak); (3) baris mount sus_mount bocor ke aplikasi
  lewat /proc/self/mounts dan /proc/self/mountinfo.
- FAIL skrip verify1: hardlink gagal dibuat (SKIP) tetapi cek root
  hardlink tetap FAIL; hitungan panic/oops/BUG=0 tetapi vonis FAIL.
  Keduanya diperbaiki di skrip verify2 (semua cek hardlink SKIP bila
  hardlink gagal; satu pola dmesg yang sama untuk hitungan, baris
  ditampilkan, dan vonis).
- Perbaikan verify2: aturan menangkap identitas dev+ino target dan
  covered dentry saat didaftarkan (refresh saat didaftarkan ulang atau
  target baru ada); inode_permission dan getdents64 menolak/menyaring
  berdasarkan identitas, termasuk direktori mountpoint itu sendiri;
  open /proc/{self,thread-self,<pid>}/mounts|mountinfo oleh aplikasi
  mengembalikan snapshot anon-inode tersaring dari baris sus_mount.
  Root dan keadaan OFF identik asli, tanpa patch teks kernel.
  /proc/self/mountstats belum disaring.
- Spoof uname/cmdline tetap DITUNDA, tidak diuji/diaktifkan pada
  verify2 (status spoof=0 sepanjang laporan).
- Gerbang verify2 lolos 2026-12-28 di SM-X115 (DirtyFrag late-load,
  Manager PR 32868), commit branch `susfs` c58f51c8, CI Build
  Manager run 52149985224 hijau: PASS=37 FAIL=0 SKIP=3. Tiga SKIP
  semuanya cek hardlink karena filesystem folder uji Termux tidak
  mendukung hardlink; hardlink kemudian diuji terpisah di bawah.
- Terbukti pada verify2: listing lewat bind-mount parent alias
  menyembunyikan sus_path dan sus_mount dari aplikasi; aplikasi
  tidak bisa me-listing isi mountpoint sus_mount langsung maupun
  membaca berkas di dalamnya, root tetap bisa; baris mount uji di
  /proc/self/mounts dan /proc/self/mountinfo terlihat aplikasi=0
  sedangkan root=1; Hybrid Mount metamodule aktif tidak terlihat
  aplikasi di mountinfo (overlay=2, data-adb=0, metamodule=0),
  sehingga konflik hybrid_mount terverifikasi bersih pada perangkat
  ini; SELinux Enforcing dengan avc denied=0, tidak ada
  denial/error RKP/DEFEX, tidak ada panic/oops/BUG di dmesg; regresi
  Batch B, sus_kstat, dan open_redirect tetap lolos; cleanup bersih.
  Celah verify1 dengan ini tertutup di perangkat (Final Fix untuk
  celah-celah tersebut).
- Hardlink terverifikasi 2026-12-28 di SM-X115 (Manager PR 32868,
  commit c58f51c8) lewat laporan hardlink2: PASS=12 FAIL=0 SKIP=0
  di /data/local/tmp, yang mendukung hardlink tidak seperti
  filesystem folder uji Termux. Inode kedua nama sama; baseline
  kedua nama terlihat di listing dan terbaca aplikasi; sesudah
  aturan sus_path kedua nama hilang dari listing dan akses aplikasi
  ditolak; root tetap bisa membaca lewat hardlink; cleanup bersih.
- Rilis final samsung-v2.13 disiapkan dari hasil terverifikasi di
  atas; spoof uname/cmdline dan avc_spoof ditunda dan tidak termasuk.

## Batch C lanjutan — spoof uname/cmdline + avc_spoof (2026-12-30, ter-merge dan terilis samsung-v2.16)
- Pekerjaan tertunda sejak samsung-v2.13 dilanjutkan atas keputusan
  pengguna. Desain mengikuti pola Batch B/C yang sudah terverifikasi:
  sub-toggle sendiri default OFF, hanya saat SusFS utama ON, hanya
  uid >= 10000, root melihat nilai asli, tanpa patch teks kernel.
- spoof_uname: handler uname(2) di dispatcher syscall menulis ulang
  release/version di buffer pengguna sesudah syscall asli; nilai
  dikonfigurasi root via /proc/susfs_spoof_uname (`release=`,
  `version=`, kosong = tidak diubah). /proc/version untuk aplikasi
  mengikuti release spoof lewat snapshot anon-inode.
- spoof_cmdline: open /proc/cmdline dan /proc/bootconfig oleh
  aplikasi mengembalikan snapshot dengan token verified-boot
  dinormalisasi (verifiedbootstate=green,
  vbmeta.device_state=locked, warranty_bit=0, termasuk bentuk
  bootconfig). Sub-toggle via /proc/susfs_spoof_cmdline.
- avc_spoof: upstream menulis ulang tcontext `su` di dalam
  avc_audit() saat log AVC dibuat; itu butuh patch kernel permanen
  dan di model LKM berarti patch teks kernel, dilarang aturan
  RKP/PXN. Subset layak yang diimplementasikan: open /proc/kmsg dan
  /dev/kmsg oleh aplikasi mengembalikan snapshot non-blocking
  backlog ring buffer dengan konteks root (su/magisk) di baris AVC
  disamarkan menjadi konteks shell. Ditambah pre-denial
  inode_permission yang sudah ada, probe aplikasi ke path tersembunyi
  tidak menghasilkan AVC sama sekali. Batas: baris AVC yang sudah
  dikonsumsi logd/audit netlink tidak ditulis ulang; aplikasi yang
  tidak punya izin baca kmsg tetap tidak bisa membacanya.
  Sub-toggle via /proc/susfs_avc_spoof.
- Status akhir: ter-merge ke main lewat PR #20 dan terilis sebagai
  samsung-v2.16 (2026-12-30). Uji perangkat SM-X115: spoof uname lolos
  (aplikasi melihat release hasil spoof, root melihat nilai asli); tiga
  toggle Manager terverifikasi dua arah (ON → ketiganya 1 di kernel,
  OFF → ketiganya 0). Spoof cmdline tidak terverifikasi dari uid
  aplikasi karena SELinux perangkat menolak membaca /proc/cmdline dan
  /proc/bootconfig; avc_spoof aktif dengan batas penyaringan kmsg di
  atas.
