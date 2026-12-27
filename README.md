# 👾 KernelSU Samsung — GsmXteaM

Port **KernelSU** terbaru ([tiann/KernelSU](https://github.com/tiann/KernelSU)) ke fork Samsung ([diabl0w/KernelSU](https://github.com/diabl0w/KernelSU)), dengan dukungan keamanan Samsung **RKP / KDP / DEFEX** dipertahankan.

Rilis terbaru: **[samsung-v2.13](https://github.com/GsmXteaM77/KernelSU/releases/tag/samsung-v2.13)** — Manager, ksud, ksuinit, dan **9 varian LKM** (android12-5.10 sampai android17-6.18) dalam satu paket universal. `libksud.so` memilih LKM yang sesuai KMI perangkat secara otomatis.

## Cara pakai

### Bootloader terkunci (late-load via DirtyFrag)
1. Install Manager dari rilis terbaru.
2. Install [DirtyFrag](https://github.com/mitschud/DirtyFrag), pilih Manager ini di kartu **SU Manager**.
3. Tekan **Run exploit**. Root aktif sampai reboot berikutnya; reboot normal mengembalikan perangkat bersih.

Teruji di Samsung SM-X115 (Galaxy Tab A9, Android 16 One UI 8, kernel 6.12, KMI android16-6.12).

### Bootloader terbuka (flash)
Patch `init_boot`/`boot` lewat Manager seperti KernelSU upstream, lalu flash hasilnya. Jalur ini belum teruji di perangkat Samsung cadangan kami — laporkan hasilmu lewat Issues.

## Catatan
- Tanda tangan Manager rilis ini milik GsmXteaM; uninstall Manager lama bila konflik tanda tangan.
- Pengguna samsung-v2.3 perlu update manual sekali ke v2.4 atau lebih baru; setelah itu update checker menunjuk repo ini.
- Soft reboot teruji berulang (4x) di SM-X115 pada samsung-v2.12; SusFS terverifikasi di SM-X115 pada samsung-v2.13 (default OFF); tetap tunggu prosesnya selesai sebelum menyimpulkan bootloop.
- Riwayat perubahan lengkap ada di [CHANGELOG.md](https://github.com/GsmXteaM77/KernelSU/blob/main/CHANGELOG.md#samsung-v2.13).
- Root selalu berisiko: backup data, pahami risiko Knox/bootloop, dan gunakan hanya di perangkat milikmu sendiri.

## Kredit
[tiann](https://github.com/tiann) (KernelSU), [diabl0w](https://github.com/diabl0w) (dukungan Samsung), [mitschud](https://github.com/mitschud) (DirtyFrag).

Be ethical hacking, not a criminal.
