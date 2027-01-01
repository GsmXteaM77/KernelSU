# 👾 KernelSU GsmXteaM

Port **KernelSU** terbaru dari [tiann/KernelSU](https://github.com/tiann/KernelSU) ke fork Samsung [diabl0w/KernelSU](https://github.com/diabl0w/KernelSU), dengan dukungan keamanan Samsung **RKP / KDP / DEFEX** tetap dipertahankan.

## ⬇️ Rilis terbaru

**[KernelSU GsmXteaM samsung-v2.18](https://github.com/GsmXteaM77/KernelSU/releases/tag/samsung-v2.18)**

Satu paket universal berisi:

- Manager
- `ksud`
- `ksuinit`
- **9 varian LKM**, dari android12-5.10 sampai android17-6.18

`libksud.so` memilih LKM yang sesuai KMI perangkat secara otomatis.

## 🎨 Smart Module Banner

Setiap modul terpasang mendapat banner otomatis dengan warna/pola khas dari id modul, kategori otomatis, dan chip status, di UI Material maupun Miuix.

- Mode **Besar/Kompak/Mati** dan gaya **Otomatis/Cyber/Minimal/Glass** di Pengaturan.
- Modul bisa menyediakan banner sendiri: `banner.webp`, `banner.png`, `banner.jpg`, atau `banner.svg` di folder modul; banner bawaan diprioritaskan di atas banner otomatis.

## ✨ Fitur SusFS

Semua fitur baru **default OFF** dan hanya berlaku untuk aplikasi non-root. Root tetap melihat keadaan asli.

- **sus_path & sus_mount** — menyembunyikan entri terdaftar, termasuk dari daftar direktori.
- **sus_kstat** — metadata stat palsu yang konsisten untuk path terdaftar.
- **open_redirect** — aplikasi diarahkan ke berkas target pengganti.
- **Alias & proc** — perbaikan bind-mount alias, mountpoint, hardlink, serta `/proc/self/mounts` dan `mountinfo`.
- **Spoof uname** — release/version uname hasil spoof untuk aplikasi; root melihat nilai asli.
- **Spoof cmdline** — `/proc/cmdline` dan `/proc/bootconfig` aplikasi dinormalisasi (verifiedbootstate=green, device_state=locked, warranty_bit=0).
- **AVC spoof** — bacaan kmsg aplikasi menyamarkan konteks root pada baris AVC.

Tiga fitur spoof punya toggle sendiri di Manager di bawah toggle SusFS utama, default OFF, dan hanya berlaku saat SusFS utama ON.

## 📱 Cara pakai

### Bootloader terkunci — late-load via DirtyFrag

1. Install Manager dari [rilis terbaru](https://github.com/GsmXteaM77/KernelSU/releases/tag/samsung-v2.18).
2. Install [DirtyFrag](https://github.com/mitschud/DirtyFrag), lalu pilih Manager ini di kartu **SU Manager**.
3. Tekan **Run exploit**.

Root aktif sampai reboot berikutnya. Reboot normal mengembalikan perangkat bersih.

### Bootloader terbuka — flash

Patch `init_boot`/`boot` lewat Manager seperti KernelSU upstream, lalu flash hasilnya.

> Jalur flash belum teruji di perangkat Samsung cadangan kami. Laporkan hasilmu lewat Issues.

## ✅ Perangkat teruji

- **Samsung Galaxy Tab A9 4G SM-X115**
- Android 16 One UI 8
- Kernel 6.12
- KMI `android16-6.12`
- DirtyFrag late-load
- Soft reboot, SusFS, Smart Module Banner, dan toggle spoof terverifikasi

## ⚠️ Catatan

- Tanda tangan Manager rilis ini milik GsmXteaM. Uninstall Manager lama bila terjadi konflik tanda tangan.
- Pengguna samsung-v2.3 perlu update manual sekali ke v2.4 atau lebih baru. Setelah itu, update checker menunjuk repo ini.
- Tunggu proses soft reboot selesai sebelum menyimpulkan bootloop.
- Root selalu berisiko. Backup data, pahami risiko Knox/bootloop, dan gunakan hanya di perangkat milikmu sendiri.

## 📝 Changelog

Riwayat perubahan lengkap tersedia di **[CHANGELOG.md](https://github.com/GsmXteaM77/KernelSU/blob/main/CHANGELOG.md#samsung-v2.18)**.

## 🙏 Kredit

- [tiann](https://github.com/tiann) — KernelSU
- [diabl0w](https://github.com/diabl0w) — dukungan Samsung
- [mitschud](https://github.com/mitschud) — DirtyFrag

Be ethical hacking, not a criminal.
