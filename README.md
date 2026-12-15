# Public Scanner

Python CLI untuk reconnaissance OSINT, pemetaan aset publik, dan pemeriksaan konfigurasi keamanan dasar pada domain yang Anda miliki atau memiliki izin untuk diuji.

## Fitur

- **DNS reconnaissance** — A, AAAA, MX, NS, TXT, CAA, SOA, dan DMARC.
- **Subdomain discovery pasif** — Certificate Transparency dari crt.sh dan Cert Spotter.
- **HTTP/TLS inspection** — pemeriksaan ringan untuk domain milik sendiri atau yang diizinkan.
- **Email breach check gratis** — memeriksa email sendiri melalui XposedOrNot Community API tanpa API key atau langganan; menampilkan platform, tahun/tanggal yang tersedia, dan kategori data terekspos.
- **Laporan JSON/HTML** — hasil disimpan lokal dengan email/nomor HP tersamarkan.
- **Phone check transparan** — validasi dan masking nomor; pencarian breach nomor HP belum didukung karena belum ada sumber gratis terintegrasi yang dapat mengonfirmasi kecocokan nomor secara andal.

## Instalasi Windows (CMD)

~~~cmd
python -m venv .venv
.venv\\Scripts\\activate.bat
python -m pip install -e ".[dev]"
~~~

## Penggunaan

~~~cmd
public-scanner --help
public-scanner scan example.com --mode passive
public-scanner email-check emailkamu@gmail.com
public-scanner phone-check 081234567890
~~~

Email-check gratis dan tidak membutuhkan API key. Saat dijalankan, alamat email dikirim melalui HTTPS ke XposedOrNot untuk pencocokan breach. Hasil JSON disimpan di folder reports. API komunitas memiliki batas hingga 25 pemeriksaan per jam dan 100 per hari per IP.

Phone-check saat ini hanya memvalidasi dan menyamarkan nomor, lalu menjelaskan bahwa pencarian breach exact-match belum didukung. Nomor tidak dikirim ke layanan pihak ketiga. Tool tidak membuka Google/Bing.

Active/deep hanya untuk domain milik sendiri atau yang secara eksplisit diizinkan:

~~~cmd
public-scanner scope add example.com --reason "Domain milik saya"
public-scanner scan example.com --mode deep
~~~

## Privasi, batasan, dan penggunaan bertanggung jawab

- Gunakan hanya email/nomor milik sendiri atau dengan persetujuan pemilik.
- Hasil kosong berarti sumber tidak menemukan kecocokan pada dataset yang diindeks; bukan bukti bahwa email aman atau tidak pernah bocor.
- Daftar breach tidak menunjukkan semua platform tempat seseorang pernah mendaftar. Riwayat registrasi akun privat tidak dapat diinventarisasi secara universal.
- Nomor HP yang tercantum sebagai kategori data dalam insiden bukan bukti bahwa nomor tertentu milik Anda ikut bocor.
- Tidak ada exploit, brute force, bypass, credential testing, account enumeration, scraping data privat, atau denial-of-service.
- Allowlist adalah pengaman lokal, bukan bukti izin. Dapatkan izin eksplisit sebelum active/deep scan.

## Pengembangan

~~~cmd
pytest
ruff check .
ruff format --check .
~~~

## Lisensi

MIT. Lihat LICENSE.


### Revoke an authorized target

Remove a domain from the local allowlist when an assessment is complete:

```bash
public-scanner scope remove example.com
public-scanner scope list
```

Revoking a target prevents future active/deep scans from passing the local authorization check until it is explicitly added again.
