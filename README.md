# Public Scanner

Python CLI untuk reconnaissance OSINT, pemetaan aset publik, dan pemeriksaan konfigurasi keamanan dasar pada domain yang Anda miliki atau memiliki izin untuk diuji.

Public Scanner menggabungkan pengumpulan informasi pasif dengan pemeriksaan aktif yang terbatas, transparan, dan dapat dikonfigurasi. Tool ini tidak mengeksploitasi kerentanan, mencoba login, menebak kredensial, atau mengakses data privat.

## Fitur

- **Expanded DNS reconnaissance** — A, AAAA, MX, NS, TXT, CAA, SOA, dan DMARC.
- **Email/domain posture** — indikator keberadaan SPF, DMARC, CAA, dan MX; bukan audit konfigurasi penuh.
- **Subdomain discovery pasif** — menggabungkan Certificate Transparency dari crt.sh dan Cert Spotter, dengan retry terbatas, deduplikasi, dan hasil parsial jika salah satu provider gagal.
- **HTTP inspection** — status, redirect, server header, dan security headers (active/deep, wajib scope).
- **TLS inspection** — masa berlaku dan identitas sertifikat (active/deep, wajib scope).
- **Email exposure check** — pemeriksaan email sendiri melalui HIBP tanpa API key; pengguna dapat mencatat nama platform, tanggal breach, dan jenis data yang terekspos. Alamat disamarkan di laporan.
- **Phone public-footprint check** — pencarian exact-match nomor HP sendiri di Google dan Bing; hasil situs/platform dicatat manual dan nomor disamarkan di laporan.
- **Scope guard** — active checks hanya berjalan setelah target dimasukkan ke allowlist lokal.
- **Reports** — laporan JSON dan HTML.

## Instalasi Windows (CMD)

```cmd
python -m venv .venv
.venv\Scripts\activate.bat
python -m pip install -e ".[dev]"
```

## Penggunaan

```cmd
public-scanner --help
public-scanner scan example.com --mode passive
```

Active/deep hanya untuk domain milik sendiri atau yang secara eksplisit diizinkan:

```cmd
public-scanner scope add example.com --reason "Domain milik saya"
public-scanner scan example.com --mode deep
```

Pemeriksaan exposure email dan nomor HP milik sendiri:

```cmd
set HIBP_API_KEY=API_KEY_HIBP_KAMU
public-scanner email-scan you@example.com
public-scanner phone-scan 081234567890
```

Kedua perintah memakai endpoint breach HIBP dan menampilkan nama platform, tanggal breach, serta kategori data yang terekspos jika sumber mengembalikannya. API HIBP untuk pencarian akun memerlukan subscription API key. Simpan key sebagai environment variable `HIBP_API_KEY`; jangan commit key ke repository. Tanpa key, scanner menampilkan `source_unavailable`, bukan berpura-pura telah memeriksa atau menyatakan akun aman.

Phone lookup didukung API HIBP, tetapi cakupannya sangat terbatas: HIBP menyatakan hanya sejumlah kecil breach historis yang memiliki data nomor telepon yang dapat dicari. Sebagian besar breach baru tidak memuat atribut ini. Karena itu, hasil kosong bukan bukti bahwa nomor tidak pernah bocor.

Scanner tidak lagi membuka Google/Bing dan tidak mencoba menebak akun privat atau seluruh platform tempat email/nomor pernah didaftarkan. Laporan hanya menyimpan email/nomor dalam bentuk tersamarkan. Gunakan hanya identitas milik sendiri atau dengan persetujuan pemilik.

## Batasan dan penggunaan bertanggung jawab

- Passive scan menggunakan DNS publik dan beberapa sumber Certificate Transparency; hasilnya bukan inventaris lengkap. Provider dapat membatasi akses atau mengalami gangguan, sehingga laporan dapat berstatus parsial.
- Tidak ada exploit, brute force, bypass, credential testing, account enumeration, fuzzing agresif, atau denial-of-service.
- Pemeriksaan email dan nomor HP bukan pemindai database privat. Jangan gunakan nomor/email orang lain tanpa persetujuan.
- Allowlist adalah pengaman lokal, bukan bukti izin. Dapatkan izin eksplisit sebelum active/deep scan.
- Indikator SPF/DMARC/CAA hanya memeriksa keberadaan record, bukan validitas atau efektivitas kebijakan.
- Hasil scan bukan bukti bahwa sistem bebas dari kerentanan.

## Pengembangan

```cmd
pytest
ruff check .
ruff format --check .
```

## Lisensi

MIT. Lihat [LICENSE](LICENSE).
