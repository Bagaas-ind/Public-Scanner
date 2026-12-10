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

Pemeriksaan email milik sendiri tanpa API key:

```cmd
public-scanner email-check you@example.com
# Alias alternatif:
public-scanner email-scan you@example.com
public-scanner phone-scan 081234567890
```

CLI membuka halaman HIBP di browser. Pilih `found`, `not_found`, atau `unknown`. Jika ditemukan, masukkan nama platform, tanggal breach, dan jenis data yang ditampilkan HIBP. CLI tidak membaca halaman otomatis atau mengakses inbox/akun privat. Alamat lengkap tidak disimpan di laporan lokal; alamat dikirim ke HIBP saat halaman dibuka.

Perintah `phone-scan` membuka pencarian nomor yang kamu miliki di Google dan Bing. Setelah memeriksa hasil, catat situs/platform yang benar-benar terlihat. Nomor dikirim ke mesin pencari dan hanya disimpan tersamarkan di laporan. Fitur ini mencari penyebutan publik; **tidak dapat mengetahui semua platform tempat nomor terdaftar**, memeriksa akun privat, atau membuktikan nomor ada di database breach.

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
