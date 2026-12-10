# Public Scanner

Python CLI untuk reconnaissance OSINT, pemetaan aset publik, dan pemeriksaan konfigurasi keamanan dasar pada domain yang Anda miliki atau memiliki izin untuk diuji.

Public Scanner menggabungkan pengumpulan informasi pasif dengan pemeriksaan aktif yang terbatas, transparan, dan dapat dikonfigurasi. Tool ini tidak mengeksploitasi kerentanan, mencoba login, menebak kredensial, atau mengakses data privat.

## Fitur

- **Expanded DNS reconnaissance** — A, AAAA, MX, NS, TXT, CAA, SOA, dan DMARC.
- **Email/domain posture** — indikator keberadaan SPF, DMARC, CAA, dan MX; bukan audit konfigurasi penuh.
- **Subdomain discovery pasif** — hostname dari Certificate Transparency melalui crt.sh; apex domain tidak dihitung sebagai subdomain.
- **HTTP inspection** — status, redirect, server header, dan security headers (active/deep, wajib scope).
- **TLS inspection** — masa berlaku dan identitas sertifikat (active/deep, wajib scope).
- **Email exposure check** — pemeriksaan browser resmi Have I Been Pwned tanpa API key; hasil dicatat berdasarkan konfirmasi pengguna.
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
```

CLI membuka halaman HIBP di browser. Pengguna mengonfirmasi hasil; CLI tidak membaca hasil halaman secara otomatis.

## Batasan dan penggunaan bertanggung jawab

- Passive scan menggunakan DNS publik dan Certificate Transparency; hasilnya bukan inventaris lengkap.
- Tidak ada exploit, brute force, bypass, credential testing, fuzzing agresif, atau denial-of-service.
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
