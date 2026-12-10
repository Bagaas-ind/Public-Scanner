# Public Scanner

Python CLI untuk reconnaissance OSINT, pemetaan aset publik, dan pemeriksaan konfigurasi keamanan dasar pada domain yang Anda miliki atau memiliki izin untuk diuji.

Public Scanner menggabungkan pengumpulan informasi pasif dengan pemeriksaan aktif yang terbatas, transparan, dan dapat dikonfigurasi. Tool ini tidak mengeksploitasi kerentanan, mencoba login, menebak kredensial, atau mengakses data privat.

## Fitur

- **Domain reconnaissance** — normalisasi target, resolusi DNS (A, AAAA, MX, NS, TXT).
- **Subdomain discovery pasif** — mengambil nama host dari Certificate Transparency melalui crt.sh.
- **HTTP inspection** — status, redirect, server header, dan security headers.
- **TLS inspection** — masa berlaku sertifikat dan identitas sertifikat.
- **Email exposure check** — membuka pemeriksaan browser resmi Have I Been Pwned tanpa API key; hasil dicatat lokal berdasarkan konfirmasi pengguna.
- **Scope guard** — active checks hanya berjalan setelah target dimasukkan ke allowlist.
- **Reports** — hasil JSON dan HTML, dengan timestamp dan ringkasan temuan.
- **Responsible scanning** — concurrency dan timeout dibatasi; tidak ada exploit atau brute force.

## Persyaratan

- Python 3.10+
- Koneksi internet untuk pemeriksaan domain
- Izin eksplisit untuk setiap target active scan

## Instalasi

```bash
python -m venv .venv
# Windows PowerShell
.venv\Scripts\Activate.ps1
# Linux/macOS
source .venv/bin/activate

python -m pip install -e ".[dev]"
```

## Penggunaan

Lihat perintah yang tersedia:

```bash
public-scanner --help
```

Pemindaian pasif (menggunakan sumber publik dan DNS):

```bash
public-scanner scan example.com --mode passive --output reports
```

Active inspection memerlukan deklarasi izin melalui allowlist:

```bash
public-scanner scope add example.com --reason "Domain milik saya"
public-scanner scan example.com --mode active --output reports
```

Mode deep menggabungkan discovery pasif dan pemeriksaan HTTP/TLS terbatas. Mode ini juga memerlukan allowlist:

```bash
public-scanner scan example.com --mode deep --output reports
```

Pemeriksaan email milik sendiri (tanpa API key):

    public-scanner email-check you@example.com

CLI akan membuka halaman hasil pemeriksaan resmi HIBP di browser. Alamat email dikirim langsung ke situs HIBP melalui browser, bukan ke server Public-Scanner. Setelah membaca hasilnya, konfirmasikan status di terminal agar ringkasan tersimpan sebagai JSON lokal. CLI tidak mengambil atau membaca hasil halaman secara otomatis. Gunakan `--no-browser` jika ingin membuka tautannya sendiri. Tool ini tidak membaca password, inbox, Google Photos, atau akun privat.

> Gunakan domain contoh atau aset yang Anda kendalikan untuk belajar. Jangan memindai sistem pihak lain tanpa izin tertulis. Allowlist adalah pengaman lokal, bukan pengganti otorisasi.

## Output

Setiap pemindaian menghasilkan file JSON dan HTML di direktori output. Laporan mencatat waktu pemindaian, target, modul yang berjalan, hasil, serta keterbatasan pemeriksaan. Data yang tidak berhasil diverifikasi ditandai sebagai unknown, bukan dianggap aman.

## Batasan

- Subdomain dari Certificate Transparency bukan daftar lengkap dan dapat berisi hostname lama.
- DNS dan HTTP dapat menghasilkan hasil berbeda karena CDN, load balancer, geolokasi, atau konfigurasi jaringan.
- Pemeriksaan security headers bersifat indikatif, bukan audit penetrasi.
- Tidak ada kemampuan untuk melihat akun privat, mengambil kredensial, atau memulihkan data yang dihapus.
- Hasil scan bukan bukti bahwa sebuah sistem bebas dari kerentanan.

## Pengembangan

```bash
pytest
ruff check .
ruff format --check .
```

## Lisensi

MIT. Lihat [LICENSE](LICENSE).
