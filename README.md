# Secure Portal

Portal staff internal yang aman: **login**, **registrasi dengan persetujuan Leader**, **reset password dua langkah via OTP email**, dan **dashboard**. Dibangun dengan kontrol keamanan modern di atas **Python + Django 6**.

Bukan clone dari website mana pun — dibuat dari nol sebagai pengganti yang lebih aman.

## Fitur

- Login dengan username/Gmail + password (Argon2 hash)
- Remember me (sesi 8 jam menggeser / 30 hari jika dicentang)
- Registrasi staff: wajib Gmail valid, minimal 12 karakter, akun **menunggu persetujuan Leader**
- Lupa password: OTP 6 digit via email (berlaku 10 menit, maks 5 percobaan, sekali pakai)
- Dashboard staff + halaman persetujuan untuk Leader
- Halaman `/security_report` yang menunjukkan status setiap kontrol keamanan

## Kontrol keamanan (rangkuman)

| Area | Implementasi |
|---|---|
| Transportasi | HSTS, secure cookies, header `Strict-Transport-Security` (via `.env`) |
| Password | Hash **Argon2** (fallback PBKDF2); validasi kekuatan server-side |
| CSRF | Token Django dalam sesi (`CSRF_USE_SESSIONS=True`) pada semua form |
| XSS | Auto-escape template Django + **CSP nonce** per-request (tanpa `unsafe-inline` script) |
| SQLi | Hanya ORM Django (prepared statements), tanpa raw SQL |
| Session | Cookie `HttpOnly` + `SameSite=Lax` (+`Secure` saat produksi), rotasi session saat login |
| Brute force | Rate limiting per IP di endpoint auth + **lockout** setelah 5 login gagal |
| OTP | 6 digit acak perubahan kriptografis, **disimpan hanya digest SHA-256**, `compare_digest` (constant-time) |
| Account enumeration | Pesan error login seragam; respon "forgot password" identik untuk email terdaftar & tidak |
| Audit | Semua event keamanan tersimpan di tabel `SecurityEvent` + file `logs/security.log` |
| Headers | `X-Frame-Options: DENY`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `COOP`, `CORP` |
| Registrasi | Wajib disetujui Leader (`is_approved`) sebelum bisa login |
| Database (SQLite) | WAL + `synchronous=FULL`, `foreign_keys=ON`, `trusted_schema=OFF`, transaksi `IMMEDIATE`, busy-timeout 30 s |

## Prasyarat

- Python 3.12+ (dikembangkan & diuji di 3.14 / Django 6.1)
- (Opsional) PostgreSQL bila memilih engine postgres — default memakai SQLite

## Database

**Target 100–1.000 pengguna dengan banyak penulis bersamaan → gunakan PostgreSQL.**

| Skenario | Database | Alasan |
|---|---|---|
| 1 penulis (single-writer), beban kecil | SQLite | Tanpa instalasi; WAL + `synchronous=FULL` + `IMMEDIATE` sudah diatur aman |
| **100–1.000 pengguna, banyak penulis** | **PostgreSQL** | Locking granular, transaksi bersamaan, pooling — inilah jalur utama produksi |

### A. PostgreSQL lokal di Windows (cara installer)
1. Unduh installer dari <https://www.postgresql.org/download/windows/> (mis. EDB), jalankan, buat password `postgres`.
2. Buat database: buka `psql` lalu `CREATE DATABASE secure_portal;`
3. Isi `.env`:
   ```env
   DB_ENGINE=postgres
   DB_NAME=secure_portal
   DB_USER=postgres
   DB_PASSWORD=<password postgres di step 1>
   DB_HOST=127.0.0.1
   DB_PORT=5432
   DB_CONN_MAX_AGE=300
   ```

### B. Supabase (hosted, yang sudah biasa kamu pakai)
Proyek gratis sudah menyediakan Postgres hosted.
1. Dashboard Supabase → Settings → Database → **Connect** → ambil `Host`, `Port` (5432), `Database name`, `User`, `Password`.
2. Isi `.env`:
   ```env
   DB_ENGINE=postgres
   DB_NAME=postgres
   DB_USER=postgres
   DB_PASSWORD=<password database>
   DB_HOST=<db.proyek.supabase.co>
   DB_PORT=5432
   DB_SSLMODE=require
   DB_CONN_MAX_AGE=60
   ```
   Untuk koneksi dari PC: pakai **Direct connection** (port 5432) atau **Transaction pooler** (port 6543) pada dashboard.

Setelah DB siap: `python manage.py migrate`, `python manage.py createsuperuser`, lalu jalankan seperti biasa.

## Memulai (lokal — tanpa instalasi DB)

```powershell
# 1. virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. dependensi
pip install -r requirements.txt

# 3. migrasi & akun Leader pertama
python manage.py migrate
python manage.py createsuperuser   # is_staff otomatis; tandai leader

# 4. jalankan
python manage.py runserver
# buka http://127.0.0.1:8000/login
```

Registrasi akun baru → setujui lewat **Dashboard → Persetujuan Akun** (login dulu sebagai superuser/leader).

Email OTP default dicetak ke **terminal** (console backend). Untuk demo alur reset password:
1. Klik "Lupa password" → masukkan Gmail terdaftar → lihat kode di terminal.
2. Masukkan kode → set password baru.

## Menjalankan sebagai server produksi di PC (Windows)

```powershell
# 1. Set konfigurasi produksi
Copy-Item .env.example .env    # lalu isi: SECRET_KEY, DB, SMTP, COOKIE_SECURE=True

# 2. Generate SECRET_KEY
python -c "import secrets; print(secrets.token_hex(32))"

# 3. Migrasi & koleksi static
python manage.py migrate
python manage.py collectstatic --noinput

# 4. Jalankan dengan Waitress
python serve.py 8000           # WSGI murni-Python, jalan di Windows tanpa instalasi server
```

### Ekspos ke internet (opsional)

Untuk mengakses portal dari luar (mis. diuji staf/atasan), **WAJIB melalui HTTPS**. Cara termudah:
- [cloudflared tunnel](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/) atau
- [ngrok](https://ngrok.com/)

```powershell
cloudflared tunnel --url http://127.0.0.1:8000
```

Kemudian atur `.env`: `DJANGO_ALLOWED_HOSTS` dan `DJANGO_CSRF_TRUSTED_ORIGINS` dengan URL tunnel, `COOKIE_SECURE=True`, `SECURE_SSL_REDIRECT=True`, `HSTS_SECONDS=3600`.

## Pertahanan DDoS & keamanan berlapis

**Klaim jujur dulu:** tidak ada sistem yang "100% kebal". DDoS volumetrik (membanjiri bandwidth/CPU jutaan permintaan) **tidak bisa ditangkal di dalam kode aplikasi** — ia harus dihentikan di jaringan/infra. Yang kami buat adalah **defense-in-depth**: beberapa lapis pertahanan sehingga aktivitas normal terus jalan dan risiko bangkrut akibat serangan turun ke nilai yang bisa diterima.

Urutan lapisan dari luar ke dalam:

| Lapisan | Lokasi | Yang menangani |
|---|---|---|
| 1. Anti-DDoS global + WAF managed | Cloudflare (free) / AWS WAF / Imperva | membuang serangan volume besar & bot sebelum sampai server & menyembunyikan IP asli server |
| 2. Reverse proxy (nginx/Caddy) | mesin kita | TLS, rate limit per IP, batas ukuran body, filter metode/metode berbahaya |
| 3. Firewall OS | Windows Firewall / cloud security group | default-deny inbound, hanya membuka port yang dipakai |
| 4. Aplikasi Django | kode ini | CSP nonce, header keamanan, CSRF, rate limiting global & per-endpoint, request guard 413/414, Argon2, lockout |
| 5. Operasional | tim/admin | secret rotation, log monitoring, backup, patch |

> Lapisan 1 sangat disarankan — tanpa itu, IP asli server bocor dan DDoS bisa
> langsung menyasar mesin. Cloudflare punya paket gratis yang cukup untuk portal
> skala ini.

### 1. Cloudflare (lingkungan 5 menit, gratis)

1. Daftarkan domain di Cloudflare, set DNS `A/AAAA` mengarah ke IP host (mode **Proxied**/oranye agar IP asli tersembunyi).
2. Panel **SSL/TLS → Overview**: pilih **Full (strict)** (pakai cert Cloudflare).
3. **SSL/TLS → Edge Certificates**: aktifkan **Always Use HTTPS**, certbot tidak wajib lagi.
4. **Security → Settings**: aktifkan **Under Attack Mode** saat diserang; sisanya gunakan **Security Level: High**.
5. Di **WAF → Custom Rules**:
   - Tolak semua permintaan kecuali UA browser terkenal: `not any(http.user_agent contains "Mozilla")` → *Block*.
   - Rate limiting endpoint login: `http.request.uri.path contains "/login"` → *Block* bila > 20 permintaan/menit dari satu IP.
6. Di `.env` app kita:
   ```env
   RATE_LIMIT_TRUST_CF=True        # pakai CF-Connecting-IP (tidak bisa dipalsukan) sebagai *client IP*
   DJANGO_ALLOWED_HOSTS=portal.smbs.id
   DJANGO_CSRF_TRUSTED_ORIGINS=https://portal.smbs.id
   COOKIE_SECURE=True
   SECURE_SSL_REDIRECT=True
   HSTS_SECONDS=31536000
   ```

### 2. Reverse proxy (Linux: nginx + certbot)

File contoh lengkap: [`deploy/nginx-ssl-strong.conf`](deploy/nginx-ssl-strong.conf) — sudah berisi TLS 1.2/1.3, rate limit per IP (5 r/s login, 20 r/s umum), `client_max_body_size 1m`, timeout pendek, tolak metode selain GET/HEAD/POST/OPTIONS, dan lokasi `/static/` yang di-cache.

WAF sungguhan di lapisan ini: pasang **ModSecurity + OWASP Core Rule Set** (`libmodsecurity3` + `libnginx-mod-http-modsecurity`). Untuk pemakaian harian portal skala Anda, Cloudflare WAF sudah cukup — ModSecurity menjadi opsional.

### 3. Firewall

- Windows (PC produksi): `deploy/windows_firewall.ps1` — ubah ke **default-deny inbound**: hanya port 80/443 (dan RDP dari IP kantor) yang terbuka, sisanya diblokir; log pemblokiran dicatat. Contoh: `powershell -ExecutionPolicy Bypass -File .\deploy\windows_firewall.ps1 -Ports "443,80" -AdminIPs "203.0.113.10"`.
- Cloud/VPS: set **security group / network firewall** di panel penyedia (AWS security group, GCP firewall, dsb.) agar hanya port 80/443 (dan 22/3389 dari IP kantor) yang terbuka ke internet.

### 4. Aplikasi Django (sudah aktif 100%)

- **Request guard middleware**: tolak body > 1 MB (413) & URI > 2.048 karakter (414) sebelum view berjalan — menghentikan serangan "giant payload" yang biasa merusak WSGI. Bisa diatur via `REQUEST_MAX_BODY_BYTES` / `REQUEST_MAX_URL_LENGTH`.
- **Rate limiting global per IP** (`RATE_LIMIT_GLOBAL_PER_WINDOW=300` per 5 menit) untuk *seluruh* permintaan, di luar limit auth per-endpoint (10/5 menit untuk login/OTP/reset).
- CSP nonce, `X-Frame-Options: DENY`, nosniff, referrer-policy, HSTS, `SECURE_SSL_REDIRECT`, CSRF token di sesi, cookie `HttpOnly; Secure; SameSite=Lax`.
- Argon2 hashing password, lockout akun 5 gagal/15 menit, anti-enumerasi (pesan error generik).
- Semua query database memakai ORM/parameterized (bukan string concatenation) → level serangan SQLi praktis tertutup; template otomatis escape → XSS tertutup dengan CSP nonce sebagai lapis kedua.

### 5. Operasional (mencegah "bangkrut" akibat kehilangan data / kompromi)

- **Backup otomatis** — jadwalkan di Task Scheduler (Windows) atau cron (Linux):
  - Supabase: gunakan fitur PITR/backup harian bawaan, plus `pg_dump` berkala: `pg_dump $DATABASE_URL | gzip > backup-$(date +%F).sql.gz`
  - SQLite lokal: `sqlite3 db.sqlite3 ".backup 'backup-$(date +%F).db'"` (aman tanpa memutus koneksi aktif).
- **Rotasi secret**: `DJANGO_SECRET_KEY`, password DB, SMTP **app password** Gmail (bukan password akun), minimal setiap 90 hari.
- **Monitoring**: pantau `logs/security.log` + tabel `SecurityEvent` di `/admin` (hujan `login_failed`, `session_ip_change`, lonjakan 429). Alat opsional: UptimeRobot (cek uptime tiap 5 menit) untuk deteksi DDoS dini.
- **Patches**: `pip freeze > requirements.txt` dan perbarui secara terjadwal; tidak ada sistem yang aman bila tidak di-update.

**Penulis bersamaan (tulis) pada dasarnya didorong ke PostgreSQL — tidak ada kunci "satu penulis" seperti SQLite. Yang perlu ditetapkan di sisi app:**

```env
# serve.py: jumlah thread (default 8; naikkan bertahap sambil pantau RAM/CPU)
THREADS=16
```

1. **Connection pooling** — supaya 100–1.000 koneksi tidak membebani Postgres:
   - Supabase: gunakan **Transaction pooler** (port 6543) dari dashboard → atur `DB_PORT=6543`.
   - Lokal: pasang [PgBouncer](https://www.pgbouncer.org/) dan arahkan `DB_PORT=6432`.
2. **Reverse proxy + multi-worker** untuk throughput tinggi:
   - Linux: `gunicorn` dengan 4–8 worker + nginx; di Windows: beberapa `python serve.py <port>` di port berbeda di belakang nginx.
3. **Retensi data** — tabel `SecurityEvent`/`OTPCode` tumbuh cepat pada 1.000 user. Jadwalkan pembersihan (Task Scheduler Windows) setiap hari:
   ```powershell
   python manage.py prune_security_data --events-days 90 --otp-days 30
   ```
   Di Server Linux: cron `15 3 * * * cd /srv/portal && .venv/bin/python manage.py prune_security_data --events-days 90`
4. **Pantau** dengan `python manage.py showmigrations` + catatan log; indikator sehat = `logs/security.log` tidak membengkak dan query login < 100 ms.

> Catatan kejujuran: 1.000 user sekaligus login di satu PC Windows tetap dibatasi CPU/RAM mesin. Untuk SLA tinggi, host di VPS Linux kecil (2 vCPU/4 GB) sudah cukup untuk portal auth jenis ini.

## Email OTP (produksi) — contoh Gmail

```env
MAILER_BACKEND=smtp
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=alamat@gmail.com
SMTP_PASSWORD=<app password Gmail, bukan password login>
SMTP_USE_TLS=True
```
Gunakan [App Password Google](https://support.google.com/accounts/answer/185833) — JANGAN memakai password akun langsung.

## Deploy ke Render (gratis, selalu online — tanpa kartu kredit)

`render.yaml` di repo ini otomatis membuat **Web Service + PostgreSQL free** (bukan SQLite — filesystem Render hilang saat redeploy). Langkah sekali jalan:

1. Push repo ke GitHub (lihat cara di bagian bawah / `gh repo create`).
2. Buka [https://dashboard.render.com/blueprints](https://dashboard.render.com/blueprints) → **New Blueprint** → pilih repo ini → **Apply**. Render generate `DJANGO_SECRET_KEY` otomatis.
3. Tunggu deploy hijau. Situs di `https://secure-portal.onrender.com`.
4. Buat akun Leader pertama:
   ```powershell
   git clone <url-repo> && cd <repo> # atau lewat tab Shell di Render
   python manage.py createsuperuser
   python manage.py shell -c "from accounts.models import AppUser as U; u=U.objects.get(username='<username tadi>'); u.is_staff=True; u.is_approved=True; u.save()"
   ```
   Lalu login di `/login` dan setujui member via `/admin`.

> Render free web service "tidur" setelah ~15 menit tanpa kunjungan; request berikutnya menyalakannya lagi (delay ±1 menit). Untuk respons instan terus-menerus, kombinasikan dengan cloudflared tunnel di PC (Bab sebelumnya).

## Menjalankan tes

```powershell
python manage.py test
```
26 tes keamanan: login/lockout, anti-enumerasi, registrasi+persetujuan, alur OTP, CSRF, rate limiting (auth & global), request guard 413/414, header keamanan, flag cookie.

### Uji serangan aktif (SQLi, brute force, anti-enumerasi)

Skrip [`scripts/attack_test.py`](scripts/attack_test.py) menyerang **server lokal milikmu** (bukan orang lain — legal & aman) untuk membuktikan bahwa SQLi gagal, brute force terthrottle (429), tidak ada kebocoran pesan pembeda akun, dan **server tetap hidup** di akhir.

```powershell
# 1. buat satu akun "korban" (bukan akun admin)
python manage.py shell -c "from accounts.models import AppUser as U; u,_=U.objects.get_or_create(username='victim@gmail.com', defaults={'email':'victim@gmail.com','first_name':'Victim','is_active':True,'is_approved':True}); u.set_password('Str0ngPass!x9'); u.is_approved=True; u.save()"

# 2. nyalakan server di terminal lain
python serve.py 8013

# 3. serang & cek laporan (target 127.0.0.1:8013)
python scripts/attack_test.py 127.0.0.1 8013

# 4. bersihkan akun tes
python manage.py shell -c "from accounts.models import AppUser as U; U.objects.filter(username='victim@gmail.com').delete()"
```
Saat ini hasil: **7/7 lulus** — Server menolak semua payload SQLi, menolak timing-SQLi, dan menghentikan brute force dengan 429 tanpa pernah turun.

## Catatan keamanan operasional

- `DEBUG` wajib `False` saat produksi.
- `COOKIE_SECURE` / `SECURE_SSL_REDIRECT` / `HSTS_SECONDS` wajib aktif bila diakses via HTTPS.
- Rotasi `DJANGO_SECRET_KEY` bila pencurian dicurigai (akan logout semua sesi).
- Pantau `logs/security.log` dan `/admin` (tabel SecurityEvent) untuk anomali seperti `session_ip_change` atau hujan `login_failed`.
- Untuk hardening lebih lanjut: tambahkan reverse proxy (nginx/Caddy) yang membatasi host, ukuran body, dan header (lihat [`deploy/nginx-ssl-strong.conf`](deploy/nginx-ssl-strong.conf)), jalankan `deploy/windows_firewall.ps1` (default-deny inbound), dan pasang Cloudflare di depan domain.

## Struktur

```
secure_portal/settings.py     # konfigurasi + kebijakan keamanan
secure_portal/security/       # middleware: CSP nonce, headers, rate limit
accounts/                     # auth: user, OTP, audit, views, tests
dashboard/                    # dashboard + persetujuan Leader
templates/, static/           # UI responsif
serve.py                      # entrypoint Waitress
```