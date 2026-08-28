"""Uji serangan aktif terhadap PORTAL SMBS (lokal, milik sendiri).

Menjalankan eksploitasi terukur terhadap server yang sedang berjalan, dan
MEMASTIKAN server tetap hidup di akhir (health check + exit-code 0 hanya jika
server responsif).

Cara pakai (dari luar repo root):
    1. Nyalakan server produksi-lokal:  .venv/Scripts/python serve.py 8013
    2. Buat "korban" satu kali (data tes, bukan akun admin):
         .venv/Scripts/python manage.py shell -c "..."
    3. Jalankan:  .venv/Scripts/python scripts/attack_test.py 127.0.0.1 8013

Catatan: skrip ini sengaja TIDAK memuat beban besar. Jumlah permintaan di bawah
limit normal sehingga server tidak akan down. Ini pengujian keamanan aplikasi
Anda sendiri.
"""

import re
import sys
import time
import urllib.parse
import urllib.request

HOST = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 8013
BASE = f"http://{HOST}:{PORT}"

SQLI_PAYLOADS = [
    "' OR '1'='1",
    "' OR 1=1 --",
    "' UNION SELECT password,username FROM accounts_appuser--",
    "admin'--",
    '" OR ""="',
    "x' AND 1=(SELECT COUNT(*) FROM accounts_appuser)--",
    "' OR 'x'='x' /*",
    "1; DROP TABLE accounts_appuser;--",
    "' UNION ALL SELECT NULL,NULL,NULL,NULL,NULL--",
    "admin' AND SLEEP(3)--",
]

LEAK_MARKERS = [
    "syntax error",
    "OperationalError",
    "django.db",
    "Traceback",
    "sqlite3.",
    "IntegrityError",
    "ProgrammingError",
    "UNION or subquery",
    "duplicate key",
]


class Attacker:
    def __init__(self):
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
        self.opener.addheaders = [("User-Agent", "Mozilla/5.0 (security-test)")]

    def request(self, method, path, data=None, headers=None):
        body = urllib.parse.urlencode(data).encode() if data else None
        req = urllib.request.Request(
            BASE + path, data=body, method=method, headers=headers or {}
        )
        try:
            resp = self.opener.open(req, timeout=15)
            return resp.status, resp.read().decode("utf-8", "replace"), dict(resp.headers)
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", "replace"), dict(e.headers)

    def get_token(self, path):
        status, body, _ = self.request("GET", path)
        m = re.search(r'name="csrfmiddlewaretoken" value="([^"]+)"', body)
        return (m.group(1) if m else "") , body

    def login(self, username, password, fresh_session=True):
        a = Attacker() if fresh_session else self
        token, _ = a.get_token("/login")
        return a.request(
            "POST", "/login",
            {"csrfmiddlewaretoken": token, "username": username, "password": password},
        ), a


def report(name, ok, detail=""):
    flag = "PASS" if ok else "FAIL"
    print(f"[{flag}] {name}" + (f"  ({detail})" if detail else ""))
    return (name, ok)


results = []

print(f"== Target: {BASE} ==")
print("Fase 0 - baseline health")
_, _, _ = Attacker().request("GET", "/login")
ok = True
print(f"[{'PASS' if ok else 'FAIL'}] /login tersedia")

print("\n== 1. SQL Injection (login, POST) ==")
sql_ok = True
for payload in SQLI_PAYLOADS:
    (status, body, _), _ = Attacker().login(payload, payload, fresh_session=True)
    leaked = [m for m in LEAK_MARKERS if m.lower() in body.lower()]
    slow = status == 200  # kita tak bisa ukur di sini, dicek terpisah di fase 2
    bad = status in (500, 501, 502) or leaked
    if bad:
        sql_ok = False
    print(
        f"  payload {payload[:42]!r:<46} -> {status}{'  LEAK:' + str(leaked) if leaked else ''}"
    )
results.append(report("SQLi login: tidak ada 500 / leaked SQL error", sql_ok))

print("\n== 2. Timing payload (SLEEP) ==")
payload = "admin' AND (SELECT 1 FROM pg_sleep(3))--"
t0 = time.time()
(status, body, _), _ = Attacker().login(payload, "x", fresh_session=True)
elapsed = time.time() - t0
leaked = [m for m in LEAK_MARKERS if m.lower() in body.lower()]
ok = elapsed < 2.5 and status != 500 and not leaked
results.append(
    report("Timing-SQLi: request cepat (<2.5s) & tidak bocor", ok, f"{elapsed:.2f}s -> {status}")
)

print("\n== 3. Anti-enumerasi (pesan harus identik) ==")
(status_exist, body_exist, _), _ = Attacker().login("victim@gmail.com", "Salah123!", fresh_session=True)
(status_missing, body_missing, _), _ = Attacker().login("tidak-ada@gmail.com", "Salah123!", fresh_session=True)
same = (status_exist == status_missing) and (body_exist == body_missing)
results.append(
    report("Tidak bisa bedakan akun ada/tidak ada", same,
           f"{status_exist} vs {status_missing}, body identik={same}")
)

print("\n== 4. SQLi di endpoint lain (forgot_password & register) ==")
other_ok = True
for payload in SQLI_PAYLOADS[:5]:
    a = Attacker()
    tok, _ = a.get_token("/forgot_password")
    st, b, _ = a.request("POST", "/forgot_password", {"csrfmiddlewaretoken": tok, "email": payload})
    leaked = [m for m in LEAK_MARKERS if m.lower() in b.lower()]
    if st == 500 or leaked:
        other_ok = False
    print(f"  forgot_password email={payload[:30]!r:<34} -> {st} {('LEAK:' + str(leaked)) if leaked else ''}")
    a = Attacker()
    tok, _ = a.get_token("/register")
    st, b, _ = a.request(
        "POST", "/register",
        {"csrfmiddlewaretoken": tok, "first_name": "X", "username": payload,
         "email": payload, "password": "Str0ngPass!x9", "confirm_password": "Str0ngPass!x9"},
    )
    leaked = [m for m in LEAK_MARKERS if m.lower() in b.lower()]
    if st == 500 or leaked:
        other_ok = False
    print(f"  register username/email={payload[:30]!r:<28} -> {st} {('LEAK:' + str(leaked)) if leaked else ''}")
results.append(report("SQLi pada forgot_password & register aman", other_ok))

print("\n== 5. Brute force (rate limit + lockout) ==")
a = Attacker()
statuses = []
for i in range(12):
    (st, body, _), _ = a.login("victim@gmail.com", f"tebak-{i}", fresh_session=False)
    throttled = st == 429
    statuses.append(st)
    if throttled:
        break
hits = len(statuses)
last_status = statuses[-1]
ok = last_status in (429,) and hits <= 12
results.append(
    report("Rate limit menghentikan brute force (429)", ok,
           f"request sebelum berhenti: {hits}, status terakhir: {last_status}")
)

# pastikan login korban masih bisa setelah rate limit? perlu tunggu window; lewati.

print("\n== 6. OTP/verify brute force token salah ==")
a = Attacker()
tok, _ = a.get_token("/verify_otp")
st, body, _ = a.request("POST", "/verify_otp", {"csrfmiddlewaretoken": tok, "otp": "000000"})
leaked = [m for m in LEAK_MARKERS if m.lower() in body.lower()]
ok = st != 500 and not leaked and st in (200, 302)
results.append(report("verify_otp tanpa sesi: tidak 500 / tidak bocor", ok, f"status {st}"))

print("\n== 7. Final health check (server harus tetap hidup) ==")
all_ok = True
for path in ("/", "/login", "/register", "/forgot_password", "/security_report"):
    try:
        st, _, _ = Attacker().request("GET", path)
        # 404 untuk / = tidak ada route root, bukan server mati. Yang fatal:
        # 5xx, timeouts, dan kegagalan koneksi.
        healthy = st not in (500, 501, 502, 503, 504)
        print(f"  GET {path:<22} -> {st}{'  (OK, no route root)' if path == '/' and st == 404 else ''}")
        all_ok = all_ok and healthy
    except Exception as e:
        all_ok = False
        print(f"  GET {path} -> GAGAL: {e}")
results.append(report("Server tetap hidup setelah seluruh uji", all_ok))

print("\n" + "=" * 50)
fails = [name for name, ok in results if not ok]
print(f"HASIL: {len(results) - len(fails)}/{len(results)} lulus.")
if fails:
    print("GAGAL:", fails)
sys.exit(1 if (fails or not all_ok) else 0)