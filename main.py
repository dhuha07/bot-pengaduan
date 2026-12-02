import ssl
import datetime
import hmac
import json
import os
import re
import time
from typing import Optional

from html import escape

def safe_html(text: str) -> str:
    return escape(text)

import bcrypt
import jwt
import pymysql
import requests
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

# ===============================================================
# Rate limit login sederhana (memori lokal; cukup untuk 1 instance)
# ===============================================================
_login_attempts: dict[str, list[float]] = {}
MAX_LOGIN_ATTEMPTS = 5          # per jendela
LOGIN_WINDOW_SECONDS = 300      # 5 menit
LOGIN_LOCKOUT_SECONDS = 600     # 10 menit lockout setelah kelebihan

def _check_rate_limit_login(identifier: str) -> None:
    now = time.time()
    history = _login_attempts.get(identifier, [])
    # Bersihkan entri yang sudah lewat jendela
    history = [t for t in history if now - t < LOGIN_WINDOW_SECONDS]
    _login_attempts[identifier] = history
    if len(history) >= MAX_LOGIN_ATTEMPTS:
        raise HTTPException(
            status_code=429,
            detail="Terlalu banyak percobaan login. Coba lagi dalam 10 menit.",
        )

def _record_login_attempt(identifier: str) -> None:
    now = time.time()
    _login_attempts.setdefault(identifier, []).append(now)


load_dotenv()

_IS_PROD = bool(os.getenv("VERCEL")) or os.getenv("VERCEL_ENV") == "production"

# Dokumentasi API tidak dibuka di produksi: /docs & /openapi.json membocorkan
# seluruh peta endpoint, parameter, dan skema data.
app = FastAPI(
    title="AMARA Bot Service",
    redirect_slashes=True,
    docs_url=None if _IS_PROD else "/docs",
    redoc_url=None if _IS_PROD else "/redoc",
    openapi_url=None if _IS_PROD else "/openapi.json",
)

# Alamat dasbor yang diizinkan, pisahkan dengan koma.
# Bisa diubah lewat environment FRONTEND_ORIGINS.
ALLOWED_ORIGINS = [
    o.strip()
    for o in os.getenv(
        "FRONTEND_ORIGINS",
        "https://amara-frontend-gamma.vercel.app,http://localhost:5173",
    ).split(",")
    if o.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ===============================================================
# CSP ketat: default-src 'self'; script/style hanya self/unsafe-inline
# (unsafe-inline untuk Tailwind runtime; upgrade ke nonce lebih baik)
# ===============================================================
@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; "
        "connect-src 'self'; "
        "font-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self';"
    )
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
    response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
    return response


# Isi false jika ada kode lain (mis. api/index.py) yang SUDAH menulis ke chat_logs
LOG_DI_MAIN = os.getenv("LOG_DI_MAIN", "true").lower() == "true"
# Pesan dalam rentang ini dianggap kelanjutan pengaduan yang sama
PENGADUAN_JENDELA_JAM = int(os.getenv("PENGADUAN_JENDELA_JAM", "24"))

# JWT Secret untuk autentikasi. WAJIB diisi lewat environment (JWT_SECRET), tanpa nilai bawaan.
JWT_SECRET = os.getenv("JWT_SECRET", "")
JWT_ALGORITHM = "HS256"
JWT_EXPIRE_HOURS = 8

# Lama QR WhatsApp dipakai ulang sebelum meminta QR baru ke Fonnte (detik)
QR_TTL_DETIK = int(os.getenv("QR_TTL_DETIK", "20"))
# Cache di memori instance. Di Vercel setiap instance punya cache sendiri
# dan hilang saat cold start, jadi ini bersifat best-effort.
_qr_cache = {"qr": None, "waktu": 0.0}

# Cache status WhatsApp: sidebar bertanya sering, Fonnte cukup ditanya sekali per periode
WA_STATUS_TTL_DETIK = int(os.getenv("WA_STATUS_TTL_DETIK", "30"))
_wa_cache = {"status": "offline", "waktu": 0.0}

# Opsional: isi WEBHOOK_SECRET di Vercel agar hanya Fonnte yang bisa memanggil webhook.
# Jika diisi, ubah URL webhook di Fonnte menjadi .../whatsapp?key=ISI_SECRET
WEBHOOK_SECRET = os.getenv("WEBHOOK_SECRET", "")


class AuthLogin(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class AuthDaftar(BaseModel):
    nama: str = Field(min_length=2, max_length=100)
    username: str = Field(min_length=3, max_length=32, pattern=r"^[A-Za-z0-9_.-]+$")
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=8, max_length=128)


class ChatRequest(BaseModel):
    nomor_wa: str = Field(min_length=8, max_length=20, pattern=r"^\+?[0-9]{8,15}$")
    message: str = Field(min_length=1, max_length=4000)


class PesanAdmin(BaseModel):
    teks: str = Field(min_length=1, max_length=4000)
    petugas: Optional[str] = Field(default=None, max_length=100)


class UbahMode(BaseModel):
    mode: str = Field(pattern=r"^(bot|petugas)$")


class UpdateStatus(BaseModel):
    status: str = Field(min_length=1, max_length=50)
    catatan: str = Field(default="", max_length=2000)
    petugas: str = Field(min_length=1, max_length=100)


# ===============================================================
# SSL WAJIB: koneksi database tidak boleh tanpa TLS (cegah sniffing).
# Aiven dan hampir semua MySQL terkelola mendukung TLS. Server lokal
# (localhost / 127.0.0.1) dikecualikan karena TLS-nya tidak penting
# dan sering tidak dikonfigurasi.
# ===============================================================
def _ssl_context_db():
    """Bangun SSLContext untuk koneksi MySQL.

    Urutan sumber sertifikat:
      1. DB_SSL_CA   -> isi sertifikat CA sebagai teks (cara termudah di Vercel)
      2. file yang ditunjuk DB_SSL_CA_FILE (bawaan: ca.pem di folder yang sama)
      3. tanpa CA -> tetap pakai TLS, sertifikat TIDAK diverifikasi

    Kembalikan None hanya jika DB_SSL_MODE=disable secara eksplisit
    ATAU host-nya lokal (localhost / 127.0.0.1 / ::1).
    """
    mode = os.getenv("DB_SSL_MODE", "").strip().lower()
    host = os.getenv("DB_HOST", "localhost").strip().lower()

    if mode == "disable":
        print("[DB WARNING] DB_SSL_MODE=disable: koneksi database TANPA enkripsi")
        return None
    if host in ("localhost", "127.0.0.1", "::1", ""):
        return None

    ctx = ssl.create_default_context(purpose=ssl.Purpose.SERVER_AUTH)

    ca_teks = os.getenv("DB_SSL_CA", "").strip()
    if not ca_teks:
        jalur = os.getenv(
            "DB_SSL_CA_FILE",
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "ca.pem"),
        )
        if os.path.isfile(jalur):
            try:
                with open(jalur, "r", encoding="utf-8") as f:
                    ca_teks = f.read().strip()
            except OSError as e:
                print(f"[DB WARNING] ca.pem tidak terbaca: {type(e).__name__}")

    if ca_teks:
        try:
            ctx.load_verify_locations(cadata=ca_teks)
        except (ssl.SSLError, ValueError) as e:
            # Jangan diam-diam turun ke mode tidak terverifikasi tanpa jejak.
            print(f"[DB WARNING] CA tidak valid ({type(e).__name__}), TLS tanpa verifikasi")
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
    else:
        print("[DB WARNING] CA tidak tersedia: TLS aktif tetapi sertifikat tidak diverifikasi")
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def get_db_connection():
    """Koneksi MySQL. Gagal keras jika tidak bisa; tidak ada fallback diam-diam."""
    host = os.getenv("DB_HOST", "localhost")
    user = os.getenv("DB_USER", "root")
    password = os.getenv("DB_PASSWORD", "")
    database = os.getenv("DB_NAME", "db_pengaduan")
    port = int(os.getenv("DB_PORT", "3306"))

    konfig = dict(
        host=host,
        user=user,
        password=password,
        database=database,
        port=port,
        charset="utf8mb4",
        connect_timeout=5,
        cursorclass=pymysql.cursors.DictCursor,
    )

    ctx = _ssl_context_db()
    if ctx is not None:
        konfig["ssl"] = ctx

    try:
        return pymysql.connect(**konfig)
    except Exception as e:
        # Jangan fallback ke localhost root tanpa password: di produksi itu
        # berarti menyambung ke DB lain secara diam-diam. Gagal saja.
        print(f"[DB ERROR] koneksi database gagal: {type(e).__name__}")
        raise


def clean_text(raw: str) -> str:
    """Buang code fence markdown dan karakter invisible/spasi siluman."""
    if not isinstance(raw, str):
        return raw
    raw = raw.strip()
    raw = re.sub(r"^```(?:json)?\s*", "", raw)
    raw = re.sub(r"\s*```$", "", raw)
    raw = raw.replace("\u200b", "")
    raw = raw.replace("\u200c", "")
    raw = raw.replace("\u200d", "")
    raw = raw.replace("\ufeff", "")
    raw = raw.replace("\xa0", " ")
    raw = raw.replace("\u2028", " ")
    raw = raw.replace("\u2029", " ")
    return raw.strip()


# ---------------------------------------------------------------
# Penetapan pemilik percakapan (dasar pembatasan akses / IDOR)
# ---------------------------------------------------------------
def _tandai_pemilik_chat(username: str, nomor_wa: str, petugas: str) -> None:
    """Catat petugas yang menangani percakapan ini.
    Tidak menimpa pemilik yang sudah ada supaya tidak saling rebut."""
    try:
        conn = get_db_connection()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE kontak SET petugas_username=%s "
                    "WHERE nomor_wa=%s AND petugas_username IS NULL",
                    (username, nomor_wa),
                )
                cur.execute(
                    "UPDATE pengaduan SET petugas_username=%s "
                    "WHERE nomor_wa=%s AND petugas_username IS NULL",
                    (username, nomor_wa),
                )
            conn.commit()
        finally:
            conn.close()
    except Exception as e:
        print(f"[RBAC WARNING] gagal menandai pemilik chat: {type(e).__name__}")


# ---------------------------------------------------------------
# Kontrol akses data percakapan (mencegah IDOR)
# ---------------------------------------------------------------
def _pastikan_berhak_akses_chat(username: str, nomor_wa: str) -> None:
    """Super Admin bebas. Petugas hanya boleh membuka percakapan yang
    ditugaskan kepadanya (kolom petugas_username pada kontak/pengaduan),
    atau percakapan yang belum ditugaskan (belum ada pemilik)."""
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT peran FROM pengguna WHERE username=%s", (username,))
            u = cur.fetchone()
            if u and u["peran"] == "Super Admin":
                return

            cur.execute("SELECT petugas_username FROM kontak WHERE nomor_wa=%s", (nomor_wa,))
            k = cur.fetchone()
            if k and k["petugas_username"]:
                if k["petugas_username"] != username:
                    raise HTTPException(
                        status_code=403,
                        detail="Percakapan ini ditangani petugas lain",
                    )
                return

            cur.execute(
                "SELECT COUNT(*) AS n FROM pengaduan "
                "WHERE nomor_wa=%s AND petugas_username IS NOT NULL "
                "AND petugas_username<>%s",
                (nomor_wa, username),
            )
            if (cur.fetchone() or {}).get("n", 0) > 0:
                raise HTTPException(
                    status_code=403,
                    detail="Percakapan ini ditangani petugas lain",
                )
    finally:
        conn.close()


# ---------------------------------------------------------------
# Pemeriksaan login (JWT)
# ---------------------------------------------------------------
def validate_token(request: Request) -> str:
    """Wajib login: periksa token JWT dari header 'Authorization: Bearer <token>'.
    Mengembalikan username pemilik token."""
    if not JWT_SECRET:
        raise HTTPException(status_code=500, detail="Server belum dikonfigurasi (JWT_SECRET kosong)")
    auth = request.headers.get("Authorization", "")
    if not auth.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Perlu login")
    token = auth[7:].strip()
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Sesi berakhir, silakan login kembali")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Token tidak valid")
    username = str(payload.get("sub", ""))
    if not username:
        raise HTTPException(status_code=401, detail="Token tidak valid")

    # Token berlaku 24 jam: pastikan akun masih ada dan masih Aktif.
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT status FROM pengguna WHERE username=%s", (username,))
            u = cur.fetchone()
    finally:
        conn.close()
    if not u or u["status"] != "Aktif":
        raise HTTPException(status_code=401, detail="Akun tidak aktif")
    return username


def wajib_super_admin(request: Request) -> str:
    """Login wajib dan akun harus aktif dengan peran Super Admin.
    Memakai satu query gabungan supaya tidak ada double round-trip ke DB."""
    if not JWT_SECRET:
        raise HTTPException(status_code=500, detail="Server belum dikonfigurasi (JWT_SECRET kosong)")
    auth = request.headers.get("Authorization", "")
    if not auth.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Perlu login")
    token = auth[7:].strip()
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Sesi berakhir, silakan login kembali")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Token tidak valid")
    username = str(payload.get("sub", ""))
    if not username:
        raise HTTPException(status_code=401, detail="Token tidak valid")

    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT peran, status FROM pengguna WHERE username=%s",
                (username,),
            )
            u = cur.fetchone()
    finally:
        conn.close()
    if not u or u["status"] != "Aktif":
        raise HTTPException(status_code=401, detail="Akun tidak aktif")
    if u["peran"] != "Super Admin":
        raise HTTPException(status_code=403, detail="Hanya Super Admin yang boleh melakukan ini")
    return username


# ---------------------------------------------------------------
# Pencatatan pesan dan mode percakapan
# ---------------------------------------------------------------

def mask_data(teks: str) -> str:
    if not teks: return teks
    # Sensor NIK (16 digit)
    teks = re.sub(r'\d{16}', '****-****-****-****', teks)
    # Sensor nomor HP sederhana
    teks = re.sub(r'08\d{8,11}', '08********', teks)
    return teks

def log_chat(nomor_wa: str, pengirim: str, pesan: str, response_ms: Optional[int] = None):
    """Catat pesan ke chat_logs. pengirim: user | bot | admin."""
    if not LOG_DI_MAIN:
        return
    try:
        conn = get_db_connection()
        with conn.cursor() as cursor:
            cursor.execute(
                "INSERT INTO chat_logs (nomor_wa, pengirim, pesan, response_time_ms) "
                "VALUES (%s, %s, %s, %s)",
                (str(nomor_wa), pengirim, mask_data(pesan), response_ms),
            )
            conn.commit()
        conn.close()
    except Exception as e:
        print(f"[DB WARNING log_chat]: {e}")


def get_mode(nomor_wa: str) -> str:
    """Mode percakapan: 'bot' (bawaan) atau 'petugas'."""
    try:
        conn = get_db_connection()
        with conn.cursor() as cursor:
            cursor.execute("SELECT mode FROM kontak WHERE nomor_wa = %s", (str(nomor_wa),))
            row = cursor.fetchone()
        conn.close()
        return row["mode"] if row else "bot"
    except Exception as e:
        print(f"[DB WARNING get_mode]: {e}")
        return "bot"


def set_mode(nomor_wa: str, mode: str):
    conn = get_db_connection()
    with conn.cursor() as cursor:
        cursor.execute(
            "INSERT INTO kontak (nomor_wa, mode) VALUES (%s, %s) "
            "ON DUPLICATE KEY UPDATE mode = VALUES(mode)",
            (str(nomor_wa), mode),
        )
        conn.commit()
    conn.close()


def kirim_fonnte(nomor_wa: str, teks: str) -> bool:
    """Kirim pesan WhatsApp lewat Fonnte. Token hanya dibaca dari environment server."""
    token = os.getenv("FONNTE_TOKEN", "")
    if not token:
        print("[FONNTE] FONNTE_TOKEN belum diisi di environment")
        return False
    try:
        r = requests.post(
            "https://api.fonnte.com/send",
            data={"target": str(nomor_wa), "message": str(teks)},
            headers={"Authorization": token},
            timeout=8,
        )
        print(f"[FONNTE SEND] http={r.status_code} body={r.text[:300]}")
        if r.status_code != 200:
            return False
        try:
            return bool(r.json().get("status"))
        except Exception:
            return False
    except Exception as e:
        print(f"[FONNTE ERROR]: {e}")
        return False


def _device_terhubung(j: dict) -> bool:
    """True jika respons /device Fonnte menandakan device sudah terhubung."""
    if not isinstance(j, dict):
        return False
    if j.get("device_status") in ("connect", "connected"):
        return True
    data = j.get("data")
    if isinstance(data, list):
        for d in data:
            if isinstance(d, dict) and (
                d.get("device_status") in ("connect", "connected")
                or d.get("status") in ("connect", "connected")
            ):
                return True
    return False


def _status_wa_fonnte() -> str:
    """Status WhatsApp dari Fonnte, di-cache supaya tidak memanggil Fonnte tiap polling."""
    token = os.getenv("FONNTE_TOKEN", "")
    if not token:
        print("[FONNTE] FONNTE_TOKEN kosong di environment")
        return "offline"

    sekarang = time.time()
    if sekarang - _wa_cache["waktu"] < WA_STATUS_TTL_DETIK:
        return _wa_cache["status"]

    status = "offline"
    try:
        r = requests.post(
            "https://api.fonnte.com/device",
            headers={"Authorization": token},
            timeout=4,
        )
        print(f"[FONNTE DEVICE] http={r.status_code} body={r.text[:300]}")
        if r.status_code == 200 and _device_terhubung(r.json()):
            status = "online"
    except Exception as e:
        print(f"[FONNTE DEVICE ERROR]: {e}")

    _wa_cache["status"] = status
    _wa_cache["waktu"] = sekarang
    return status


# ---------------------------------------------------------------
# Status laporan untuk pelapor (dibaca langsung dari database)
# ---------------------------------------------------------------
WIB = datetime.timezone(datetime.timedelta(hours=7))
# Zona waktu data di database (Aiven bawaannya UTC = 0).
# Ubah lewat environment DB_UTC_OFFSET_JAM jika berbeda.
DB_TZ = datetime.timezone(datetime.timedelta(hours=int(os.getenv("DB_UTC_OFFSET_JAM", "0"))))
_BULAN = ["Jan", "Feb", "Mar", "Apr", "Mei", "Jun", "Jul", "Agu", "Sep", "Okt", "Nov", "Des"]

# Kirim WhatsApp otomatis ke pelapor saat petugas mengubah status (BAWAAN: MATI)
NOTIF_STATUS_WA = os.getenv("NOTIF_STATUS_WA", "false").lower() == "true"
NOTIF_STATUS_DAFTAR = {
    s.strip().lower()
    for s in os.getenv("NOTIF_STATUS_DAFTAR", "selesai").split(",")
    if s.strip()
}

# Pesan yang menanyakan status laporan
_KATA_BENDA = r"(?:laporan|pengaduan|aduan|kasus)"
_POLA_CEK_STATUS = re.compile(
    "|".join([
        rf"status\s+{_KATA_BENDA}",
        rf"cek\s+(?:status\s+)?{_KATA_BENDA}",
        rf"(?:perkembangan|progres|progress|kelanjutan|tindak\s*lanjut)\s+{_KATA_BENDA}",
        rf"(?:bagaimana|gimana|gmn)\s+(?:dengan\s+|nasib\s+)?{_KATA_BENDA}",
        rf"{_KATA_BENDA}\s+(?:saya|ku|aku)\s+(?:sampai|bagaimana|gimana|gmn)",
        rf"{_KATA_BENDA}\s+(?:saya|ku|aku)\s+(?:sudah|udah)\s+(?:selesai|ditangani|diproses|ditindak\w*|dibalas|diterima)",
        rf"(?:apakah|apa)\s+{_KATA_BENDA}\s+(?:saya\s+)?(?:sudah|udah)",
        rf"sampai\s+mana\s+(?:{_KATA_BENDA}|proses)",
        r"sudah\s+sampai\s+mana",
    ]),
    re.IGNORECASE,
)
# Pesan bernada darurat tidak dijawab dengan template status; tetap ke AI
_POLA_BAHAYA = re.compile(
    r"memukul|dipukul|pukul|menganiaya|dianiaya|mengancam|diancam|ancam|darurat|tolong|bahaya"
    r"|berdarah|membunuh|bunuh|perkosa|diperkosa|cabul|dicabuli|sekarang\s+juga",
    re.IGNORECASE,
)


def minta_cek_status(pesan: str) -> bool:
    pesan = (pesan or "").strip()
    if not pesan or len(pesan) > 160:
        return False
    if _POLA_BAHAYA.search(pesan):
        return False
    return bool(_POLA_CEK_STATUS.search(pesan))


def _ke_wib(dt):
    if not dt:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=DB_TZ)
    return dt.astimezone(WIB)


def _tanggal(dt) -> str:
    d = _ke_wib(dt)
    return f"{d.day} {_BULAN[d.month - 1]} {d.year}" if d else ""


def kode_pengaduan(id_pengaduan, dibuat) -> str:
    """Kode seperti yang tampil di dasbor, misalnya PGD-2026-0017.
    Jika format di dasbor berbeda, ubah baris return di bawah ini."""
    d = _ke_wib(dibuat)
    tahun = d.year if d else datetime.datetime.now(WIB).year
    return f"PGD-{tahun}-{int(id_pengaduan):04d}"


def _varian_nomor(nomor_wa: str) -> list:
    """Nomor yang sama bisa tersimpan sebagai 62xxx atau 0xxx."""
    n = re.sub(r"\D", "", str(nomor_wa))
    varian = {n}
    if n.startswith("62"):
        varian.add("0" + n[2:])
    elif n.startswith("0"):
        varian.add("62" + n[1:])
    return sorted(v for v in varian if v)


def ambil_status_laporan(nomor_wa: str, batas: int = 3) -> list:
    varian = _varian_nomor(nomor_wa)
    if not varian:
        return []
    marker = ", ".join(["%s"] * len(varian))
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                f"""
                SELECT p.id, p.kategori_kasus, p.status_penanganan, p.created_at,
                       (SELECT r.waktu FROM riwayat_status r
                         WHERE r.id_pengaduan = p.id
                           AND COALESCE(r.petugas, '') <> 'AMARA Bot'
                         ORDER BY r.waktu DESC, r.id DESC LIMIT 1) AS update_petugas
                FROM pengaduan p
                WHERE p.nomor_wa IN ({marker})
                ORDER BY p.created_at DESC
                LIMIT %s
                """,
                tuple(varian) + (batas,),
            )
            return cur.fetchall()
    finally:
        conn.close()


def susun_balasan_status(rows: list) -> str:
    if not rows:
        return (
            "Halo, saya AMARA dari DPMP4KB Kota Magelang. Kami belum menemukan laporan atas "
            "nomor WhatsApp ini. Jika Anda ingin melapor, silakan ceritakan kejadiannya, kami siap membantu.\n\n"
            "Jika Anda dalam bahaya, segera hubungi 112."
        )

    bagian = ["Halo, saya AMARA dari DPMP4KB Kota Magelang. Berikut status laporan Anda:"]
    for r in rows:
        kode = kode_pengaduan(r["id"], r["created_at"])
        kategori = f" ({r['kategori_kasus']})" if r.get("kategori_kasus") else ""
        status = (r.get("status_penanganan") or "").strip()
        st = status.lower()
        tgl = _tanggal(r.get("update_petugas"))

        if st == "selesai":
            ket = "Laporan ini telah dinyatakan *SELESAI* oleh petugas" + (f" pada {tgl}." if tgl else ".")
        elif st == "diproses":
            if tgl:
                ket = f"Laporan ini *sedang diproses*. Pembaruan terakhir dari petugas: {tgl}."
            else:
                ket = (
                    "Laporan ini *sedang diproses*. Petugas belum memberikan pembaruan, "
                    "namun laporan Anda tercatat di sistem kami."
                )
        elif st == "ditolak":
            ket = (
                "Laporan ini *belum dapat kami tindaklanjuti*. Silakan hubungi petugas kami "
                "untuk penjelasan dan arahan ke layanan lain yang sesuai."
            )
        else:
            ket = f"Status saat ini: *{status or 'belum diketahui'}*."
        bagian.append(f"*{kode}*{kategori}\n{ket}")

    bagian.append(
        "Jika ada informasi tambahan, silakan kirim di sini. "
        "Jika Anda dalam bahaya, segera hubungi 112."
    )
    return "\n\n".join(bagian)


def balasan_status(nomor_wa: str) -> str:
    try:
        return susun_balasan_status(ambil_status_laporan(nomor_wa))
    except Exception as e:
        print(f"[STATUS ERROR] {e}")
        return "Maaf, kami belum dapat memeriksa status laporan Anda saat ini. Silakan coba lagi beberapa saat lagi."


def teks_notifikasi_status(kode: str, status: str) -> str:
    if (status or "").strip().lower() == "selesai":
        return (
            f"Halo, saya AMARA dari DPMP4KB Kota Magelang. Laporan Anda *{kode}* telah dinyatakan "
            "*SELESAI* oleh petugas. Jika Anda masih membutuhkan bantuan atau ada kejadian baru, "
            "silakan kabari kami di sini. Jika Anda dalam bahaya, segera hubungi 112."
        )
    return (
        f"Halo, saya AMARA dari DPMP4KB Kota Magelang. Status laporan Anda *{kode}* kini: *{status}*. "
        "Balas pesan ini jika Anda ingin menanyakan perkembangan laporan."
    )


# ---------------------------------------------------------------
# Penyimpanan pengaduan (satu nomor boleh punya banyak pengaduan)
# ---------------------------------------------------------------
# Nilai yang diizinkan oleh kolom ENUM di database
_ENUM_TIPE = {"PENGADUAN", "ADMINISTRASI_NON_PENGADUAN", "IRRELEVANT_OUT_OF_DOMAIN", "SPAM_PRANK"}
_ENUM_URGENSI = {"DARURAT", "NORMAL", "NON_PENGADUAN"}
_ENUM_VALIDASI = {"VALID_SIAP_TINDAK", "UNVERIFIED_NEED_LOCATION", "TERUSKAN_KE_PETUGAS", "IGNORE"}


def _enum_aman(nilai, diizinkan, bawaan=""):
    """Nilai di luar daftar ENUM dikosongkan agar tidak error 'Data truncated'."""
    nilai = (nilai or "").strip()
    return nilai if nilai in diizinkan else bawaan


def _nilai_pengaduan(data_json: dict):
    detail = data_json.get("detail_kekerasan", [])
    detail_str = ", ".join(detail) if isinstance(detail, list) else str(detail or "")
    return (
        data_json.get("nama_pelapor", "") or "",
        _enum_aman(data_json.get("tipe_pesan"), _ENUM_TIPE, "PENGADUAN"),
        data_json.get("kategori_kasus", "") or "",
        detail_str,
        data_json.get("pelaku", "") or "",
        data_json.get("waktu_kejadian", "") or "",
        data_json.get("lokasi_kejadian", "") or "",
        _enum_aman(data_json.get("tingkat_urgensi"), _ENUM_URGENSI, ""),
        _enum_aman(data_json.get("status_validasi"), _ENUM_VALIDASI, ""),
    )


def simpan_atau_update_pengaduan(data_json: dict, sender: str):
    try:
        conn = get_db_connection()
        with conn.cursor() as cursor:
            nilai = _nilai_pengaduan(data_json)

            # Cari pengaduan terbuka milik nomor ini dalam jendela waktu
            cursor.execute(
                "SELECT id FROM pengaduan "
                "WHERE nomor_wa = %s AND status_penanganan = 'Diproses' "
                "AND created_at > NOW() - INTERVAL %s HOUR "
                "ORDER BY id DESC LIMIT 1",
                (str(sender), PENGADUAN_JENDELA_JAM),
            )
            terbuka = cursor.fetchone()

            if terbuka:
                # Perbarui; isian kosong tidak menimpa data yang sudah ada
                cursor.execute(
                    """
                    UPDATE pengaduan SET
                        nama_pelapor = COALESCE(NULLIF(%s, ''), nama_pelapor),
                        tipe_pesan = COALESCE(NULLIF(%s, ''), tipe_pesan),
                        kategori_kasus = COALESCE(NULLIF(%s, ''), kategori_kasus),
                        detail_kekerasan = COALESCE(NULLIF(%s, ''), detail_kekerasan),
                        pelaku = COALESCE(NULLIF(%s, ''), pelaku),
                        waktu_kejadian = COALESCE(NULLIF(%s, ''), waktu_kejadian),
                        lokasi_kejadian = COALESCE(NULLIF(%s, ''), lokasi_kejadian),
                        tingkat_urgensi = COALESCE(NULLIF(%s, ''), tingkat_urgensi),
                        status_validasi = COALESCE(NULLIF(%s, ''), status_validasi),
                        updated_at = CURRENT_TIMESTAMP
                    WHERE id = %s
                    """,
                    nilai + (terbuka["id"],),
                )
            else:
                cursor.execute(
                    """
                    INSERT INTO pengaduan (
                        nomor_wa, nama_pelapor, tipe_pesan, kategori_kasus,
                        detail_kekerasan, pelaku, waktu_kejadian, lokasi_kejadian,
                        tingkat_urgensi, status_validasi
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s,
                              COALESCE(NULLIF(%s, ''), 'NORMAL'),
                              COALESCE(NULLIF(%s, ''), 'UNVERIFIED_NEED_LOCATION'))
                    """,
                    (str(sender),) + nilai,
                )
                id_baru = cursor.lastrowid
                cursor.execute(
                    "INSERT INTO riwayat_status (id_pengaduan, status, catatan, petugas) "
                    "VALUES (%s, 'Diproses', %s, 'AMARA Bot')",
                    (id_baru, "Laporan diterima melalui AMARA Bot"),
                )
            conn.commit()
        conn.close()
    except Exception as e:
        print(f"[DB WARNING pengaduan]: {e}")


def simpan_sampah(data_json: dict, sender: str):
    """Pesan spam/prank disimpan terpisah, tidak masuk daftar pengaduan."""
    try:
        nilai = _nilai_pengaduan(data_json)
        conn = get_db_connection()
        with conn.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO pengaduan_sampah (
                    nomor_wa, nama_pelapor, tipe_pesan, kategori_kasus,
                    detail_kekerasan, pelaku, waktu_kejadian, lokasi_kejadian,
                    tingkat_urgensi, status_validasi
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s,
                          COALESCE(NULLIF(%s, ''), 'NON_PENGADUAN'),
                          COALESCE(NULLIF(%s, ''), 'IGNORE'))
                ON DUPLICATE KEY UPDATE updated_at = CURRENT_TIMESTAMP
                """,
                (str(sender),) + nilai,
            )
            conn.commit()
        conn.close()
    except Exception as e:
        print(f"[DB WARNING sampah]: {e}")


def process_agent_response(sender: str, raw_message: str) -> str:
    try:
        from agent import compiled_agent

        config = {"configurable": {"thread_id": str(sender)}}
        input_state = {"messages": [("user", str(raw_message))]}
        result = compiled_agent.invoke(input_state, config=config)
        ai_reply = clean_text(result["messages"][-1].content)

        try:
            json_data = json.loads(ai_reply)
            text_to_send = clean_text(json_data.get("balasan_wa", ai_reply))
            tipe = json_data.get("tipe_pesan", "PENGADUAN")

            if tipe == "SPAM_PRANK" or json_data.get("status_validasi") == "IGNORE":
                simpan_sampah(json_data, sender)
            elif tipe != "IRRELEVANT_OUT_OF_DOMAIN":
                # PENGADUAN dan ADMINISTRASI_NON_PENGADUAN
                simpan_atau_update_pengaduan(json_data, sender)
            return text_to_send
        except json.JSONDecodeError as e:
            print(f"[JSON PARSE FAIL]: {e} | raw: {ai_reply!r}")
            return "Maaf, pesan Anda belum dapat kami proses. Mohon kirim ulang dengan kalimat singkat."
    except Exception as ai_err:
        print(f"[AI ERROR]: {ai_err}")
        return "Maaf, sistem AI sedang mengalami kendala jaringan. Silakan coba lagi."


# ---------------------------------------------------------------
# Endpoint
# Catatan: endpoint yang memakai database/HTTP ditulis dengan "def" (bukan "async def")
# supaya FastAPI menjalankannya di thread terpisah dan server tidak membeku.
# ---------------------------------------------------------------
@app.get("/")
def root():
    return {
        "status": "online",
        "wa_status": _status_wa_fonnte(),
        "service": "AMARA Bot API",
        "version": "1.2.1",
    }


@app.post("/chat")
def chat_manual(request: Request, req: ChatRequest):
    # Hanya Super Admin: endpoint ini mengirim pesan AI ke nomor mana pun,
    # tanpa pemeriksaan kepemilikan kontak (bukan alur dashboard normal).
    wajib_super_admin(request)
    text_to_send = process_agent_response(req.nomor_wa, req.message)
    return {"status": "success", "reply": text_to_send}


@app.api_route("/whatsapp", methods=["GET", "POST"])
async def whatsapp_webhook(request: Request):
    # Fail-closed: webhook selalu butuh secret yang cocok.
    kunci = request.query_params.get("key", "")
    if not WEBHOOK_SECRET or not hmac.compare_digest(kunci, WEBHOOK_SECRET):
        raise HTTPException(status_code=403, detail="Akses ditolak: Secret tidak valid")

    if request.method == "GET":
        return {"status": "success", "message": "Webhook Active"}

    # Batasi ukuran payload: tanpa ini 1 MB body diproses ~7 detik (DoS murah).
    if int(request.headers.get("content-length") or 0) > 65536:
        raise HTTPException(status_code=413, detail="Payload terlalu besar")

    try:
        content_type = request.headers.get("content-type", "")
        if "application/json" in content_type:
            data = await request.json()
        else:
            form_data = await request.form()
            data = dict(form_data)

        sender = str(data.get("sender", "")).split("@")[0].strip()
        message = clean_text(str(data.get("message", "")).strip())

        # sender harus nomor telepon; selain itu jangan diproses/di-log.
        if not sender or not message or not re.fullmatch(r"\+?[0-9]{8,15}", sender):
            return {"status": "ignored"}

        # Pekerjaan berat dijalankan di thread supaya server tidak membeku
        await run_in_threadpool(log_chat, sender, "user", message)

        # Jika sedang ditangani petugas, bot tidak membalas
        if (await run_in_threadpool(get_mode, sender)) == "petugas":
            return {"status": "diteruskan_ke_petugas"}

        # Pelapor menanyakan status laporan: jawab dari database, bukan dari AI
        if minta_cek_status(message):
            mulai = time.time()
            text_to_send = await run_in_threadpool(balasan_status, sender)
            durasi_ms = int((time.time() - mulai) * 1000)
            await run_in_threadpool(log_chat, sender, "bot", text_to_send, durasi_ms)
            await run_in_threadpool(kirim_fonnte, sender, text_to_send)
            return {"status": "processed_status"}

        mulai = time.time()
        text_to_send = await run_in_threadpool(process_agent_response, sender, message)
        durasi_ms = int((time.time() - mulai) * 1000)

        await run_in_threadpool(log_chat, sender, "bot", text_to_send, durasi_ms)
        await run_in_threadpool(kirim_fonnte, sender, text_to_send)

        return {"status": "processed"}

    except HTTPException:
        raise
    except Exception as e:
        print(f"[WEBHOOK ERROR]: {e}")
        return {"status": "error"}


# --- Endpoint untuk dasbor admin (wajib login) ---
@app.post("/api/chat/kontak/{nomor_wa}/pesan")
def kirim_pesan_admin(request: Request, nomor_wa: str, body: PesanAdmin):
    username = validate_token(request)
    _pastikan_berhak_akses_chat(username, nomor_wa)
    teks = clean_text(body.teks)
    if not teks:
        raise HTTPException(status_code=400, detail="Pesan tidak boleh kosong")

    # Petugas membalas: ambil alih percakapan agar bot berhenti menjawab
    set_mode(nomor_wa, "petugas")
    _tandai_pemilik_chat(username, nomor_wa, username)
    terkirim = kirim_fonnte(nomor_wa, teks)
    log_chat(nomor_wa, "admin", teks)

    return {
        "status": "terkirim" if terkirim else "gagal",
        "pengirim": "admin",
        "teks": teks,
        "mode": "petugas",
    }


@app.post("/api/chat/kontak/{nomor_wa}/mode")
def ubah_mode(request: Request, nomor_wa: str, body: UbahMode):
    username = validate_token(request)
    _pastikan_berhak_akses_chat(username, nomor_wa)
    if body.mode not in ("bot", "petugas"):
        raise HTTPException(status_code=400, detail="Mode harus 'bot' atau 'petugas'")
    set_mode(nomor_wa, body.mode)
    if body.mode == "petugas":
        _tandai_pemilik_chat(username, nomor_wa, username)
    return {"status": "ok", "mode": body.mode}


# --- Endpoint Chat untuk Dasbor (alamat dengan atau tanpa /api sama-sama dilayani) ---
@app.get("/chat/kontak")
@app.get("/api/chat/kontak")
def list_kontak(request: Request):
    username_pemanggil = validate_token(request)
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            # Daftar kontak dibentuk dari chat_logs (semua nomor yang pernah
            # berkirim pesan), lalu digabung dengan kontak untuk mode percakapan.
            # COLLATE disamakan karena kedua tabel memakai collation berbeda.
            cur.execute("SELECT peran FROM pengguna WHERE username=%s", (username_pemanggil,))
            peran = (cur.fetchone() or {}).get("peran")
            params = []
            kepemilikan = ""
            # Batasi visibilitas: non-Super-Admin hanya melihat kontak yang
            # ditugaskan kepadanya (cegah IDOR daftar korban & isi pesan).
            if peran != "Super Admin":
                kepemilikan = " WHERE k.petugas_username=%s"
                params.append(username_pemanggil)
            cur.execute(f"""
                SELECT c.nomor_wa,
                       COALESCE(k.mode, 'bot') AS mode,
                       COUNT(CASE WHEN c.pengirim = 'user' THEN 1 END) AS belumDibaca,
                       MAX(c.created_at) AS waktu,
                       (SELECT x.pesan FROM chat_logs x
                         WHERE x.nomor_wa = c.nomor_wa
                         ORDER BY x.created_at DESC, x.id DESC LIMIT 1) AS pesanTerakhir
                FROM chat_logs c
                LEFT JOIN kontak k
                  ON k.nomor_wa COLLATE utf8mb4_general_ci = c.nomor_wa COLLATE utf8mb4_general_ci
                {kepemilikan}
                GROUP BY c.nomor_wa, k.mode
                ORDER BY waktu DESC
            """, params)
            rows = cur.fetchall()
            result = []
            for r in rows:
                result.append({
                    "id": r["nomor_wa"],
                    "nama": r["nomor_wa"],
                    "noWa": r["nomor_wa"],
                    "online": r["mode"] == "petugas",
                    "belumDibaca": int(r["belumDibaca"] or 0),
                    "pesanTerakhir": str(r["pesanTerakhir"] or ""),
                    "waktu": r["waktu"].isoformat() if r["waktu"] else None,
                })
            return result
    except Exception as e:
        print(f"[CHAT ERROR] {e}")
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        conn.close()


@app.get("/chat/kontak/{nomor_wa}/pesan")
@app.get("/api/chat/kontak/{nomor_wa}/pesan")
def get_pesan_kontak(request: Request, nomor_wa: str):
    username = validate_token(request)
    _pastikan_berhak_akses_chat(username, nomor_wa)
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM chat_logs WHERE nomor_wa=%s ORDER BY created_at ASC", (nomor_wa,))
            rows = cur.fetchall()
            return [
                {
                    "id": str(r["id"]),
                    "pengirim": r["pengirim"],
                    "teks": r["pesan"],
                    "waktu": r["created_at"].isoformat() if r["created_at"] else None,
                    "statusKirim": "diterima" if r["pengirim"] == "user" else "terkirim",
                }
                for r in rows
            ]
    finally:
        conn.close()


@app.post("/chat/kontak/{nomor_wa}/dibaca")
@app.post("/api/chat/kontak/{nomor_wa}/dibaca")
def mark_read(request: Request, nomor_wa: str):
    validate_token(request)
    return {"status": "ok"}


# --- Autentikasi ---
@app.post("/auth/login")
def login(request: Request, req: AuthLogin):
    # Batasi percobaan per IP (password spraying lintas username), di samping
    # lockout per akun yang sudah ada.
    cek_rate("login:" + _ip_pemanggil(request), batas=20, jendela_detik=900)
    # Rate limit berbasis database: lintas instance Vercel aman.
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT id, username, password_hash, status, peran, failed_attempts, lockout_until FROM pengguna WHERE username=%s OR email=%s", (req.username, req.username))
            user = cur.fetchone()

            if not user:
                # Username tidak ada: tetap berikan jeda untuk mencegah enumerasi
                time.sleep(1) 
                raise HTTPException(status_code=401, detail="Username atau password salah")

            # Cek Lockout
            if user['lockout_until'] and datetime.datetime.now() < user['lockout_until']:
                raise HTTPException(status_code=429, detail="Akun terkunci, coba lagi nanti.")

            # Validasi Password
            if not bcrypt.checkpw(req.password.encode('utf-8'), user['password_hash'].encode('utf-8')):
                new_attempts = user['failed_attempts'] + 1
                lockout = None
                if new_attempts >= 5:
                    lockout = datetime.datetime.now() + datetime.timedelta(minutes=10)
                
                cur.execute("UPDATE pengguna SET failed_attempts=%s, lockout_until=%s WHERE id=%s", (new_attempts, lockout, user['id']))
                conn.commit()
                raise HTTPException(status_code=401, detail="Username atau password salah")

            # Login Sukses: Reset
            cur.execute("UPDATE pengguna SET terakhir_login=NOW(), failed_attempts=0, lockout_until=NULL WHERE id=%s", (user['id'],))
            conn.commit()

            if user['status'] != 'Aktif':
                raise HTTPException(status_code=403, detail=f"Akun berstatus {user['status']}, hubungi Super Admin")

            payload = {"sub": user['username'], "peran": user['peran'], "exp": datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=JWT_EXPIRE_HOURS)}
            token = jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)
            
            # Ambil data lengkap untuk respons
            cur.execute("SELECT nama, email, peran FROM pengguna WHERE id=%s", (user['id'],))
            full_user = cur.fetchone()
            
            return {"token": token, "pengguna": {"username": user['username'], "nama": full_user['nama'], "email": full_user['email'], "peran": full_user['peran']}}
    finally:
        conn.close()


_RL_TABEL_SIAP = False


def _pastikan_tabel_rate_limit(cur):
    """Tabel pembatas lintas instance Vercel (memori proses tidak dipakai bersama)."""
    global _RL_TABEL_SIAP
    if _RL_TABEL_SIAP:
        return
    cur.execute(
        "CREATE TABLE IF NOT EXISTS rate_limit ("
        "kunci VARCHAR(160) NOT NULL PRIMARY KEY,"
        "jumlah INT NOT NULL DEFAULT 0,"
        "reset_at DATETIME NOT NULL"
        ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
    )
    _RL_TABEL_SIAP = True


def cek_rate(kunci: str, batas: int, jendela_detik: int) -> None:
    """Naikkan penghitung; lempar 429 bila melewati batas dalam jendela waktu."""
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            _pastikan_tabel_rate_limit(cur)
            cur.execute("SELECT jumlah, reset_at FROM rate_limit WHERE kunci=%s", (kunci,))
            baris = cur.fetchone()
            sekarang = datetime.datetime.now()
            if not baris or baris["reset_at"] < sekarang:
                cur.execute(
                    "INSERT INTO rate_limit (kunci, jumlah, reset_at) VALUES (%s, 1, %s) "
                    "ON DUPLICATE KEY UPDATE jumlah=1, reset_at=VALUES(reset_at)",
                    (kunci, sekarang + datetime.timedelta(seconds=jendela_detik)),
                )
            elif baris["jumlah"] >= batas:
                raise HTTPException(status_code=429, detail="Terlalu banyak permintaan. Coba lagi nanti.")
            else:
                cur.execute("UPDATE rate_limit SET jumlah=jumlah+1 WHERE kunci=%s", (kunci,))
            conn.commit()
    finally:
        conn.close()


def _ip_pemanggil(request: Request) -> str:
    # x-vercel-forwarded-for diisi platform; X-Forwarded-For bisa dipalsukan klien,
    # jadi ambil entri paling kanan (ditambahkan proxy terdekat).
    vercel = request.headers.get("x-vercel-forwarded-for", "").strip()
    if vercel:
        return vercel.split(",")[-1].strip()
    maju = request.headers.get("x-forwarded-for", "")
    if maju:
        return maju.split(",")[-1].strip()
    return request.client.host if request.client else "unknown"


@app.post("/auth/daftar")
def daftar(request: Request, req: AuthDaftar):
    # Tanpa ini satu skrip bisa membuat akun tanpa batas (uji: 8/8 lolos).
    # Batas global jadi jaring pengaman kalau IP dipalsukan lewat header.
    cek_rate("daftar:global", batas=40, jendela_detik=3600)
    cek_rate("daftar:" + _ip_pemanggil(request), batas=5, jendela_detik=3600)

    # Kebijakan sandi: panjang minimum + campuran huruf & angka.
    if len(req.password) < 10 or not re.search(r"[A-Za-z]", req.password) or not re.search(r"\d", req.password):
        raise HTTPException(status_code=400, detail="Password minimal 10 karakter dan harus mengandung huruf dan angka")

    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("INSERT INTO pengguna (username, nama, email, password_hash, peran, status) VALUES (%s, %s, %s, %s, 'Petugas', 'Menunggu')",
                        (req.username, req.nama, req.email, bcrypt.hashpw(req.password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')))
            conn.commit()
            return {"pesan": "Pendaftaran berhasil, menunggu persetujuan Super Admin."}
    except Exception:
        raise HTTPException(status_code=400, detail="Username atau email sudah terdaftar")
    finally:
        conn.close()


# --- Endpoint Dasbor (wajib login) ---
@app.get("/api/dashboard")
def dashboard(request: Request):
    """Ringkasan dasbor: 2 query ringan, bukan mengunduh seluruh tabel."""
    validate_token(request)
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT COUNT(*) AS total,
                       COALESCE(SUM(status_penanganan = 'Diproses'), 0) AS diproses,
                       COALESCE(SUM(status_penanganan = 'Selesai'), 0) AS selesai,
                       COALESCE(SUM(tingkat_urgensi = 'DARURAT'), 0) AS darurat
                FROM pengaduan
                """
            )
            kpi = cur.fetchone() or {}

            cur.execute(
                """
                SELECT id, nomor_wa, nama_pelapor, kategori_kasus,
                       tingkat_urgensi, status_penanganan, created_at
                FROM pengaduan
                ORDER BY created_at DESC, id DESC
                LIMIT 5
                """
            )
            baris = cur.fetchall()

        def iso(dt):
            return dt.isoformat() if dt else None

        laporan_terbaru = [
            {
                "id": r["id"],
                "judul": r["kategori_kasus"] or "Pengaduan baru",
                "pelapor": r["nama_pelapor"] or r["nomor_wa"] or "-",
                "tanggal": iso(r["created_at"]),
                "status": r["status_penanganan"],
                "tingkatUrgensi": r["tingkat_urgensi"],
            }
            for r in baris
        ]

        # Notifikasi penting: laporan darurat yang masih diproses
        notifikasi = [
            {
                "id": f"darurat-{r['id']}",
                "tipe": "darurat",
                "teks": f"Laporan darurat dari {r['nama_pelapor'] or r['nomor_wa'] or 'pelapor'} perlu penanganan segera.",
                "waktu": iso(r["created_at"]),
                "tautan": f"/pengaduan/{r['id']}",
            }
            for r in baris
            if r["tingkat_urgensi"] == "DARURAT" and r["status_penanganan"] == "Diproses"
        ]

        return {
            "kpi": {
                "total": int(kpi.get("total") or 0),
                "diproses": int(kpi.get("diproses") or 0),
                "selesai": int(kpi.get("selesai") or 0),
                "darurat": int(kpi.get("darurat") or 0),
            },
            "laporanTerbaru": laporan_terbaru,
            "notifikasi": notifikasi,
        }
    finally:
        conn.close()


@app.get("/api/pengaduan")
def list_pengaduan(request: Request, status: Optional[str] = None, kategori: Optional[str] = None):
    username_pemanggil = validate_token(request)
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            # Batasi visibilitas: Super Admin bebas; petugas/admin hanya melihat
            # pengaduan yang ditugaskan kepadanya (cegah IDOR data korban).
            cur.execute("SELECT peran FROM pengguna WHERE username=%s", (username_pemanggil,))
            peran = (cur.fetchone() or {}).get("peran")
            sql = "SELECT * FROM pengaduan WHERE 1=1"
            params = []
            if peran != "Super Admin":
                sql += " AND (petugas_username=%s OR petugas_username IS NULL)"
                params.append(username_pemanggil)
            if status:
                sql += " AND status_penanganan=%s"
                params.append(status)
            if kategori:
                sql += " AND kategori_kasus=%s"
                params.append(kategori)
            sql += " ORDER BY created_at DESC"
            cur.execute(sql, params)
            rows = cur.fetchall()
            result = []
            for r in rows:
                result.append({
                    "id": r["id"],
                    "noWa": r["nomor_wa"],
                    "namaPelapor": r["nama_pelapor"],
                    "tipePesan": r["tipe_pesan"],
                    "kategoriKasus": r["kategori_kasus"],
                    "detailKekerasan": r["detail_kekerasan"],
                    "pelaku": r["pelaku"],
                    "waktuKejadian": r["waktu_kejadian"],
                    "lokasiKejadian": r["lokasi_kejadian"],
                    "tingkatUrgensi": r["tingkat_urgensi"],
                    "statusValidasi": r["status_validasi"],
                    "statusPenanganan": r["status_penanganan"],
                    "createdAt": r["created_at"].isoformat() if r["created_at"] else None,
                    "updatedAt": r["updated_at"].isoformat() if r["updated_at"] else None,
                })
            return {"data": result}
    finally:
        conn.close()


@app.get("/api/pengaduan/{id}")
def detail_pengaduan(request: Request, id: int):
    username_pemanggil = validate_token(request)
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT peran FROM pengguna WHERE username=%s", (username_pemanggil,))
            peran = (cur.fetchone() or {}).get("peran")
            cur.execute("SELECT * FROM pengaduan WHERE id=%s", (id,))
            pengaduan = cur.fetchone()
            if not pengaduan:
                raise HTTPException(status_code=404, detail="Pengaduan tidak ditemukan")
            # Cegah IDOR: non-Super-Admin hanya boleh melihat pengaduan yang
            # ditugaskan kepadanya atau yang belum ditugaskan (untuk triase).
            if peran != "Super Admin":
                pemilik = pengaduan.get("petugas_username")
                if pemilik and pemilik != username_pemanggil:
                    raise HTTPException(status_code=403, detail="Pengaduan ditangani petugas lain")
            cur.execute("SELECT * FROM riwayat_status WHERE id_pengaduan=%s ORDER BY waktu DESC", (id,))
            riwayat = cur.fetchall()
            return {
                "pengaduan": {
                    "id": pengaduan["id"],
                    "noWa": pengaduan["nomor_wa"],
                    "namaPelapor": pengaduan["nama_pelapor"],
                    "tipePesan": pengaduan["tipe_pesan"],
                    "kategoriKasus": pengaduan["kategori_kasus"],
                    "detailKekerasan": pengaduan["detail_kekerasan"],
                    "pelaku": pengaduan["pelaku"],
                    "waktuKejadian": pengaduan["waktu_kejadian"],
                    "lokasiKejadian": pengaduan["lokasi_kejadian"],
                    "tingkatUrgensi": pengaduan["tingkat_urgensi"],
                    "statusValidasi": pengaduan["status_validasi"],
                    "statusPenanganan": pengaduan["status_penanganan"],
                    "createdAt": pengaduan["created_at"].isoformat() if pengaduan["created_at"] else None,
                },
                "riwayatStatus": [
                    {
                        "id": r["id"],
                        "idPengaduan": r["id_pengaduan"],
                        "status": r["status"],
                        "catatan": r["catatan"],
                        "petugas": r["petugas"],
                        "waktu": r["waktu"].isoformat() if r["waktu"] else None,
                    }
                    for r in riwayat
                ],
            }
    finally:
        conn.close()


@app.post("/api/pengaduan/{id}/status")
def update_status_pengaduan(request: Request, id: int, body: UpdateStatus):
    username_pemanggil = validate_token(request)
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            # Cegah IDOR + integritas audit: hanya Super Admin atau petugas
            # pemilik pengaduan yang boleh mengubah status. Nama petugas pada
            # riwayat diambil dari token, bukan dari input (anti pemalsuan).
            cur.execute("SELECT peran FROM pengguna WHERE username=%s", (username_pemanggil,))
            peran = (cur.fetchone() or {}).get("peran")
            cur.execute("SELECT petugas_username FROM pengaduan WHERE id=%s", (id,))
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Pengaduan tidak ditemukan")
            if peran != "Super Admin":
                pemilik = row.get("petugas_username")
                if pemilik and pemilik != username_pemanggil:
                    raise HTTPException(status_code=403, detail="Pengaduan ditangani petugas lain")
            cur.execute("UPDATE pengaduan SET status_penanganan=%s, updated_at=NOW(), petugas_username=COALESCE(petugas_username, %s) WHERE id=%s",
                        (body.status, username_pemanggil, id))
            cur.execute("INSERT INTO riwayat_status (id_pengaduan, status, catatan, petugas) VALUES (%s, %s, %s, %s)",
                        (id, body.status, body.catatan, username_pemanggil))
            conn.commit()

            # Pemberitahuan WhatsApp ke pelapor (hanya jika NOTIF_STATUS_WA=true)
            notifikasi = False
            if NOTIF_STATUS_WA and (body.status or "").strip().lower() in NOTIF_STATUS_DAFTAR:
                try:
                    cur.execute("SELECT nomor_wa, created_at FROM pengaduan WHERE id=%s", (id,))
                    p = cur.fetchone()
                    if p and p["nomor_wa"]:
                        teks = teks_notifikasi_status(kode_pengaduan(id, p["created_at"]), body.status)
                        notifikasi = kirim_fonnte(p["nomor_wa"], teks)
                        if notifikasi:
                            log_chat(p["nomor_wa"], "bot", teks)
                except Exception as e:
                    print(f"[NOTIF STATUS ERROR] {e}")

            return {"status": "ok", "pesan": "Status berhasil diupdate", "notifikasiWa": notifikasi}
    finally:
        conn.close()


@app.get("/api/chat_logs/{nomor_wa}")
def get_chat_logs(request: Request, nomor_wa: str):
    wajib_super_admin(request)
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM chat_logs WHERE nomor_wa=%s ORDER BY created_at ASC", (nomor_wa,))
            rows = cur.fetchall()
            return {
                "data": [
                    {
                        "id": r["id"],
                        "nomorWa": r["nomor_wa"],
                        "pengirim": r["pengirim"],
                        "pesan": r["pesan"],
                        "responseTimeMs": r["response_time_ms"],
                        "createdAt": r["created_at"].isoformat() if r["created_at"] else None,
                    }
                    for r in rows
                ]
            }
    finally:
        conn.close()


@app.get("/api/laporan")
def laporan(request: Request, tgl_mulai: Optional[str] = None, tgl_selesai: Optional[str] = None):
    validate_token(request)
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            where_clause = "WHERE 1=1"
            params = []
            if tgl_mulai:
                where_clause += " AND DATE(created_at) >= %s"
                params.append(tgl_mulai)
            if tgl_selesai:
                where_clause += " AND DATE(created_at) <= %s"
                params.append(tgl_selesai)

            cur.execute(f"SELECT kategori_kasus, COUNT(*) as jumlah FROM pengaduan {where_clause} GROUP BY kategori_kasus", params)
            rows_k = cur.fetchall()
            kategori = [{"nama": r["kategori_kasus"] or "Lainnya", "jumlah": r["jumlah"]} for r in rows_k]

            cur.execute(f"SELECT DATE_FORMAT(created_at, '%%d %%b') as label, COUNT(*) as jumlah FROM pengaduan {where_clause} GROUP BY label ORDER BY MIN(created_at) ASC", params)
            rows_p = cur.fetchall()
            per_periode = [{"label": r["label"], "jumlah": r["jumlah"]} for r in rows_p]

            cur.execute(f"SELECT status_penanganan, COUNT(*) as jumlah FROM pengaduan {where_clause} GROUP BY status_penanganan", params)
            rows_s = cur.fetchall()
            status_map = {r["status_penanganan"]: r["jumlah"] for r in rows_s}

            cur.execute(f"SELECT COUNT(*) as jumlah FROM pengaduan {where_clause} AND tingkat_urgensi='DARURAT'", params)
            darurat_count = cur.fetchone()["jumlah"]

            return {
                "total": sum(k["jumlah"] for k in kategori),
                "kategori": kategori,
                "perPeriode": per_periode,
                "status": {
                    "selesai": status_map.get("Selesai", 0),
                    "diproses": status_map.get("Diproses", 0),
                    "darurat": darurat_count,
                    "ditolak": status_map.get("Ditolak", 0)
                },
                "judulGrafik": f"Periode {tgl_mulai or 'Awal'} s.d {tgl_selesai or 'Sekarang'}" if (tgl_mulai or tgl_selesai) else "Pengaduan Keseluruhan"
            }
    finally:
        conn.close()


@app.get("/api/pengguna")
def list_pengguna(request: Request):
    username_pemanggil = validate_token(request)
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT peran FROM pengguna WHERE username=%s", (username_pemanggil,))
            row_peran = cur.fetchone()
            if not row_peran or row_peran["peran"] != "Super Admin":
                raise HTTPException(status_code=403, detail="Hanya Super Admin yang boleh melihat daftar pengguna")

            cur.execute("SELECT id, username, nama, email, peran, status, terakhir_login, created_at FROM pengguna ORDER BY created_at DESC")
            rows = cur.fetchall()
            return {
                "data": [
                    {
                        "id": r["id"],
                        "username": r["username"],
                        "nama": r["nama"],
                        "email": r["email"],
                        "peran": r["peran"],
                        "status": r["status"],
                        "terakhirLogin": r["terakhir_login"].isoformat() if r["terakhir_login"] else None,
                        "createdAt": r["created_at"].isoformat() if r["created_at"] else None,
                    }
                    for r in rows
                ]
            }
    finally:
        conn.close()


@app.post("/api/pengguna")
def tambah_pengguna_api(request: Request, body: dict):
    wajib_super_admin(request)
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            nama = body.get("nama", "").strip()
            email = body.get("email", "").strip()
            peran = body.get("peran", "Petugas").strip()
            password = body.get("password", "password123").strip()
            username = body.get("username", "").strip() or email.split("@")[0].replace(".", "_")
            password_hash = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

            cur.execute("SELECT id FROM pengguna WHERE email=%s OR username=%s", (email, username))
            if cur.fetchone():
                raise HTTPException(status_code=400, detail="Email atau username sudah digunakan")

            cur.execute("""
                INSERT INTO pengguna (username, nama, email, password_hash, peran, status)
                VALUES (%s, %s, %s, %s, %s, 'Aktif')
            """, (username, nama, email, password_hash, peran))
            conn.commit()
            id_baru = cur.lastrowid

            return {
                "id": id_baru,
                "username": username,
                "nama": nama,
                "email": email,
                "peran": peran,
                "status": "Aktif",
                "terakhirLogin": None,
                "createdAt": datetime.datetime.now().isoformat()
            }
    finally:
        conn.close()


@app.put("/api/pengguna/{id}")
def ubah_pengguna_api(request: Request, id: int, body: dict):
    wajib_super_admin(request)
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            nama = body.get("nama", "").strip()
            email = body.get("email", "").strip()
            peran = body.get("peran", "Petugas").strip()

            cur.execute("UPDATE pengguna SET nama=%s, email=%s, peran=%s WHERE id=%s", (nama, email, peran, id))
            conn.commit()

            cur.execute("SELECT id, username, nama, email, peran, status, terakhir_login, created_at FROM pengguna WHERE id=%s", (id,))
            user = cur.fetchone()
            if not user:
                raise HTTPException(status_code=404, detail="Pengguna tidak ditemukan")
            return {
                "id": user["id"],
                "username": user["username"],
                "nama": user["nama"],
                "email": user["email"],
                "peran": user["peran"],
                "status": user["status"],
                "terakhirLogin": user["terakhir_login"].isoformat() if user["terakhir_login"] else None,
                "createdAt": user["created_at"].isoformat() if user["created_at"] else None,
            }
    finally:
        conn.close()


@app.delete("/api/pengguna/{id}")
def hapus_pengguna_api(request: Request, id: int):
    wajib_super_admin(request)
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM pengguna WHERE id=%s", (id,))
            conn.commit()
            return {"status": "ok", "pesan": "Pengguna berhasil dihapus"}
    finally:
        conn.close()


@app.patch("/api/pengguna/{id}/status")
def ubah_status_pengguna(request: Request, id: int, body: dict):
    wajib_super_admin(request)
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            status = body.get("status", "")
            if status not in ("Aktif", "Nonaktif"):
                raise HTTPException(status_code=400, detail="Status harus 'Aktif' atau 'Nonaktif'")
            cur.execute("UPDATE pengguna SET status=%s WHERE id=%s", (status, id))
            conn.commit()
            cur.execute("SELECT id, username, nama, email, peran, status, terakhir_login, created_at FROM pengguna WHERE id=%s", (id,))
            user = cur.fetchone()
            if not user:
                raise HTTPException(status_code=404, detail="Pengguna tidak ditemukan")
            return {
                "id": user["id"],
                "username": user["username"],
                "nama": user["nama"],
                "email": user["email"],
                "peran": user["peran"],
                "status": user["status"],
                "terakhirLogin": user["terakhir_login"].isoformat() if user["terakhir_login"] else None,
                "createdAt": user["created_at"].isoformat() if user["created_at"] else None,
            }
    finally:
        conn.close()


@app.post("/api/pengguna/{id}/reset-password")
def reset_password(request: Request, id: int, body: dict):
    wajib_super_admin(request)
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            password = body.get("password", "").strip()
            if len(password) < 6:
                raise HTTPException(status_code=400, detail="Password minimal 6 karakter")
            password_hash = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
            cur.execute("UPDATE pengguna SET password_hash=%s WHERE id=%s", (password_hash, id))
            conn.commit()
            return {"status": "ok", "pesan": "Password berhasil direset"}
    finally:
        conn.close()


# --- QR WhatsApp realtime (proxy Fonnte) ---
def _normalisasi_qr(q):
    """Fonnte kadang mengembalikan base64 polos; tambahkan prefix agar bisa jadi src gambar."""
    if isinstance(q, str) and q and not q.startswith("data:") and not q.startswith("http") and len(q) > 200:
        return "data:image/png;base64," + q
    return q


@app.get("/qr-status")
@app.get("/api/qr-status")
def qr_status(request: Request, refresh: int = 0):
    """Proxy QR Fonnte untuk dasbor.
    QR disimpan di cache selama QR_TTL_DETIK agar polling frontend (tiap 3 detik)
    tidak meminta QR baru ke Fonnte terus-menerus. Tambahkan ?refresh=1 untuk
    memaksa QR baru (tetap ada jeda minimal 5 detik).
    Return {status, wa_status, qr, qr_link}."""
    # QR = kunci pairing WhatsApp. Wajib Super Admin: akun petugas yang bocor
    # tidak boleh bisa memindai QR dan membajak nomor WA dinas.
    wajib_super_admin(request)
    token = os.getenv("FONNTE_TOKEN", "")
    if not token:
        return {"status": "error", "wa_status": "offline", "qr": None, "qr_link": None,
                "message": "FONNTE_TOKEN belum diisi di environment server.", "debug": None}

    headers = {"Authorization": token}

    # 1. Cek status device lebih dulu (tidak membuat QR baru)
    try:
        r = requests.post("https://api.fonnte.com/device", headers=headers, timeout=8)
        if r.status_code == 200 and _device_terhubung(r.json()):
            _qr_cache["qr"] = None
            _qr_cache["waktu"] = 0.0
            return {"status": "connected", "wa_status": "online", "qr": None, "qr_link": None}
    except Exception as e:
        print(f"[QR] cek device gagal: {e}")

    # 2. Pakai ulang QR di cache selama masih segar
    sekarang = time.time()
    umur = sekarang - _qr_cache["waktu"]
    if _qr_cache["qr"] and (umur < 5 or (umur < QR_TTL_DETIK and not refresh)):
        return {"status": "scan", "wa_status": "offline",
                "qr": _qr_cache["qr"], "qr_link": _qr_cache["qr"], "umur_detik": int(umur)}

    # 3. Minta QR baru ke Fonnte
    alasan = None
    try:
        r2 = requests.post("https://api.fonnte.com/qr", headers=headers, timeout=8)
        if r2.status_code == 200:
            j2 = r2.json()
            reason = str(j2.get("reason", "") or "")
            if "already connect" in reason.lower():
                _qr_cache["qr"] = None
                _qr_cache["waktu"] = 0.0
                return {"status": "connected", "wa_status": "online", "qr": None, "qr_link": None}
            q = j2.get("url") or j2.get("qr") or j2.get("qr_link") or j2.get("qrcode") or j2.get("base64")
            q = _normalisasi_qr(q)
            if q:
                _qr_cache["qr"] = q
                _qr_cache["waktu"] = time.time()
                return {"status": "scan", "wa_status": "offline",
                        "qr": q, "qr_link": q, "umur_detik": 0}
            alasan = reason or "Fonnte tidak mengembalikan QR"
        else:
            alasan = f"HTTP {r2.status_code} dari Fonnte"
    except Exception as e:
        alasan = str(e)[:200]
        print(f"[QR ERROR]: {e}")

    return {"status": "error", "wa_status": "offline", "qr": None, "qr_link": None,
            "message": "Fonnte tidak mengembalikan QR. Cek device di Fonnte, putuskan lalu hubungkan ulang.",
            "debug": alasan}