"""Aturan layanan PPPA.

- Perempuan: dilayani semua usia.
- Laki-laki: dilayani sampai hari ulang tahun ke-17 (17 tahun 1 hari sudah tidak bisa).
"""
from datetime import date, datetime, timedelta, timezone
from typing import Optional

WIB = timezone(timedelta(hours=7))
BATAS_USIA_ANAK = 17

# True  = laki-laki dilayani sampai TEPAT hari ulang tahun ke-17
# False = laki-laki dilayani selama belum berusia 18 tahun (batas usia anak menurut UU Perlindungan Anak)
BATAS_TEPAT_17_TAHUN = True

PEREMPUAN = {"perempuan", "wanita", "p", "female"}
LAKI_LAKI = {"laki-laki", "laki laki", "pria", "l", "male"}


def hari_ini_wib() -> date:
    """Tanggal hari ini menurut WIB (server Vercel memakai UTC)."""
    return datetime.now(WIB).date()


def tambah_tahun(tgl: date, n: int) -> date:
    """Tambah tahun; lahir 29 Februari pada tahun bukan kabisat dihitung 1 Maret."""
    try:
        return tgl.replace(year=tgl.year + n)
    except ValueError:
        return date(tgl.year + n, 3, 1)


def hitung_usia(tgl_lahir: date, acuan: Optional[date] = None) -> int:
    """Usia penuh (tahun): bertambah tepat pada hari ulang tahun."""
    acuan = acuan or hari_ini_wib()
    usia = acuan.year - tgl_lahir.year
    if (acuan.month, acuan.day) < (tgl_lahir.month, tgl_lahir.day):
        usia -= 1
    return usia


def hari_terakhir_layanan_laki_laki(tgl_lahir: date) -> date:
    """Hari terakhir seorang laki-laki masih dapat dilayani."""
    if BATAS_TEPAT_17_TAHUN:
        return tambah_tahun(tgl_lahir, BATAS_USIA_ANAK)
    return tambah_tahun(tgl_lahir, BATAS_USIA_ANAK + 1) - timedelta(days=1)


def periksa_kelayakan(jenis_kelamin: str, tgl_lahir: date, acuan: Optional[date] = None) -> dict:
    """Kembalikan {"layak": bool, "usia": int, "alasan": str, "batas_layanan": str|None}.

    ValueError jika data tidak valid.
    """
    acuan = acuan or hari_ini_wib()
    if tgl_lahir > acuan:
        raise ValueError("Tanggal lahir tidak boleh di masa depan.")

    jk = (jenis_kelamin or "").strip().lower()
    usia = hitung_usia(tgl_lahir, acuan)

    if jk in PEREMPUAN:
        return {
            "layak": True,
            "usia": usia,
            "alasan": "Anak perempuan" if usia <= BATAS_USIA_ANAK else "Perempuan dewasa",
            "batas_layanan": None,
        }

    if jk in LAKI_LAKI:
        batas = hari_terakhir_layanan_laki_laki(tgl_lahir)
        if acuan <= batas:
            return {
                "layak": True,
                "usia": usia,
                "alasan": f"Anak laki-laki (dilayani sampai {batas.isoformat()})",
                "batas_layanan": batas.isoformat(),
            }
        return {
            "layak": False,
            "usia": usia,
            "alasan": f"Laki-laki berusia {usia} tahun lebih, melebihi batas layanan (sampai {batas.isoformat()})",
            "batas_layanan": batas.isoformat(),
        }

    raise ValueError("Jenis kelamin tidak dikenali.")


if __name__ == "__main__":
    # Tes cepat: jalankan "python kelayakan.py" di folder ini
    hari = date(2026, 10, 26)
    kasus = [
        ("Perempuan", date(1980, 5, 1), True),     # perempuan dewasa
        ("Perempuan", date(2015, 3, 3), True),     # anak perempuan
        ("Laki-laki", date(2010, 1, 1), True),     # 16 tahun
        ("Laki-laki", date(2009, 10, 27), True),   # 16 tahun 364 hari
        ("Laki-laki", date(2009, 10, 26), True),   # tepat 17 tahun hari ini (hari terakhir)
        ("Laki-laki", date(2009, 10, 25), False),  # 17 tahun 1 hari
        ("Laki-laki", date(2008, 10, 27), False),  # 17 tahun 364 hari
        ("Laki-laki", date(1990, 1, 1), False),    # laki-laki dewasa
    ]
    if BATAS_TEPAT_17_TAHUN:
        for jk, lahir, harapan in kasus:
            hasil = periksa_kelayakan(jk, lahir, hari)
            assert hasil["layak"] == harapan, (jk, lahir, hasil)
            print("OK", jk, lahir, hasil["layak"])
        print("Semua tes lulus.")
    else:
        print("Tes dilewati: BATAS_TEPAT_17_TAHUN bernilai False.")