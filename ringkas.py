import csv
import glob
import statistics as st
from collections import defaultdict

data = defaultdict(list)
files = glob.glob("hasil_*.csv")

if not files:
    print("Tidak ada file hasil_*.csv ditemukan.")
    exit()

for f in files:
    with open(f, encoding="utf-8-sig") as fh:
        for r in csv.DictReader(fh, delimiter=";"):
            if r.get("response_time_ms_server"):
                data[(r["Kondisi"], int(r["No"]), r["Skenario"])].append(float(r["response_time_ms_server"]))

for kd in sorted({k[0] for k in data}):
    print(f"\nKondisi: {kd}")
    rata = []
    for (k, no, nama), v in sorted(data.items(), key=lambda x: x[0][1]):
        if k != kd: continue
        m = st.mean(v) / 1000
        rata.append(m)
        print(f"{no:>2} {nama[:48]:48} n={len(v)}  rata-rata={m:.2f} detik")
    
    if rata:
        print("-" * 50)
        print("Rata-rata Total:", round(st.mean(rata), 2), "detik")
        print("Tercepat:", round(min(rata), 2), "detik | Terlama:", round(max(rata), 2), "detik")
