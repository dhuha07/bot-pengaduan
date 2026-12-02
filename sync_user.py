import os, pymysql
from dotenv import load_dotenv
load_dotenv()

# Koneksi lokal dan Aiven
local = pymysql.connect(host='localhost', user='root', password='', database='db_pengaduan', cursorclass=pymysql.cursors.DictCursor)
aiven = pymysql.connect(host=os.getenv('DB_HOST'), port=int(os.getenv('DB_PORT')), user=os.getenv('DB_USER'), password=os.getenv('DB_PASSWORD'), database=os.getenv('DB_NAME'), ssl={'ca': os.getenv('DB_SSL_CA')}, cursorclass=pymysql.cursors.DictCursor)

l_cur = local.cursor()
a_cur = aiven.cursor()

l_cur.execute("SELECT * FROM pengguna")
users = l_cur.fetchall()
for u in users:
    a_cur.execute("INSERT IGNORE INTO pengguna (id, username, nama, email, password_hash, peran, status, terakhir_login, created_at) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
                  (u['id'], u['username'], u['nama'], u['email'], u['password_hash'], u['peran'], u['status'], u['terakhir_login'], u['created_at']))
aiven.commit()
print("Data pengguna disinkron ke Aiven")
local.close(); aiven.close()
