# -*- coding: utf-8 -*-
"""ChaCha20-Poly1305.ipynb

## Pengembangan Aplikasi Cryptography Sederhana dengan Algoritma ChaCha20-Poly1305

### Algoritma Chacha20-Poly1305

*   Merupakan cryptography simetris yang menggunakan key yang sama untuk enkripsi dan dekripsi
*   Merupakan algoritma stream chipper yang menggunakan key untuk menghasilkan stream chipper dan mengenkripsi data bit per bit menggunakan operasi XOR.
"""

import os # Untuk memerikasa, membuat, dan menghapus file serta untuk membuat nonce
import pandas as pd # Untuk membaca dan mengubah tabel dataset
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305 # Untuk implementasi algorima ChaCha20Poly1305
from cryptography.exceptions import InvalidTag # Untuk menghindari crash saat key salah sehingga saat testing menggunakan key kosong tidak error
from google.colab import files # Agar user bisa mengupload file
import glob # Untuk menemukan file berdasarkan pola tertentu

# Upload file yang ingin dienkripsi dari local
print("upload file yang ingin dienkripsi:")
uploaded = files.upload()

filename = list(uploaded.keys())[0]
print(f"[INFO] File '{filename}'")

# Untuk melihat isi folder saat ini
os.listdir()

# Untuk membaca dataset dan menampilkan 5 teratas
df = pd.read_csv("CA.csv", encoding='latin1')
df.head()

# Generate key
def generate_or_load_key():
    if os.path.exists("key.txt"): # Membaca key dari file key.txt yang sudah dibuat sebelumnya
        with open("key.txt", "rb") as f:
            key = f.read()
            print("[INFO] Key ditemukan dan dimuat dari key.txt")
    else: # Membuat baru jika belum ada (32 byte)
        key = ChaCha20Poly1305.generate_key()
        with open("key.txt", "wb") as f:
            f.write(key)
        print("[INFO] Key baru dibuat dan disimpan ke key.txt")
    return key

# Membuat nonce acak sepanjang 12 byte yang selalu unik dan baru untuk setiap sesi enkripsi
def generate_nonce():
    nonce = os.urandom(12)
    with open("nonce.nce", "wb") as f:
        f.write(nonce)
    print("[INFO] Nonce baru dibuat dan disimpan ke nonce.nce")
    return nonce

# Membaca file nonce yang sudah digenerte untuk digunakan saat dekripsi
def load_nonce():
    with open("nonce.nce", "rb") as f:
        nonce = f.read()
    return nonce

# Melakukan enkripsi pada suatu cell berupa teks atau angka
def encrypt_value(value, key, nonce):
    if pd.isna(value) or value == "": # Memastikan kolom tidak kosong
        raise ValueError("[ERROR] Kolom kosong tidak dapat dienkripsi.")
    aead = ChaCha20Poly1305(key) # Mmebuat objek Chacha20-Poly1305 dengan key
    # plaintext diubah ke bytes (utf-8)
    # Menggunakan nonce dan key duntuk menghasilkan chipertext
    ciphertext = aead.encrypt(nonce, str(value).encode("utf-8"), None)
    return ciphertext.hex() # Hasil berupa hex

# Mendekripsi cell
def decrypt_value(value, key, nonce):
    if pd.isna(value): # Pastikan cell tidak kosong
        return value # return tanpa didekripsi
    aead = ChaCha20Poly1305(key) # Membuat objek dengan key yang sama dengan saat enkripsi
    ciphertext = bytes.fromhex(str(value)) # Ubah lagi chipertext ke format hex
    # Nonce dan key harus sama dengan saat enrkopsi, jika tidak maka muncuk error InvalidTag
    # hasil dalam bytes
    plaintext = aead.decrypt(nonce, ciphertext, None)
    return plaintext.decode("utf-8") # Hasil dekripsi (bytes) diubah lagi ke bentuk utf-8 (plaintext)

# Mengenkripsi beberapa kolom dari file
def encrypt_csv(df, columns, file_path):
    key = generate_or_load_key() # Memanggil key dari key.txt yang sudah ada atau buat baru jika belum ada
    nonce = generate_nonce() # Memanggil nonce yang sudah digenerate atau buat baru jika belum ada

    # Menentukan file yang ingin dienkripsi
    output_path = f"encrypted_{os.path.basename(file_path)}"
    if os.path.exists(output_path): # Jika sudah ada file terenkripsi, baca sebagai input baru
        print(f"[INFO] File terenkripsi lama ditemukan: {output_path}. Akan digunakan sebagai input.")
        df = pd.read_csv(output_path, encoding='latin1')

    data = df.copy() #copy dataframe agar data asli tidak rusak

    for col in columns: #loop untuk enkripsi setiap kolom
        if col in data.columns: # Pastikan kolom ada di dataset
            print(f"[ENCRYPT] Kolom '{col}' sedang dienkripsi...")
            data[col] = data[col].apply(lambda v: encrypt_value(v, key, nonce))
        else: # Jika tidak ada maka tampilkan pesan peringatan
            print(f"[WARNING] Kolom '{col}' tidak ditemukan.")

    # Menyimpan hasil enkripsi ke file baru
    data.to_csv(output_path, index=False, encoding='utf-8')
    print(f"[SUCCESS] File terenkripsi disimpan sebagai: {output_path}")
    return output_path

# Mendekripsi kolom tertentu dari file terenkripsi
def decrypt_csv(file_path, columns):
  key = generate_or_load_key() # Membaca key yang harus sama dengan enkripsi
  nonce = load_nonce() # Membaca nonce yang harus sama dengan enkripsi
  # Membaca file terenkripsi
  data = pd.read_csv(file_path, encoding='latin1')

  for col in columns:
    if col in data.columns: # Dekripsikan kolom yang dipilih
      print(f"[DECRYPT] Kolom '{col}' sedang didekripsi...")
      # Memanggil decrypt_value() untuk setiap sel dalam kolom yang didekripsi
      data[col] = data[col].apply(lambda v: decrypt_value(v, key, nonce))
    else:
            print(f"[WARNING] Kolom '{col}' tidak ditemukan.")
            # Jika nama kolom salah atau tidak ada di CSV
  output_path = f"decrypted_{os.path.basename(file_path)}"

  # Menyimpan hasil dekripsi ke file baru
  data.to_csv(output_path, index=False)
  print(f"[SUCCESS] File dekripsi disimpan sebagai: {output_path}")
  return output_path

# untuk menghapus file key
!rm key.txt

# untuk menghapus file nonce
!rm nonce.nce

def main():
    while True:
        print("\n=== Enkripsi Data dengan ChaCha20-Poly1305 ===")
        print("1. Enkripsi file CSV")
        print("2. Dekripsi file CSV")
        print("3. Exit")

        choice = input("Pilih mode (1/2/3): ").strip()

        try:
            if choice == "1":
                path = input("Masukkan nama file CSV (contoh: dataset.csv): ").strip()
                columns = input("Masukkan kolom yang ingin dienkripsi (pisahkan dengan koma): ").split(",")
                columns = [c.strip() for c in columns]

                if not os.path.exists(path):
                    print(f"[ERROR] File {path} tidak ditemukan.")
                    continue

                df = pd.read_csv(path, encoding='latin1')
                encrypt_csv(df, columns, path)

            elif choice == "2":
                path = input("Masukkan nama file terenkripsi (contoh: encrypted_dataset.csv): ").strip()
                columns = input("Masukkan kolom yang ingin didekripsi (pisahkan dengan koma): ").split(",")
                columns = [c.strip() for c in columns]

                if not os.path.exists(path):
                    print(f"[ERROR] File {path} tidak ditemukan.")
                    continue

                decrypt_csv(path, columns)

            elif choice == "3":
                break

            else:
                print("[ERROR] Pilihan tidak valid. Coba lagi.")

        except ValueError as e:
            print(f"\n{e}")
            print("[INFO] Silakan pilih menu lagi.\n")

        except Exception as e:
            print(f"\n[ERROR] Terjadi kesalahan:Key Kosong atau key tidak sesuai {e}")
            print("[INFO] Kembali ke menu utama...\n")

# Pilih menu yang diinginkan
main()

# Untuk melihat direktori yang sedang terbuka
os.listdir()

# untuk menghapus semua file berdasarkan tipenya
for file in glob.glob("*.nce"):
    os.remove(file)
    print(f"[INFO] File {file} berhasil dihapus.")

# Untuk menghapus satu file yang dipilih
if os.path.exists("sales.csv"):
    os.remove("sales.csv")
    print("[INFO] File berhasil dihapus.")
else:
    print("[WARNING] File tidak ditemukan.")