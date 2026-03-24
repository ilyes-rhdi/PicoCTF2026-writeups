from hashlib import sha256
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

ct = bytes.fromhex("24162f53d9b29255e635230b821cb8baca14461d54b2955401a049477e201fe9")
timestamp = 1770242606

def aes_ecb_decrypt(ct, key):
    cipher = Cipher(algorithms.AES(key), modes.ECB())
    decryptor = cipher.decryptor()
    return decryptor.update(ct) + decryptor.finalize()

def unpad_pkcs7(data):
    pad_len = data[-1]
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("bad padding")
    return data[:-pad_len]

key = sha256(str(timestamp).encode()).digest()[:16]
pt_padded = aes_ecb_decrypt(ct, key)
pt = unpad_pkcs7(pt_padded)

print(pt.decode())