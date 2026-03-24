#!/usr/bin/env python3
from pwn import remote

HOST = "candy-mountain.picoctf.net"
PORT = 59869
KEY = b"S3Cr3t"


def xor_decrypt(hex_str: str, key: bytes) -> bytes:
    data = bytes.fromhex(hex_str)
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def main() -> None:
    io = remote(HOST, PORT)

    # Expected banner: "Here your encrypted flag:" then hex on next line
    io.recvuntil(b":\n")
    hex_line = io.recvline().strip().decode()
    print(f"Received hex: {hex_line}")
    flag = xor_decrypt(hex_line, KEY)
    print(flag.decode(errors="replace"))

    io.close()


if __name__ == "__main__":
    main()
