#!/usr/bin/env python3
from pwn import *
import re

HOST = "candy-mountain.picoctf.net"
PORT = 49303

def djb2_64(data: bytes) -> int:
    h = 0x1505
    for c in data:
        h = (h * 33 + c) & 0xFFFFFFFFFFFFFFFF
    return h

io = remote(HOST, PORT)

io.recvuntil(b"Please set a password for your account:")
io.sendline(b"A")

io.recvuntil(b"How many bytes in length is your password?")
io.sendline(b"80")

io.recvuntil(b"Your successfully stored password:")
# Consume the blank line after the prompt, then read the numbers line.
line = io.recvline().strip()
while line == b"":
    line = io.recvline().strip()

nums = [int(x) for x in re.findall(rb"-?\d+", line)]
secret = bytes((x & 0xff) for x in nums[60:72])
h = djb2_64(secret)

print("secret =", secret)
print("hash =", h)

io.recvuntil(b"Enter your hash to access your account!")
io.sendline(str(h).encode())

result = io.recvall(timeout=2)
if result:
    print(result.decode(errors="replace").strip())
