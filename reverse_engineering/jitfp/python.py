#!/usr/bin/env python3
import struct

BIN = "./ad7e550b"

FLAG_LEN = 33

# Known prefix
known = list("picoCTF{" + "A"*24 + "}")

def read_binary(path):
    with open(path, "rb") as f:
        return f.read()

def get_order(blob):
    # .data section offset = 0x3000, order array at start of .data
    offset = 0x3000  # adjust if needed
    return list(struct.unpack("<33I", blob[offset:offset+33*4]))

def get_chars(blob):
    # .text section offset = 0x1090
    text_offset = 0x1090
    chars = []
    for i in range(33):
        # naive approach: find 0x80 0x7d 0xfc xx pattern
        off = text_offset + i*32
        if off+4 >= len(blob):
            chars.append("?")
            continue
        b = blob[off:off+4]
        if b[0]==0x80 and b[1]==0x7d and b[2]==0xfc:
            chars.append(chr(b[3]))
        else:
            chars.append("?")
    return chars

def reconstruct_flag(order, chars):
    flag = ["?"]*33
    for i,pos in enumerate(order):
        flag[pos] = chars[i]
    return "".join(flag)

blob = read_binary(BIN)
order = get_order(blob)
chars = get_chars(blob)
flag = reconstruct_flag(order, chars)
print("[+] FLAG:", flag)