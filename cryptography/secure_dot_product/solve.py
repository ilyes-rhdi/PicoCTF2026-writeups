#!/usr/bin/env python3
import ast
from typing import List, Tuple

from pwn import remote
from Cryptodome.Cipher import AES
from Cryptodome.Util.Padding import unpad

HOST = "lonely-island.picoctf.net"
PORT = 50944
KEY_SIZE = 32
SALT_SIZE = 256

K = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
]
MASK = (1 << 64) - 1


def rotr(x: int, n: int) -> int:
    return ((x >> n) | (x << (64 - n))) & MASK


def sha512_compress(state: List[int], block: bytes) -> List[int]:
    w = [0] * 80
    for i in range(16):
        w[i] = int.from_bytes(block[i * 8:(i + 1) * 8], "big")
    for i in range(16, 80):
        s0 = rotr(w[i - 15], 1) ^ rotr(w[i - 15], 8) ^ (w[i - 15] >> 7)
        s1 = rotr(w[i - 2], 19) ^ rotr(w[i - 2], 61) ^ (w[i - 2] >> 6)
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & MASK

    a, b, c, d, e, f, g, h = state
    for i in range(80):
        s1 = rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41)
        ch = (e & f) ^ ((~e) & g)
        temp1 = (h + s1 + ch + K[i] + w[i]) & MASK
        s0 = rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39)
        maj = (a & b) ^ (a & c) ^ (b & c)
        temp2 = (s0 + maj) & MASK

        h = g
        g = f
        f = e
        e = (d + temp1) & MASK
        d = c
        c = b
        b = a
        a = (temp1 + temp2) & MASK

    return [
        (state[0] + a) & MASK,
        (state[1] + b) & MASK,
        (state[2] + c) & MASK,
        (state[3] + d) & MASK,
        (state[4] + e) & MASK,
        (state[5] + f) & MASK,
        (state[6] + g) & MASK,
        (state[7] + h) & MASK,
    ]


def sha512_pad(msg_len: int) -> bytes:
    pad = b"\x80"
    pad += b"\x00" * ((112 - (msg_len + 1) % 128) % 128)
    pad += (msg_len * 8).to_bytes(16, "big")
    return pad


def sha512_extend(orig_digest_hex: str, orig_msg_len: int, append: bytes) -> Tuple[bytes, str]:
    digest = bytes.fromhex(orig_digest_hex)
    state = [int.from_bytes(digest[i * 8:(i + 1) * 8], "big") for i in range(8)]

    glue = sha512_pad(orig_msg_len)
    processed = orig_msg_len + len(glue)
    tail = append + sha512_pad(processed + len(append))

    for i in range(0, len(tail), 128):
        state = sha512_compress(state, tail[i:i + 128])

    new_digest = b"".join(x.to_bytes(8, "big") for x in state).hex()
    return glue, new_digest


def parse_like_server(s: str):
    sanitized = "".join(c if c in "0123456789,[]" else "" for c in s)
    try:
        parsed = ast.literal_eval(sanitized)
    except Exception:
        return None
    if isinstance(parsed, list):
        return parsed
    return None


def to_transport(decoded: str) -> str:
    out = []
    for ch in decoded:
        b = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif 32 <= b <= 126 and ch not in "\n\r\t":
            out.append(ch)
        else:
            out.append(f"\\x{b:02x}")
    return "".join(out)


def forge_query_payload(vec: List[int], digest_hex: str, append_ascii: bytes):
    msg = str(vec)[1:-1].encode("latin-1")
    glue, forged_hash = sha512_extend(digest_hex, SALT_SIZE + len(msg), append_ascii)
    forged_inner = msg + glue + append_ascii
    decoded = "[" + forged_inner.decode("latin-1") + "]"
    tx = to_transport(decoded)
    parsed = parse_like_server(decoded)
    if parsed is None:
        raise ValueError("Generated payload parsed invalid on local emulation")
    return tx, forged_hash, parsed


def recv_until_vector_prompt(io):
    io.recvuntil(b"Enter your vector: ")


def do_query(io, tx: str, forged_hash: str) -> int:
    io.sendline(tx.encode())
    io.recvuntil(b"Enter its salted hash: ")
    io.sendline(forged_hash.encode())
    line = io.recvline().decode(errors="ignore").strip()
    if "The computed dot product is:" not in line:
        raise RuntimeError(f"Unexpected response: {line}")
    val = int(line.split(":", 1)[1].strip())
    recv_until_vector_prompt(io)
    return val


def solve_prefix(equations: List[Tuple[List[int], int]], k: int) -> List[List[int]]:
    sols = []
    if k == 0:
        return [[]]

    if k == 1:
        for x0 in range(256):
            if all(coeffs[0] * x0 == rhs for coeffs, rhs in equations):
                sols.append([x0])
        return sols

    if k == 2:
        for x0 in range(256):
            ok = True
            x1 = None
            for coeffs, rhs in equations:
                a, b = coeffs
                rem = rhs - a * x0
                if b == 0:
                    if rem != 0:
                        ok = False
                        break
                    continue
                if rem % b != 0:
                    ok = False
                    break
                cand = rem // b
                if not (0 <= cand <= 255):
                    ok = False
                    break
                if x1 is None:
                    x1 = cand
                elif x1 != cand:
                    ok = False
                    break
            if ok:
                if x1 is None:
                    for y in range(256):
                        if all(coeffs[0] * x0 + coeffs[1] * y == rhs for coeffs, rhs in equations):
                            sols.append([x0, y])
                else:
                    sols.append([x0, x1])
        return sols

    if k == 3:
        for x0 in range(256):
            for x1 in range(256):
                x2 = None
                ok = True
                for coeffs, rhs in equations:
                    a, b, c = coeffs
                    rem = rhs - a * x0 - b * x1
                    if c == 0:
                        if rem != 0:
                            ok = False
                            break
                        continue
                    if rem % c != 0:
                        ok = False
                        break
                    cand = rem // c
                    if not (0 <= cand <= 255):
                        ok = False
                        break
                    if x2 is None:
                        x2 = cand
                    elif x2 != cand:
                        ok = False
                        break
                if not ok:
                    continue
                if x2 is None:
                    for z in range(256):
                        if all(coeffs[0] * x0 + coeffs[1] * x1 + coeffs[2] * z == rhs for coeffs, rhs in equations):
                            sols.append([x0, x1, z])
                else:
                    sols.append([x0, x1, x2])
        return sols

    return sols


def try_once() -> str:
    io = remote(HOST, PORT)

    io.recvuntil(b"IV: ")
    iv = bytes.fromhex(io.recvline().decode().strip())
    io.recvuntil(b"Ciphertext: ")
    ct = bytes.fromhex(io.recvline().decode().strip())

    io.recvuntil(b"Here are the vectors I trust won't leak my key:\n")
    trusted = []
    for _ in range(5):
        vec, h = ast.literal_eval(io.recvline().decode().strip())
        trusted.append((vec, h))

    recv_until_vector_prompt(io)

    prefix_lengths = []
    for vec, h in trusted:
        tx, fh, parsed = forge_query_payload(vec, h, b"")
        prefix_lengths.append(len(parsed))

    base_idx = min(range(5), key=lambda i: prefix_lengths[i])
    k = prefix_lengths[base_idx]
    print(f"[*] shortest forged prefix length k={k}")
    if k > 3:
        io.close()
        return ""

    base_vec, base_h = trusted[base_idx]
    tx0, fh0, parsed0 = forge_query_payload(base_vec, base_h, b"")
    base_dp = do_query(io, tx0, fh0)

    key = [None] * KEY_SIZE

    for j in range(1, KEY_SIZE - k + 1):
        append = b"," + b"0," * (j - 1) + b"1"
        tx, fh, parsed = forge_query_payload(base_vec, base_h, append)
        dp = do_query(io, tx, fh)
        idx = k + j - 1
        key[idx] = dp - base_dp

    equations = []
    for vec, h in trusted:
        tx, fh, parsed = forge_query_payload(vec, h, b"")
        dp = do_query(io, tx, fh)
        rhs = dp
        coeffs = [0] * k
        for i, c in enumerate(parsed[:KEY_SIZE]):
            if i < k:
                coeffs[i] = c
            else:
                rhs -= c * key[i]
        equations.append((coeffs, rhs))

    prefix_solutions = solve_prefix(equations, k)
    print(f"[*] prefix candidates: {len(prefix_solutions)}")

    for prefix in prefix_solutions:
        full_key = bytes(prefix + [x for x in key[k:]])
        try:
            pt = unpad(AES.new(full_key, AES.MODE_CBC, iv).decrypt(ct), 16)
        except Exception:
            continue
        if b"picoCTF{" in pt:
            flag = pt.decode(errors="ignore")
            print(f"[+] {flag}")
            io.close()
            return flag

    io.close()
    return ""


def main():
    for attempt in range(1, 40):
        print(f"[*] attempt {attempt}")
        try:
            flag = try_once()
            if flag:
                return
        except Exception as e:
            print(f"[!] failed: {e}")
    print("[-] no flag recovered")


if __name__ == "__main__":
    main()
