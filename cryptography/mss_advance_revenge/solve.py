import re
import ast
import hashlib
import subprocess
import tempfile
import os
from decimal import Decimal, getcontext, ROUND_HALF_EVEN

getcontext().prec = 220

def long_to_bytes(n: int) -> bytes:
    if n == 0:
        return b"\x00"
    return n.to_bytes((n.bit_length() + 7) // 8, "big")

def center(x, p):
    return x - p if x > p // 2 else x

def parse_output(filename="output.txt"):
    data = open(filename, "r").read()
    p = int(re.search(r"p = (\d+)", data).group(1))
    pairs = ast.literal_eval(re.search(r"pairs = (\[.*\])\nenc_flag", data, re.S).group(1))
    enc_flag = ast.literal_eval(re.search(r"enc_flag = (\(.*\))", data, re.S).group(1))
    return p, pairs, enc_flag

def mat_inv_mod(M, p):
    n = len(M)
    A = [row[:] + [1 if i == j else 0 for j in range(n)] for i, row in enumerate(M)]

    for col in range(n):
        pivot = None
        for r in range(col, n):
            if A[r][col] % p != 0:
                pivot = r
                break
        if pivot is None:
            raise ValueError("Matrix not invertible mod p")

        A[col], A[pivot] = A[pivot], A[col]

        inv = pow(A[col][col], -1, p)
        A[col] = [(x * inv) % p for x in A[col]]

        for r in range(n):
            if r != col and A[r][col] % p != 0:
                factor = A[r][col] % p
                A[r] = [(A[r][c] - factor * A[col][c]) % p for c in range(2 * n)]

    return [row[n:] for row in A]

def dot(a, b):
    return sum(x * y for x, y in zip(a, b))

def nearest_decimal(x: Decimal) -> int:
    return int(x.to_integral_value(rounding=ROUND_HALF_EVEN))

def gram_schmidt(B):
    n = len(B)
    m = len(B[0])

    Bstar = [[Decimal(0)] * m for _ in range(n)]
    mu = [[Decimal(0)] * n for _ in range(n)]
    norms = [Decimal(0)] * n

    for i in range(n):
        v = [Decimal(x) for x in B[i]]
        for j in range(i):
            if norms[j] == 0:
                mu[i][j] = Decimal(0)
                continue
            num = sum(Decimal(B[i][k]) * Bstar[j][k] for k in range(m))
            mu[i][j] = num / norms[j]
            if mu[i][j] != 0:
                v = [v[k] - mu[i][j] * Bstar[j][k] for k in range(m)]
        Bstar[i] = v
        norms[i] = sum(vk * vk for vk in v)

    return Bstar, mu, norms

def lll_reduce(B, delta=Decimal("0.75")):
    B = [row[:] for row in B]
    n = len(B)
    m = len(B[0])

    Bstar, mu, norms = gram_schmidt(B)
    k = 1

    while k < n:
        for j in range(k - 1, -1, -1):
            q = nearest_decimal(mu[k][j])
            if q != 0:
                B[k] = [B[k][i] - q * B[j][i] for i in range(m)]
                Bstar, mu, norms = gram_schmidt(B)

        lhs = norms[k]
        rhs = (delta - mu[k][k - 1] * mu[k][k - 1]) * norms[k - 1]

        if lhs >= rhs:
            k += 1
        else:
            B[k], B[k - 1] = B[k - 1], B[k]
            Bstar, mu, norms = gram_schmidt(B)
            k = max(k - 1, 1)

    return B

def babai_closest_vector(B, target):
    Bred = lll_reduce(B)
    Bstar, _, norms = gram_schmidt(Bred)

    y = [Decimal(t) for t in target]
    coeffs = [0] * len(Bred)

    for i in range(len(Bred) - 1, -1, -1):
        if norms[i] == 0:
            coeffs[i] = 0
            continue
        c = sum(y[j] * Bstar[i][j] for j in range(len(y))) / norms[i]
        k = nearest_decimal(c)
        coeffs[i] = k
        y = [y[j] - Decimal(k) * Decimal(Bred[i][j]) for j in range(len(y))]

    vec = [0] * len(Bred[0])
    for i in range(len(Bred)):
        if coeffs[i] != 0:
            for j in range(len(vec)):
                vec[j] += coeffs[i] * Bred[i][j]
    return vec

def aes_decrypt_openssl(key_bytes, iv_hex, ct_hex):
    with tempfile.NamedTemporaryFile(delete=False) as f_in:
        f_in.write(bytes.fromhex(ct_hex))
        in_name = f_in.name

    out_name = in_name + ".out"

    try:
        subprocess.run(
            [
                "openssl", "enc", "-aes-256-cbc", "-d", "-nopad",
                "-K", key_bytes.hex(),
                "-iv", iv_hex,
                "-in", in_name,
                "-out", out_name,
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        pt = open(out_name, "rb").read()

        padlen = pt[-1]
        if 1 <= padlen <= 16 and pt.endswith(bytes([padlen]) * padlen):
            pt = pt[:-padlen]

        return pt
    finally:
        if os.path.exists(in_name):
            os.unlink(in_name)
        if os.path.exists(out_name):
            os.unlink(out_name)

def solve():
    p, pairs, enc_flag = parse_output("output.txt")

    n_eq = len(pairs)       # 20
    n_coeff = 30
    free_vars = n_coeff - n_eq
    deg = 29

    A = []
    y = []
    for x, yy in pairs:
        row = [pow(x, deg - j, p) for j in range(n_coeff)]
        A.append(row)
        y.append(yy)

    A1 = [row[:n_eq] for row in A]
    A2 = [row[n_eq:] for row in A]

    A1_inv = mat_inv_mod(A1, p)

    u0 = [sum(A1_inv[i][k] * y[k] for k in range(n_eq)) % p for i in range(n_eq)]
    u0 = [center(v, p) for v in u0]

    M = []
    for i in range(n_eq):
        row = []
        for j in range(free_vars):
            val = (-sum(A1_inv[i][k] * A2[k][j] for k in range(n_eq))) % p
            row.append(center(val, p))
        M.append(row)

    basis = []

    for i in range(n_eq):
        row = [0] * n_coeff
        row[i] = p
        basis.append(row)

    for j in range(free_vars):
        row = [M[i][j] for i in range(n_eq)] + [0] * free_vars
        row[n_eq + j] = 1
        basis.append(row)

    target = [-u0[i] for i in range(n_eq)] + [0] * free_vars
    closest = babai_closest_vector(basis, target)

    coeffs = [u0[i] + closest[i] for i in range(n_eq)] + [closest[n_eq + j] for j in range(free_vars)]

    # on remet dans [0, p)
    coeffs = [c % p for c in coeffs]

    # vérification de la chaîne SHA-256
    for i in range(29):
        nxt = int.from_bytes(hashlib.sha256(long_to_bytes(coeffs[i])).digest(), "big")
        if coeffs[i + 1] != nxt:
            raise ValueError("SHA chain check failed")

    key = coeffs[0].to_bytes(32, "big")
    iv_hex, ct_hex = enc_flag

    pt = aes_decrypt_openssl(key, iv_hex, ct_hex)
    print(pt.decode())

if __name__ == "__main__":
    solve()