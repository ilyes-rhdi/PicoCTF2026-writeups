# ClusterRSA - Writeup

## Category
Cryptography

## Challenge Statement (Short)
A message is encrypted with RSA, but the modulus is "more crowded than usual".

## Core Insight
This is **multi-prime RSA**: `n` is not `p*q`, but a product of **four primes**.
Once we factor `n`, the rest is standard RSA decryption with:

- `phi(n) = (p1-1)(p2-1)(p3-1)(p4-1)`
- `d = e^-1 mod phi(n)`
- `m = ct^d mod n`

## Given Values
From `message.txt`:

- `n = 8749002899132047699790752490331099938058737706735201354674975134719667510377522805717156720453193651`
- `e = 65537`
- `ct = 3021569373773402689513257373362764131880473249842187164838297943840513930619586623604677697191914325`

## Factorization
`n` factors as:

- `p1 = 9671406556917033397931773`
- `p2 = 9671406556917033398314601`
- `p3 = 9671406556917033398439721`
- `p4 = 9671406556917033398454847`

So:

`phi(n) = (p1-1)(p2-1)(p3-1)(p4-1)`

Then compute:

`d = inverse(e, phi(n))`

## Decryption
Compute plaintext integer:

`m = pow(ct, d, n)`

Convert `m` to bytes (hex -> bytes) to recover the flag string.

## Files
- `message.txt`
- `solve.py`

## Reproduce
```bash
cd cryptography/clusterrsa
python3 solve.py
```

## Result
`picoCTF{mul71_rsa_787c01b3}`
