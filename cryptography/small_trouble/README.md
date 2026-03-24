# Small Trouble - Writeup

## Category
Cryptography

## Challenge Statement (Short)
Everything seems secure; strong numbers, familiar parameters but something small might ruin it all. Can you recover the message?

## Core Insight
RSA private exponent is vulnerable to Wiener's attack (small `d`), enabling full key recovery from `(N,e)`.

## Files
- `solve.py`
- `message.txt`

## Step-by-Step Solution
1. Generate continued fraction of `e/N`.
2. Enumerate convergents `(k,d)` and test RSA consistency conditions.
3. Recover `phi`, then validate factorization via discriminant square test.
4. Use recovered `d` to decrypt ciphertext and decode bytes.

## Reproduce
```bash
cd cryptography/small_trouble
python3 solve.py
```

## Result
Running the solver should print the flag (or open an interactive session where the flag is returned by the service).
