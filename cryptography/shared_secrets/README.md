# Shared Secrets - Writeup

## Category
Cryptography

## Challenge Statement (Short)
A message was encrypted using a shared secret... but it looks like one side of the exchange leaked something. Can you piece together the secret and get the flag?

## Core Insight
Given DH public value and private exponent, compute shared secret directly, then use low-byte as XOR key.

## Files
- `solve.py`
- `message.txt`

## Step-by-Step Solution
1. Compute Diffie-Hellman shared secret: `shared = A^b mod p`.
2. Derive stream key byte with `shared % 256`.
3. XOR encrypted bytes with this key and decode final plaintext flag.

## Reproduce
```bash
cd cryptography/shared_secrets
python3 solve.py
```

## Result
Running the solver should print the flag (or open an interactive session where the flag is returned by the service).
