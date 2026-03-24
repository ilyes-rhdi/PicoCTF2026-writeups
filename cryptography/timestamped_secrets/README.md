# Timestamped Secrets - Writeup

## Category
Cryptography

## Challenge Statement (Short)
Someone encrypted a message using AES in ECB mode but they weren’t very careful with their key. Turns out it’s derived from something as simple as the current time!
Can you uncover the key and decrypt the flag?

## Core Insight
AES key is deterministically derived from known timestamp (`SHA-256(timestamp)[:16]`).

## Files
- `solve.py`
- `message.txt`

## Step-by-Step Solution
1. Derive AES-128 key from timestamp hash truncation.
2. Decrypt ciphertext with AES-ECB.
3. Remove PKCS#7 padding and decode plaintext flag.

## Reproduce
```bash
cd cryptography/timestamped_secrets
python3 solve.py
```

## Result
Running the solver should print the flag (or open an interactive session where the flag is returned by the service).
