# MSS_ADVANCE Revenge - Writeup

## Category
Cryptography

## Challenge Statement (Short)
Last time we went easy on you. You'll never get the flag this time!

## Core Insight
Recover polynomial coefficients through modular linear algebra + lattice CVP (LLL/Babai), then rebuild AES key and decrypt CBC ciphertext.

## Files
- `solve.py`
- `chall.py`
- `output.txt`

## Step-by-Step Solution
1. Parse modulus, sample pairs, and encrypted flag tuple from `output.txt`.
2. Split coefficient system into invertible block and free variables.
3. Build affine solution space and embed into lattice basis.
4. Use LLL reduction + Babai nearest plane to find short/valid coefficient vector.
5. Validate SHA-256 chained relation across coefficients and derive 32-byte key.
6. Decrypt AES-256-CBC ciphertext (with IV from output) and remove PKCS#7 padding.

## Reproduce
```bash
cd cryptography/mss_advance_revenge
python3 solve.py
```

## Result
Running the solver should print the flag (or open an interactive session where the flag is returned by the service).
