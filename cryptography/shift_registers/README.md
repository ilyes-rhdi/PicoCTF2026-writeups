# shift registers - Writeup

## Category
Cryptography

## Challenge Statement (Short)
I learned about lfsr today in school so i decided to implement it in my program. It must be safe right?
chall.py
output.txt

## Core Insight
8-bit LFSR keystream can be brute-forced over all 256 initial states.

## Files
- `solve.py`
- `chall.py`
- `output.txt`

## Step-by-Step Solution
1. Implement one LFSR step with taps `(7,5,4,3)`.
2. For each possible initial state, generate keystream and XOR against ciphertext.
3. Keep candidates that decode cleanly and contain `picoCTF{` marker.
4. Select valid decoded candidate as flag.

## Reproduce
```bash
cd cryptography/shift_registers
python3 solve.py
```

## Result
Running the solver should print the flag (or open an interactive session where the flag is returned by the service).
