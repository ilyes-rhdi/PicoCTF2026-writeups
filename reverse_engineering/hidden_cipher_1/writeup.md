# Hidden Cipher 1 Write-up

## Summary
The binary reads `flag.txt`, XORs each byte with a repeating key, and prints the result as hex. The key is hard-coded in `get_secret` as ASCII `S3Cr3t`.

## Key Observations
- The binary is UPX-packed. `strings` shows UPX markers and minimal symbols.
- After unpacking, `get_secret` writes bytes `0x53 0x33 0x43 0x72 0x33 0x74` into a static buffer, i.e., `S3Cr3t`.
- `main` loops over the flag bytes, does `flag[i] ^ key[i % 6]`, and prints each byte with `printf("%02x")`.

## Steps
1. Unpack the binary (optional but makes analysis clearer):
   - `upx -d hiddencipher`
2. Locate the key in `get_secret`:
   - A sequence of `mov BYTE PTR [...], 0x53/0x33/0x43/0x72/0x33/0x74`
3. Confirm the XOR loop in `main`:
   - Index math reduces to `i % 6`.
4. Decrypt by XORing the hex output with `S3Cr3t`.

## Example Decode
Ciphertext printed by the program:
```
235a201d70201548251358110c552f135409
```
Decrypting with `S3Cr3t` yields the flag.

## Notes
- The XOR is symmetric. Use the same key to decrypt.
- The file `flag.txt` included in the challenge directory contains a placeholder.
