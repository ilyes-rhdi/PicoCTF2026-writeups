# Challenge bin-ins

## Files
- `bin-ins.exe`: original challenge binary
- `atom.bin`: raw `.ATOM` section extracted from the loader
- `dump_0_0.bin`, `dump_all_0.bin`: intermediate dumps while inspecting the loader
- `payload_0x400000.bin`: in-memory payload dump (SizeOfImage)
- `payload_rebuilt.exe`: rebuilt PE from the in-memory payload

## Summary
The main executable is a tiny loader with a high-entropy `.ATOM` section. The loader maps a secondary PE payload into memory and executes it. I dumped that in-memory PE and rebuilt it so we could analyze strings directly.

## Key steps
1. Run the loader and read process memory around `0x400000` to find an `MZ` header.
2. Dump `SizeOfImage` bytes to `payload_0x400000.bin`.
3. Rebuild a runnable PE (`payload_rebuilt.exe`) from the dump.
4. Extract base64 fragments embedded in the payload and concatenate/decode them.

## Flag
`picoCTF{411_4r3_4p15_n07h1n9_3l53_8cb3bdbd}`

## Notes
- Running `payload_rebuilt.exe` prints a failure message, but the flag is still embedded as base64 fragments inside the binary.
