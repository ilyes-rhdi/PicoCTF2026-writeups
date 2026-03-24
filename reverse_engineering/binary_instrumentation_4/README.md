# Challenge bin-ins2

## Files
- `bin-ins2.exe`: original challenge binary
- `bin_ins2_atom.bin`: raw `.ATOM` section
- `bin_ins2_atom_decompressed.bin`: LZMA-decompressed payload from `.ATOM`
- `bin_ins2_resource.bin`: manifest resource
- `__handlers__/`: Frida trace handlers used during dynamic analysis

## Summary
The binary connects to `192.168.29.25:9867` and asks the server for a key. The `.ATOM` section contains an LZMA payload. After extracting and decoding it, a hidden key string appears in the decompressed payload.

## Key steps
1. Redirect the hardcoded IP to localhost by adding `192.168.29.25` to loopback, then run a local server on port `9867`.
2. Observe the prompt: `Enter the key:`; wrong inputs return `Wrong key`.
3. Decompress `.ATOM` as raw LZMA (props/dict from header). The payload is a PE and includes the string `key9640ed84`.
4. Send `key9640ed84` to the server; the binary returns a base64-encoded flag.

## Key
`key9640ed84`

## Flag
`picoCTF{n3tw0rk_1s_4P1s_4S_W311_9640ed84}`
