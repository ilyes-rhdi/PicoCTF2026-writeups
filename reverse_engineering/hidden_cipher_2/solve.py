#!/usr/bin/env python3
from pwn import remote
import re

HOST = "crystal-peak.picoctf.net"
PORT = 59881

QUESTION_RE = re.compile(r"What is\s+(-?\d+)\s*([+\-*])\s*(-?\d+)\?")


def parse_question(text: str) -> int:
    m = QUESTION_RE.search(text)
    if not m:
        raise ValueError(f"Unrecognized question: {text!r}")
    a = int(m.group(1))
    op = m.group(2)
    b = int(m.group(3))
    if op == "+":
        return a + b
    if op == "-":
        return a - b
    if op == "*":
        return a * b
    raise ValueError(f"Unknown operator: {op}")


def parse_encoded(text: str) -> list[int]:
    return [int(x) for x in re.findall(r"-?\d+", text)]


def main() -> None:
    io = remote(HOST, PORT)

    # Try to read until the question mark appears
    data = b""
    try:
        data = io.recvuntil(b"?", timeout=10)
    except Exception:
        # Fallback: read some data
        chunk = io.recv(timeout=10)
        if chunk:
            data += chunk

    if b"What is" not in data:
        # Keep reading a few lines if needed
        for _ in range(5):
            line = io.recvline(timeout=5)
            if not line:
                break
            data += line
            if b"What is" in data:
                break

    if b"What is" not in data:
        raise SystemExit("Question not found")

    text = data.decode(errors="replace")
    answer = parse_question(text)
    io.sendline(str(answer).encode())

    # Read until the encoded banner, then collect the rest
    out = b""
    while b"Encoded flag values" not in out:
        line = io.recvline(timeout=5)
        if not line:
            break
        out += line

    out += io.recvall(timeout=2)
    text = out.decode(errors="replace")

    nums = parse_encoded(text)
    if not nums:
        raise SystemExit("No encoded values parsed")

    flag_bytes = bytes(n // answer for n in nums)
    print(flag_bytes.decode(errors="replace"))

    io.close()


if __name__ == "__main__":
    main()
