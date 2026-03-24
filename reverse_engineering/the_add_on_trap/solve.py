#!/usr/bin/env python3
import zipfile
import re
from cryptography.fernet import Fernet

XPI_PATH = "/home/ilyes/Downloads/Pico26/reverse_engineering/the_add_on_trap/56102ec0438646c68605-1.0.xpi"

KEY_RE = re.compile(r"key\s*=\s*\"([^\"]+)\"")
TOKEN_RE = re.compile(r"webhookUrl\s*=\s*'([^']+)'|")


def extract_strings(js_text: str) -> tuple[str, str]:
    key_m = KEY_RE.search(js_text)
    if not key_m:
        raise ValueError("Key not found")
    key = key_m.group(1)

    # webhookUrl can be in single quotes
    token_m = re.search(r"webhookUrl\s*=\s*'([^']+)'", js_text)
    if not token_m:
        raise ValueError("Webhook token not found")
    token = token_m.group(1)
    return key, token


def main() -> None:
    with zipfile.ZipFile(XPI_PATH, "r") as zf:
        js = zf.read("background/main.js").decode("utf-8", errors="replace")

    key, token = extract_strings(js)
    flag = Fernet(key.encode()).decrypt(token.encode()).decode()
    print(flag)


if __name__ == "__main__":
    main()
