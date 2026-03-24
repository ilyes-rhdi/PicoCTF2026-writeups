import argparse
from pathlib import Path


def decode_byte(b, key):
    return (b - key) % 256


def decrypt_file(input_file, output_file, key=42):
    print(f"[!] Decrypting '{input_file}' with key = {key}")

    with open(input_file, "rb") as f:
        data = f.read()

    decoded_data = bytes(decode_byte(b, key) for b in data)

    with open(output_file, "wb") as f:
        f.write(decoded_data)

    print(f"[+] Decrypted {len(data)} bytes into '{output_file}'")


def main():
    parser = argparse.ArgumentParser(description="Decode the extracted stream")
    parser.add_argument(
        "-i",
        "--input",
        default="flag.enc",
        help="Path to encoded input (default: flag.enc)",
    )
    parser.add_argument(
        "-o",
        "--output",
        default="flag_decoded.jpg",
        help="Path to decoded output (default: flag_decoded.jpg)",
    )
    parser.add_argument(
        "-k",
        "--key",
        type=int,
        default=42,
        help="Decoding key (default: 42)",
    )
    args = parser.parse_args()

    base_dir = Path(__file__).resolve().parent
    input_path = Path(args.input)
    output_path = Path(args.output)

    if not input_path.is_absolute() and not input_path.exists():
        input_path = base_dir / input_path
    if not output_path.is_absolute():
        output_path = base_dir / output_path

    decrypt_file(str(input_path), str(output_path), key=args.key)


if __name__ == "__main__":
    main()
