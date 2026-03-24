#!/usr/bin/env python3
from pathlib import Path
from scapy.all import rdpcap, IP, TCP, Raw
from collections import defaultdict
import argparse


def reassemble_tcp_segments(segments):
    if not segments:
        return b""
    segments = sorted(segments, key=lambda x: x[0])
    result = bytearray()
    current_seq = None
    for seq, data in segments:
        if not data:
            continue
        if current_seq is None:
            result.extend(data)
            current_seq = seq + len(data)
            continue
        if seq + len(data) <= current_seq:
            continue
        if seq < current_seq:
            overlap = current_seq - seq
            data = data[overlap:]
            seq = current_seq
        result.extend(data)
        current_seq = seq + len(data)
    return bytes(result)


def extract_largest_stream(pcap_path):
    packets = rdpcap(pcap_path)
    tcp_streams = defaultdict(list)
    for pkt in packets:
        if IP not in pkt or TCP not in pkt or Raw not in pkt:
            continue
        payload = bytes(pkt[Raw].load)
        if not payload:
            continue
        ip = pkt[IP]
        tcp = pkt[TCP]
        key = (ip.src, tcp.sport, ip.dst, tcp.dport)
        tcp_streams[key].append((tcp.seq, payload))

    best = None
    for direction, segs in tcp_streams.items():
        data = reassemble_tcp_segments(segs)
        if not data:
            continue
        if best is None or len(data) > len(best[1]):
            best = (direction, data)
    return best


def decode_bytes(data, key):
    return bytes((b - key) % 256 for b in data)


def main():
    parser = argparse.ArgumentParser(description="Extract and decode the silent_stream flag")
    parser.add_argument(
        "pcap",
        nargs="?",
        default="packets.pcap",
        help="Path to input .pcap (default: packets.pcap)",
    )
    parser.add_argument("-k", "--key", type=int, default=42, help="Decoding key (default: 42)")
    parser.add_argument("-o", "--output", default="flag_decoded.jpg", help="Decoded output file")
    parser.add_argument("--enc", default="flag.enc", help="Write encoded stream to this file")
    args = parser.parse_args()

    base_dir = Path(__file__).resolve().parent
    pcap_path = Path(args.pcap)
    if not pcap_path.is_absolute() and not pcap_path.exists():
        pcap_path = base_dir / pcap_path

    result = extract_largest_stream(str(pcap_path))
    if result is None:
        raise SystemExit("No TCP payloads found")

    (src_ip, src_port, dst_ip, dst_port), data = result

    enc_path = Path(args.enc)
    if not enc_path.is_absolute():
        enc_path = base_dir / enc_path
    enc_path.write_bytes(data)

    decoded = decode_bytes(data, args.key)
    out_path = Path(args.output)
    if not out_path.is_absolute():
        out_path = base_dir / out_path
    out_path.write_bytes(decoded)

    print(f"[+] Stream: {src_ip}:{src_port} -> {dst_ip}:{dst_port} ({len(data)} bytes)")
    print(f"[+] Wrote encoded stream to: {enc_path}")
    print(f"[+] Wrote decoded image to: {out_path}")


if __name__ == "__main__":
    main()
