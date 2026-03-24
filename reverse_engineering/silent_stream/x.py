#!/usr/bin/env python3
from scapy.all import rdpcap, IP, TCP, Raw
from collections import defaultdict
import argparse


def normalize_flow(src_ip, src_port, dst_ip, dst_port):
    a = (src_ip, src_port)
    b = (dst_ip, dst_port)
    return (a, b) if a <= b else (b, a)


def direction_tuple(src_ip, src_port, dst_ip, dst_port):
    return (src_ip, src_port, dst_ip, dst_port)


def reassemble_tcp_segments(segments):
    """
    segments: list of (seq, payload_bytes)
    Reassemble by sequence number, handling duplicates/overlaps.
    """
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

        # Segment entirely before current_seq -> duplicate / already covered
        if seq + len(data) <= current_seq:
            continue

        # Overlap
        if seq < current_seq:
            overlap = current_seq - seq
            data = data[overlap:]
            seq = current_seq

        # Gap: on ignore le trou et on colle quand même la suite
        result.extend(data)
        current_seq = seq + len(data)

    return bytes(result)


def extract_streams_from_pcap(pcap_path):
    packets = rdpcap(pcap_path)

    # flow_key -> direction -> list[(seq, payload)]
    tcp_streams = defaultdict(lambda: defaultdict(list))

    for pkt in packets:
        if IP not in pkt or TCP not in pkt:
            continue
        if Raw not in pkt:
            continue

        payload = bytes(pkt[Raw].load)
        if not payload:
            continue

        ip = pkt[IP]
        tcp = pkt[TCP]

        flow_key = normalize_flow(ip.src, tcp.sport, ip.dst, tcp.dport)
        direction = direction_tuple(ip.src, tcp.sport, ip.dst, tcp.dport)

        tcp_streams[flow_key][direction].append((tcp.seq, payload))

    return tcp_streams


def choose_best_direction(tcp_streams, src_ip=None, dst_ip=None, port=None):
    """
    Retourne le flux/direction le plus pertinent.
    Si un filtre est donné, on l'utilise.
    Sinon on prend la direction avec le plus de bytes reconstitués.
    """
    candidates = []

    for flow_key, directions in tcp_streams.items():
        for direction, segs in directions.items():
            d_src_ip, d_src_port, d_dst_ip, d_dst_port = direction

            if src_ip and d_src_ip != src_ip:
                continue
            if dst_ip and d_dst_ip != dst_ip:
                continue
            if port and d_src_port != port and d_dst_port != port:
                continue

            data = reassemble_tcp_segments(segs)
            if data:
                candidates.append((len(data), flow_key, direction, data))

    if not candidates:
        return None

    candidates.sort(reverse=True, key=lambda x: x[0])
    return candidates[0]


def main():
    parser = argparse.ArgumentParser(
        description="Extract TCP transferred data from a pcap and write it to flag.enc"
    )
    parser.add_argument("pcap", help="Path to input .pcap or .pcapng")
    parser.add_argument("-o", "--output", default="flag.enc", help="Output file")
    parser.add_argument("--src-ip", help="Filter by source IP")
    parser.add_argument("--dst-ip", help="Filter by destination IP")
    parser.add_argument("--port", type=int, help="Filter by TCP port")
    parser.add_argument("--list", action="store_true", help="List all streams and exit")

    args = parser.parse_args()

    tcp_streams = extract_streams_from_pcap(args.pcap)

    if not tcp_streams:
        print("[-] No TCP payloads found in this capture.")
        return

    if args.list:
        print("[+] Available TCP streams:")
        idx = 0
        for flow_key, directions in tcp_streams.items():
            for direction, segs in directions.items():
                data = reassemble_tcp_segments(segs)
                src_ip, src_port, dst_ip, dst_port = direction
                print(
                    f"[{idx}] {src_ip}:{src_port} -> {dst_ip}:{dst_port} | {len(data)} bytes"
                )
                idx += 1
        return

    best = choose_best_direction(
        tcp_streams,
        src_ip=args.src_ip,
        dst_ip=args.dst_ip,
        port=args.port,
    )

    if best is None:
        print("[-] No matching TCP stream found with the provided filters.")
        return

    size, flow_key, direction, data = best
    src_ip, src_port, dst_ip, dst_port = direction

    with open(args.output, "wb") as f:
        f.write(data)

    print(f"[+] Selected stream: {src_ip}:{src_port} -> {dst_ip}:{dst_port}")
    print(f"[+] Reassembled {size} bytes")
    print(f"[+] Written to: {args.output}")


if __name__ == "__main__":
    main()