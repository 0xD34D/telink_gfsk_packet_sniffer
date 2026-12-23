#!/usr/bin/env python3
"""
bitrep_decode.py -- Generic N-times bit-repetition majority-vote decoder.

Reads raw packet captures in JSONL ({"type":"pkt",...}) or plain-text
("PKT <ts_us> <dt_us> <rssi> <crc> <len> <hex>") format from stdin or one or
more capture files, performs majority voting over consecutive groups of N
repeated bits (default N=5), and writes decoded frames to stdout.
"""

import argparse
import json
import sys
from typing import Iterator, Optional, Tuple


def decode_bit_repetition(
    raw: bytes,
    rep: int = 5,
    byte_offset: int = 0,
    bit_offset: int = 0,
    out_bytes: Optional[int] = None,
    bit_order: str = "msb",
) -> Tuple[bytes, int]:
    """
    Majority-vote decode an N-times bit-repeated byte buffer.

    Returns (decoded_bytes, non_unanimous_bit_count).
    """
    if rep < 1:
        raise ValueError("rep must be >= 1")
    if byte_offset < 0 or bit_offset < 0:
        raise ValueError("offsets must be >= 0")

    start_bit = byte_offset * 8 + bit_offset
    total_bits = len(raw) * 8
    if start_bit >= total_bits:
        return b"", 0

    avail_out_bits = (total_bits - start_bit) // rep
    max_out_bytes = avail_out_bits // 8
    n_bytes = max_out_bytes if out_bytes is None else min(out_bytes, max_out_bytes)
    if n_bytes <= 0:
        return b"", 0

    threshold = (rep // 2) + 1
    msb_first = (bit_order == "msb")
    out = bytearray(n_bytes)
    non_unanimous = 0

    for out_bit in range(n_bytes * 8):
        ones = 0
        base = start_bit + out_bit * rep
        for k in range(rep):
            idx = base + k
            byte_val = raw[idx >> 3]
            shift = (7 - (idx & 7)) if msb_first else (idx & 7)
            if (byte_val >> shift) & 1:
                ones += 1
        if 0 < ones < rep:
            non_unanimous += 1
        if ones >= threshold:
            out_shift = (7 - (out_bit & 7)) if msb_first else (out_bit & 7)
            out[out_bit >> 3] |= (1 << out_shift)

    return bytes(out), non_unanimous


def parse_input_line(line: str) -> Optional[dict]:
    """Parse a JSONL or plain-text PKT record into a normalized dict."""
    s = line.strip()
    if not s:
        return None

    if s.startswith("{"):
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            return None
        if obj.get("type") != "pkt" or "hex" not in obj:
            return None
        return {
            "ch": obj.get("ch"),
            "ts_us": obj.get("ts_us", 0),
            "dt_us": obj.get("dt_us", 0),
            "rssi": obj.get("rssi", 0),
            "crc": obj.get("crc", 0),
            "hex": obj["hex"],
        }

    if s.startswith("PKT "):
        parts = s.split()
        if len(parts) < 7:
            return None
        try:
            return {
                "ts_us": int(parts[1]),
                "dt_us": int(parts[2]),
                "rssi": int(parts[3]),
                "crc": int(parts[4]),
                "hex": parts[6],
            }
        except ValueError:
            return None

    return None


def iter_lines(files) -> Iterator[str]:
    if not files:
        yield from sys.stdin
        return
    for path in files:
        if path == "-":
            yield from sys.stdin
        else:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                yield from fh


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Generic N-times bit-repetition majority-vote decoder for raw packet streams."
    )
    p.add_argument("files", nargs="*", help="Capture files to decode (default: stdin)")
    p.add_argument("--rep", type=int, default=5, help="Bit repetition factor N (default: 5)")
    p.add_argument("--offset", type=int, default=0, help="Start byte offset in raw payload (default: 0)")
    p.add_argument("--bit-offset", type=int, default=0, help="Additional start bit offset (default: 0)")
    p.add_argument("--bytes", dest="out_bytes", type=int, default=None, help="Decoded byte count to emit (default: all)")
    p.add_argument("--bit-order", choices=["msb", "lsb"], default="msb", help="Bit order within bytes (default: msb)")
    p.add_argument("--out", choices=["json", "hex", "text"], default="json", help="Output format (default: json)")
    return p


def main(argv=None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.rep < 1:
        parser.error("--rep must be >= 1")

    try:
        for line in iter_lines(args.files):
            rec = parse_input_line(line)
            if rec is None:
                continue
            try:
                raw = bytes.fromhex(rec["hex"])
            except ValueError:
                continue

            decoded, bit_errs = decode_bit_repetition(
                raw,
                rep=args.rep,
                byte_offset=args.offset,
                bit_offset=args.bit_offset,
                out_bytes=args.out_bytes,
                bit_order=args.bit_order,
            )
            hex_str = decoded.hex().upper()

            if args.out == "json":
                out_obj = {
                    "type": "decoded",
                    "rep": args.rep,
                }
                if rec.get("ch") is not None:
                    out_obj["ch"] = rec["ch"]
                out_obj.update({
                    "ts_us": rec["ts_us"],
                    "dt_us": rec["dt_us"],
                    "rssi": rec["rssi"],
                    "crc": rec["crc"],
                    "raw_len": len(raw),
                    "len": len(decoded),
                    "bit_errors": bit_errs,
                    "hex": hex_str,
                })
                sys.stdout.write(json.dumps(out_obj, separators=(",", ":")) + "\n")
            elif args.out == "hex":
                sys.stdout.write(hex_str + "\n")
            else:
                sys.stdout.write(
                    f"DEC ts={rec['ts_us']} dt={rec['dt_us']} rssi={rec['rssi']} "
                    f"len={len(decoded)} errs={bit_errs} {hex_str}\n"
                )
            sys.stdout.flush()
    except BrokenPipeError:
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
