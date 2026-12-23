#!/usr/bin/env python3
"""
nordic_sb_decode.py -- Nordic ShockBurst / Enhanced ShockBurst (ESB) decoder.

Supports targeted ESB (9-bit PCF), classic ShockBurst (fixed payload, no PCF),
and promiscuous sliding-window address discovery across raw 2.4 GHz GFSK captures
from sniffer_ctl.py / gfsk_sniffer.bin (JSONL, PKT text, or raw hex).
"""

import argparse
import json
import sys
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple


def bytes_to_bits(data: bytes) -> List[int]:
    """Expand bytes into MSB-first bit list (Nordic on-air order)."""
    bits: List[int] = []
    for b in data:
        for shift in range(7, -1, -1):
            bits.append((b >> shift) & 1)
    return bits


def bits_to_bytes(bits: Sequence[int]) -> bytes:
    """Pack an MSB-first bit sequence (multiple of 8) into bytes."""
    n_bytes = len(bits) // 8
    out = bytearray(n_bytes)
    for i in range(n_bytes):
        val = 0
        base = i * 8
        for k in range(8):
            val = (val << 1) | bits[base + k]
        out[i] = val
    return bytes(out)


def bits_to_int(bits: Sequence[int]) -> int:
    val = 0
    for bit in bits:
        val = (val << 1) | bit
    return val


def crc16_nordic_bits(bits: Sequence[int]) -> int:
    """Nordic CRC-16-CCITT (poly 0x1021, init 0xFFFF) over an MSB-first bit sequence."""
    crc = 0xFFFF
    for bit in bits:
        msb = (crc >> 15) & 1
        crc = ((crc << 1) & 0xFFFF)
        if msb ^ bit:
            crc ^= 0x1021
    return crc


def crc8_nordic_bits(bits: Sequence[int]) -> int:
    """Nordic CRC-8 (poly 0x07, init 0xFF) over an MSB-first bit sequence."""
    crc = 0xFF
    for bit in bits:
        msb = (crc >> 7) & 1
        crc = ((crc << 1) & 0xFF)
        if msb ^ bit:
            crc ^= 0x07
    return crc


def check_crc(msg_bits: Sequence[int], rx_crc_bits: Sequence[int], crc_bits: int) -> Tuple[bool, int, int]:
    if crc_bits == 8:
        calc = crc8_nordic_bits(msg_bits)
    else:
        calc = crc16_nordic_bits(msg_bits)
    rx = bits_to_int(rx_crc_bits)
    return (calc == rx), calc, rx


def decode_esb_targeted(
    raw: bytes,
    addr: bytes,
    crc_bits: int = 16,
    bit_offset: int = 0,
) -> Optional[Dict[str, Any]]:
    """Decode an ESB frame (9-bit PCF + payload + CRC) with a known address."""
    addr_bits = bytes_to_bits(addr)
    raw_bits = bytes_to_bits(raw)[bit_offset:]
    if len(raw_bits) < 9 + crc_bits:
        return None

    pcf_bits = raw_bits[:9]
    plen = bits_to_int(pcf_bits[0:6])
    pid = bits_to_int(pcf_bits[6:8])
    no_ack = pcf_bits[8]

    if plen > 32:
        return None
    need_bits = 9 + plen * 8 + crc_bits
    if len(raw_bits) < need_bits:
        return None

    payload_bits = raw_bits[9:9 + plen * 8]
    crc_rx_bits = raw_bits[9 + plen * 8:need_bits]
    crc_ok, crc_calc, crc_rx = check_crc(addr_bits + pcf_bits + payload_bits, crc_rx_bits, crc_bits)

    return {
        "mode": "esb",
        "addr": addr.hex().upper(),
        "addr_len": len(addr),
        "bit_offset": bit_offset,
        "len": plen,
        "pid": pid,
        "no_ack": no_ack,
        "payload": bits_to_bytes(payload_bits).hex().upper(),
        "crc_bits": crc_bits,
        "crc_ok": crc_ok,
        "crc_calc": f"0x{crc_calc:0{crc_bits // 4}X}",
        "crc_rx": f"0x{crc_rx:0{crc_bits // 4}X}",
    }


def decode_classic_targeted(
    raw: bytes,
    addr: bytes,
    payload_len: int,
    crc_bits: int = 16,
    bit_offset: int = 0,
) -> Optional[Dict[str, Any]]:
    """Decode a classic ShockBurst frame (no PCF, fixed payload + CRC)."""
    addr_bits = bytes_to_bits(addr)
    raw_bits = bytes_to_bits(raw)[bit_offset:]
    need_bits = payload_len * 8 + crc_bits
    if len(raw_bits) < need_bits:
        return None

    payload_bits = raw_bits[:payload_len * 8]
    crc_rx_bits = raw_bits[payload_len * 8:need_bits]
    crc_ok, crc_calc, crc_rx = check_crc(addr_bits + payload_bits, crc_rx_bits, crc_bits)

    return {
        "mode": "classic",
        "addr": addr.hex().upper(),
        "addr_len": len(addr),
        "bit_offset": bit_offset,
        "len": payload_len,
        "pid": None,
        "no_ack": None,
        "payload": bits_to_bytes(payload_bits).hex().upper(),
        "crc_bits": crc_bits,
        "crc_ok": crc_ok,
        "crc_calc": f"0x{crc_calc:0{crc_bits // 4}X}",
        "crc_rx": f"0x{crc_rx:0{crc_bits // 4}X}",
    }


def scan_promiscuous_esb(
    raw: bytes,
    sync_prefix: bytes = b"",
    addr_lens: Sequence[int] = (5, 4, 3),
    crc_bits: int = 16,
    max_bit_offset: int = 16,
    filter_addr: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """
    Slide across bit offsets and candidate 3/4/5-byte address lengths to locate
    CRC-valid Nordic ESB frames inside a raw promiscuous capture.
    """
    stream_bits = bytes_to_bits(sync_prefix + raw)
    total_bits = len(stream_bits)
    results: List[Dict[str, Any]] = []
    seen = set()

    max_off = min(max_bit_offset, max(0, total_bits - (3 * 8 + 9 + crc_bits)))
    for off in range(max_off + 1):
        for alen in addr_lens:
            abits_len = alen * 8
            pcf_start = off + abits_len
            if pcf_start + 9 + crc_bits > total_bits:
                continue

            pcf_bits = stream_bits[pcf_start:pcf_start + 9]
            plen = bits_to_int(pcf_bits[0:6])
            if plen > 32:
                continue

            frame_end = pcf_start + 9 + plen * 8 + crc_bits
            if frame_end > total_bits:
                continue

            addr_bytes = bits_to_bytes(stream_bits[off:pcf_start])
            addr_hex = addr_bytes.hex().upper()
            if filter_addr and addr_hex != filter_addr:
                continue

            msg_bits = stream_bits[off:pcf_start + 9 + plen * 8]
            crc_rx_bits = stream_bits[pcf_start + 9 + plen * 8:frame_end]
            crc_ok, crc_calc, crc_rx = check_crc(msg_bits, crc_rx_bits, crc_bits)
            if not crc_ok:
                continue

            payload_hex = bits_to_bytes(stream_bits[pcf_start + 9:pcf_start + 9 + plen * 8]).hex().upper()
            pid = bits_to_int(pcf_bits[6:8])
            no_ack = pcf_bits[8]
            key = (addr_hex, plen, pid, no_ack, payload_hex)
            if key in seen:
                continue
            seen.add(key)

            results.append({
                "mode": "esb",
                "addr": addr_hex,
                "addr_len": alen,
                "bit_offset": off,
                "len": plen,
                "pid": pid,
                "no_ack": no_ack,
                "payload": payload_hex,
                "crc_bits": crc_bits,
                "crc_ok": True,
                "crc_calc": f"0x{crc_calc:0{crc_bits // 4}X}",
                "crc_rx": f"0x{crc_rx:0{crc_bits // 4}X}",
            })

    return results


def parse_input_line(line: str) -> Optional[Dict[str, Any]]:
    s = line.strip()
    if not s or s.startswith("#"):
        return None
    if s.startswith("{"):
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            return None
        if obj.get("type") not in ("pkt", "decoded") or "hex" not in obj:
            return None
        return {
            "ch": obj.get("ch"),
            "ts_us": obj.get("ts_us"),
            "dt_us": obj.get("dt_us"),
            "rssi": obj.get("rssi"),
            "hex": obj["hex"],
        }
    if s.startswith("PKT "):
        parts = s.split()
        if len(parts) >= 7:
            try:
                return {
                    "ch": None,
                    "ts_us": int(parts[1]),
                    "dt_us": int(parts[2]),
                    "rssi": int(parts[3]),
                    "hex": parts[6],
                }
            except ValueError:
                return None
        return None
    cleaned = s.replace(" ", "").replace(":", "")
    if len(cleaned) >= 2 and len(cleaned) % 2 == 0:
        try:
            bytes.fromhex(cleaned)
            return {"ch": None, "ts_us": None, "dt_us": None, "rssi": None, "hex": cleaned}
        except ValueError:
            return None
    return None


def iter_lines(files: List[str]) -> Iterator[str]:
    if not files:
        yield from sys.stdin
        return
    for path in files:
        if path == "-":
            yield from sys.stdin
        else:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                yield from fh


def format_pretty(meta: Dict[str, Any], rec: Dict[str, Any]) -> str:
    hdr = []
    if meta.get("ch") is not None:
        hdr.append(f"Ch {meta['ch']}")
    if meta.get("rssi") is not None:
        hdr.append(f"RSSI: {meta['rssi']} dBm")
    if meta.get("ts_us") is not None:
        hdr.append(f"ts={meta['ts_us']} us")
    hdr.append(f"CRC{rec['crc_bits']}: {'OK' if rec['crc_ok'] else 'FAIL'} ({rec['crc_rx']})")
    lines = [" | ".join(hdr)]
    if rec["mode"] == "esb":
        lines.append(
            f"  [ESB] Addr: {rec['addr']} ({rec['addr_len']}B, off={rec['bit_offset']}b) | "
            f"Len: {rec['len']} | PID: {rec['pid']} | NO_ACK: {rec['no_ack']}"
        )
    else:
        lines.append(
            f"  [SB]  Addr: {rec['addr']} ({rec['addr_len']}B, off={rec['bit_offset']}b) | "
            f"Len: {rec['len']}"
        )
    lines.append(f"  Payload: {rec['payload']}")
    return "\n".join(lines)


def format_compact(meta: Dict[str, Any], rec: Dict[str, Any]) -> str:
    ch_s = f"ch={meta['ch']}" if meta.get("ch") is not None else "ch=-"
    rssi_s = f"{meta['rssi']}dBm" if meta.get("rssi") is not None else "-"
    crc_s = "OK" if rec["crc_ok"] else "BAD"
    if rec["mode"] == "esb":
        return (
            f"[ESB] {ch_s} rssi={rssi_s} crc={crc_s} addr={rec['addr']} "
            f"off={rec['bit_offset']} len={rec['len']} pid={rec['pid']} "
            f"no_ack={rec['no_ack']} {rec['payload']}"
        )
    return (
        f"[SB]  {ch_s} rssi={rssi_s} crc={crc_s} addr={rec['addr']} "
        f"off={rec['bit_offset']} len={rec['len']} {rec['payload']}"
    )


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Decode Nordic ShockBurst / ESB frames or promiscuously hunt unknown addresses."
    )
    p.add_argument("files", nargs="*", help="Capture files to decode (default: stdin)")
    p.add_argument("--addr", type=str, default=None, help="Target Nordic address in MSB-first hex (3-5 bytes)")
    p.add_argument("--classic", action="store_true", help="Classic ShockBurst (no 9-bit PCF)")
    p.add_argument("--payload-len", type=int, default=None, help="Fixed payload length (1..32) for --classic")
    p.add_argument("--promisc", action="store_true", help="Sliding-window ESB address discovery mode")
    p.add_argument("--sync-prefix", type=str, default="", help="Hex bytes matched/stripped by HW in --promisc mode")
    p.add_argument("--addr-lens", type=str, default="5,4,3", help="Candidate address lengths for --promisc (default: 5,4,3)")
    p.add_argument("--max-bit-offset", type=int, default=16, help="Max bit offset to scan in --promisc (default: 16)")
    p.add_argument("--crc", type=int, choices=[8, 16], default=16, help="Nordic CRC width in bits (default: 16)")
    p.add_argument("--valid-crc", action="store_true", help="Only emit frames passing Nordic CRC")
    p.add_argument("--out", choices=["pretty", "compact", "json"], default="pretty", help="Output format")
    return p


def main(argv=None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    target_addr: Optional[bytes] = None
    target_addr_hex: Optional[str] = None
    if args.addr:
        cleaned = args.addr.strip().replace(":", "").replace("-", "").upper()
        if cleaned.startswith("0X"):
            cleaned = cleaned[2:]
        try:
            target_addr = bytes.fromhex(cleaned)
        except ValueError:
            parser.error("--addr must be valid hex")
        if len(target_addr) not in (3, 4, 5):
            parser.error("--addr must be 3, 4, or 5 bytes")
        target_addr_hex = target_addr.hex().upper()

    if not args.promisc and target_addr is None:
        parser.error("specify --addr <hex> for targeted decoding or --promisc for discovery")

    if args.classic and (args.payload_len is None or not (1 <= args.payload_len <= 32)):
        parser.error("--classic requires --payload-len <1..32>")

    sync_prefix = b""
    if args.sync_prefix:
        pref = args.sync_prefix.strip().replace(":", "").upper()
        if pref.startswith("0X"):
            pref = pref[2:]
        try:
            sync_prefix = bytes.fromhex(pref)
        except ValueError:
            parser.error("--sync-prefix must be valid hex")

    addr_lens = [int(x) for x in args.addr_lens.split(",") if x.strip()]
    if any(x not in (3, 4, 5) for x in addr_lens):
        parser.error("--addr-lens values must be in {3, 4, 5}")

    try:
        for line in iter_lines(args.files):
            meta = parse_input_line(line)
            if meta is None:
                continue
            try:
                raw = bytes.fromhex(meta["hex"])
            except ValueError:
                continue

            if args.promisc:
                hits = scan_promiscuous_esb(
                    raw,
                    sync_prefix=sync_prefix,
                    addr_lens=addr_lens,
                    crc_bits=args.crc,
                    max_bit_offset=args.max_bit_offset,
                    filter_addr=target_addr_hex,
                )
            elif args.classic:
                rec = decode_classic_targeted(raw, target_addr, args.payload_len, crc_bits=args.crc)
                hits = [rec] if rec else []
            else:
                rec = decode_esb_targeted(raw, target_addr, crc_bits=args.crc)
                hits = [rec] if rec else []

            for rec in hits:
                if args.valid_crc and not rec["crc_ok"]:
                    continue
                if args.out == "json":
                    out_obj = {
                        "type": "nordic_sb",
                        "ch": meta.get("ch"),
                        "ts_us": meta.get("ts_us"),
                        "dt_us": meta.get("dt_us"),
                        "rssi": meta.get("rssi"),
                        **rec,
                    }
                    sys.stdout.write(json.dumps(out_obj, separators=(",", ":")) + "\n")
                elif args.out == "compact":
                    sys.stdout.write(format_compact(meta, rec) + "\n")
                else:
                    sys.stdout.write(format_pretty(meta, rec) + "\n")
                sys.stdout.flush()
    except BrokenPipeError:
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
