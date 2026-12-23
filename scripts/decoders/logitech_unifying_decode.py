#!/usr/bin/env python3
"""
logitech_unifying_decode.py -- Decoder for Logitech Unifying 2.4 GHz ESB payloads.

Pipes cleanly after nordic_sb_decode.py (JSONL or compact text) or accepts raw
hex lines from stdin or capture files. Verifies the Unifying additive checksum
(sum of payload bytes mod 256 == 0) and decodes mouse movement, buttons, scroll
wheels, keepalives, Auto-ACKs, and common HID++/pairing frame types.
"""

import argparse
import json
import sys
from typing import Any, Dict, Iterator, List, Optional


BUTTON_NAMES = [
    (0x01, "Left"),
    (0x02, "Right"),
    (0x04, "Middle"),
    (0x08, "Back"),
    (0x10, "Forward"),
]


def to_s8(v: int) -> int:
    return v - 256 if v >= 128 else v


def to_s12(v: int) -> int:
    v &= 0x0FFF
    return v - 4096 if v >= 2048 else v


def unifying_cksum_ok(payload: bytes) -> bool:
    return len(payload) > 0 and (sum(payload) & 0xFF) == 0


def decode_buttons(mask: int) -> List[str]:
    return [name for bit, name in BUTTON_NAMES if mask & bit]


def decode_unifying_payload(payload: bytes) -> Dict[str, Any]:
    """Decode a single Logitech Unifying ESB payload."""
    if len(payload) == 0:
        return {
            "kind": "ack",
            "frame_type": None,
            "cksum_ok": True,
            "fields": {},
        }

    ft = payload[1] if len(payload) >= 2 else payload[0]
    ck_ok = unifying_cksum_ok(payload)
    dev_idx = payload[0]

    # Unifying Mouse Movement / Buttons / Scroll (0xC2, 10 bytes)
    if ft == 0xC2 and len(payload) == 10:
        btns_raw = payload[2]
        dx = to_s12(payload[4] | ((payload[5] & 0x0F) << 8))
        dy = to_s12(((payload[5] >> 4) & 0x0F) | (payload[6] << 4))
        vscroll = to_s8(payload[7])
        hscroll = to_s8(payload[8])
        return {
            "kind": "mouse",
            "frame_type": f"0x{ft:02X}",
            "cksum_ok": ck_ok,
            "fields": {
                "device_idx": dev_idx,
                "buttons_mask": f"0x{btns_raw:02X}",
                "buttons": decode_buttons(btns_raw),
                "dx": dx,
                "dy": dy,
                "vscroll": vscroll,
                "hscroll": hscroll,
            },
        }

    # Keepalive (0x40, 5 bytes)
    if ft == 0x40 and len(payload) == 5:
        timeout_ms = (payload[2] << 8) | payload[3]
        return {
            "kind": "keepalive",
            "frame_type": f"0x{ft:02X}",
            "cksum_ok": ck_ok,
            "fields": {
                "device_idx": dev_idx,
                "timeout_ms": timeout_ms,
            },
        }

    # Set Keepalive (0x4F, 10 bytes)
    if ft == 0x4F and len(payload) == 10:
        timeout_ms = (payload[2] << 8) | payload[3]
        return {
            "kind": "set_keepalive",
            "frame_type": f"0x{ft:02X}",
            "cksum_ok": ck_ok,
            "fields": {
                "device_idx": dev_idx,
                "timeout_ms": timeout_ms,
            },
        }

    # Keyboard (0xC1 unencrypted 10B, 0xD3 encrypted 22B)
    if ft == 0xC1 and len(payload) == 10:
        return {
            "kind": "keyboard",
            "frame_type": f"0x{ft:02X}",
            "cksum_ok": ck_ok,
            "fields": {
                "device_idx": dev_idx,
                "modifier": f"0x{payload[2]:02X}",
                "keys": payload[3:9].hex().upper(),
            },
        }

    if ft == 0xD3 and len(payload) == 22:
        return {
            "kind": "keyboard_enc",
            "frame_type": f"0x{ft:02X}",
            "cksum_ok": ck_ok,
            "fields": {
                "device_idx": dev_idx,
                "data": payload[2:21].hex().upper(),
            },
        }

    if ft == 0x5F:
        return {
            "kind": "pairing",
            "frame_type": f"0x{ft:02X}",
            "cksum_ok": ck_ok,
            "fields": {
                "device_idx": dev_idx,
                "data": payload[2:-1].hex().upper() if len(payload) > 3 else "",
            },
        }

    if ft in (0x10, 0x11, 0x12):
        return {
            "kind": "hidpp",
            "frame_type": f"0x{ft:02X}",
            "cksum_ok": ck_ok,
            "fields": {
                "device_idx": dev_idx,
                "data": payload[2:-1].hex().upper() if len(payload) > 3 else "",
            },
        }

    return {
        "kind": "unknown",
        "frame_type": f"0x{ft:02X}",
        "cksum_ok": ck_ok,
        "fields": {
            "device_idx": dev_idx,
            "len": len(payload),
        },
    }


def parse_input_line(line: str) -> Optional[Dict[str, Any]]:
    s = line.strip()
    if not s or s.startswith("#"):
        return None

    if s.startswith("{"):
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            return None
        if obj.get("type") != "nordic_sb" or "payload" not in obj:
            return None
        return {
            "ch": obj.get("ch"),
            "rssi": obj.get("rssi"),
            "addr": obj.get("addr"),
            "pid": obj.get("pid"),
            "payload": obj["payload"],
        }

    if s.startswith("[ESB]"):
        parts = s.split()
        meta: Dict[str, Any] = {"ch": None, "rssi": None, "addr": None, "pid": None, "payload": ""}
        for tok in parts[1:]:
            if tok.startswith("ch=") and tok[3:] != "-":
                meta["ch"] = int(tok[3:])
            elif tok.startswith("rssi=") and tok.endswith("dBm"):
                meta["rssi"] = int(tok[5:-3])
            elif tok.startswith("addr="):
                meta["addr"] = tok[5:]
            elif tok.startswith("pid="):
                meta["pid"] = int(tok[4:])
            elif "=" not in tok:
                meta["payload"] = tok
        return meta

    # Raw hex fallback
    cleaned = s.replace(" ", "").replace(":", "")
    if len(cleaned) % 2 == 0:
        try:
            bytes.fromhex(cleaned)
            return {"ch": None, "rssi": None, "addr": None, "pid": None, "payload": cleaned}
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


def format_line(meta: Dict[str, Any], dec: Dict[str, Any], payload: bytes, compact: bool) -> str:
    ch_s = f"ch={meta['ch']}" if meta.get("ch") is not None else "ch=-"
    rssi_s = f"{meta['rssi']} dBm" if meta.get("rssi") is not None else "-"
    pid_s = f"pid={meta['pid']}" if meta.get("pid") is not None else "pid=-"
    ck_s = "OK" if dec["cksum_ok"] else "BAD"
    kind = dec["kind"]
    f = dec["fields"]

    if kind == "ack":
        body = "ACK (dongle -> device)"
    elif kind == "mouse":
        btns = ",".join(f["buttons"]) if f["buttons"] else "none"
        body = f"MOUSE dx={f['dx']:+d} dy={f['dy']:+d} btn={btns}"
        if f["vscroll"] or f["hscroll"]:
            body += f" scroll=({f['vscroll']:+d},{f['hscroll']:+d})"
    elif kind == "keepalive":
        body = f"KEEPALIVE timeout={f['timeout_ms']}ms"
    elif kind == "set_keepalive":
        body = f"SET_KEEPALIVE timeout={f['timeout_ms']}ms"
    elif kind == "keyboard":
        body = f"KEYBOARD mod={f['modifier']} keys={f['keys']}"
    elif kind == "keyboard_enc":
        body = f"KEYBOARD_ENC {f['data']}"
    elif kind == "pairing":
        body = f"PAIRING {f['data']}"
    elif kind == "hidpp":
        body = f"HID++ {dec['frame_type']} {f['data']}"
    else:
        body = f"UNKNOWN {dec['frame_type']} {payload.hex().upper()}"

    if compact:
        return f"{ch_s} {rssi_s} {pid_s} ck={ck_s} | {body}"
    addr_s = meta.get("addr") or "-"
    return f"[{kind.upper()}] {addr_s} {ch_s} rssi={rssi_s} {pid_s} ck={ck_s} | {body}"


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Decode Logitech Unifying ESB payloads piped from nordic_sb_decode.py."
    )
    p.add_argument("files", nargs="*", help="Input files to decode (default: stdin)")
    p.add_argument("--valid-cksum", action="store_true", help="Only emit frames passing Unifying checksum")
    p.add_argument("--hide-ack", action="store_true", help="Suppress empty dongle Auto-ACK frames")
    p.add_argument("--out", choices=["pretty", "compact", "json"], default="pretty", help="Output format")
    return p


def main(argv=None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        for line in iter_lines(args.files):
            meta = parse_input_line(line)
            if meta is None:
                continue
            try:
                payload = bytes.fromhex(meta["payload"])
            except ValueError:
                continue

            dec = decode_unifying_payload(payload)
            if args.hide_ack and dec["kind"] == "ack":
                continue
            if args.valid_cksum and not dec["cksum_ok"]:
                continue

            if args.out == "json":
                out_obj = {
                    "type": "unifying",
                    "ch": meta.get("ch"),
                    "rssi": meta.get("rssi"),
                    "addr": meta.get("addr"),
                    "pid": meta.get("pid"),
                    **dec,
                    "payload": payload.hex().upper(),
                }
                sys.stdout.write(json.dumps(out_obj, separators=(",", ":")) + "\n")
            else:
                sys.stdout.write(format_line(meta, dec, payload, compact=(args.out == "compact")) + "\n")
            sys.stdout.flush()
    except BrokenPipeError:
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
