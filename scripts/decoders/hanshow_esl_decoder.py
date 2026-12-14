#!/usr/bin/env python3
"""
hanshow_esl_decoder.py -- Decoder for Hanshow Gen3/Gen4 ESL uplink packets.

Reads 26-byte decoded ESL uplink frames from stdin or one or more capture files:
  - bitrep_decode.py JSONL ({"type":"decoded",...,"hex":"..."})
  - sniffer_ctl.py / gfsk_sniffer JSONL ({"type":"pkt",...,"hex":"..."})
  - bitrep_decode.py --out text ("DEC ...") or plain "PKT ..." lines
  - Raw hex lines (e.g. bitrep_decode.py --out hex)

Decodes all known ESL-to-AP uplink opcodes (Gen4: 0x91, 0x8A, 0x93, 0x94, 0x96,
0x97, 0x98, 0x99, 0x51, 0x52, 0x70, 0x71; Gen3: 0x81, 0x82, 0x84, 0x86, 0x8F).
"""

import argparse
import json
import sys
from typing import Any, Dict, Iterator, List, Optional, Set


OTA_ERROR_DESCS = {
    0x00: "OK",
    0x03: "Malformed TLV opcode",
    0x11: "Page empty / not populated",
    0x1A: "Unsupported image mode",
    0x1B: "Invalid slot or out of flash space",
    0x1F: "Image checksum / flash verify mismatch",
    0x20: "GZIP decompress / block size error",
    0x22: "NFC payload format error",
    0x24: "Display panel mismatch",
    0x26: "EPD LUT load error",
    0x28: "EPD waveform load error",
    0x29: "EPD init / power error",
    0x2A: "EPD refresh timeout",
}

EVENT_SUBTYPES = {
    0x03: "Task Status",
    0x04: "Battery Report",
    0x06: "OTA Missing-Chunk Report",
    0x08: "Event Status 0x08",
    0x09: "Event Status 0x09",
    0x0C: "State Event",
    0x81: "NFC Fast-Bind (payload)",
    0x82: "NFC Fast-Bind (short)",
}

G3_CHECKIN_OPCODES = {0x81, 0x82, 0x8F}
G3_OTHER_OPCODES = {0x84, 0x86}
G3_OPCODES = G3_CHECKIN_OPCODES | G3_OTHER_OPCODES


def crc16_ccitt(data: bytes, seed: int = 0x0000) -> int:
    c = seed & 0xFFFF
    for b in data:
        c ^= b << 8
        for _ in range(8):
            if c & 0x8000:
                c = ((c << 1) ^ 0x1021) & 0xFFFF
            else:
                c = (c << 1) & 0xFFFF
    return c


def g4_appcrc_ok(p: bytes) -> bool:
    if len(p) < 26:
        return False
    s1 = crc16_ccitt(p[:24], 0x0000)
    s2 = crc16_ccitt(p[1:5], s1)
    return p[24] == (s2 & 0xFF) and p[25] == ((s2 >> 8) & 0xFF)


def g3_appcrc_ok(p: bytes) -> bool:
    if len(p) < 26:
        return False
    s1 = crc16_ccitt(p[:24], 0x0000)
    s2 = crc16_ccitt(p[4:8], s1)
    return p[24] == (s2 & 0xFF) and p[25] == ((s2 >> 8) & 0xFF)


def hw_model_name(hw_prof: int) -> str:
    panel_id = (hw_prof >> 16) & 0xFFFF
    if panel_id == 0x0C61:
        return '1.54" BWRY'
    if panel_id == 0x0C5B:
        return '2.66" BWRY'
    if panel_id == 0x0C86:
        return '4.20" BWRY'
    return "Nebular ESL"


def fmt_mac(b: bytes) -> str:
    return ":".join(f"{x:02X}" for x in b)


def fmt_hex_spaced(b: bytes) -> str:
    return " ".join(f"{x:02X}" for x in b)


def safe_ascii(b: int) -> str:
    return chr(b) if 0x20 <= b < 0x7F else "."


def to_s8(b: int) -> int:
    return b - 256 if b >= 128 else b


def u16_le(p: bytes, off: int) -> int:
    return p[off] | (p[off + 1] << 8)


def u32_le(p: bytes, off: int) -> int:
    return p[off] | (p[off + 1] << 8) | (p[off + 2] << 16) | (p[off + 3] << 24)


def decode_esl_frame(p: bytes) -> Dict[str, Any]:
    """Decode a single 26-byte ESL uplink frame into a structured dictionary."""
    if not p:
        return {
            "family": "unknown",
            "opcode": None,
            "name": "Empty Frame",
            "tag_id": None,
            "app_crc_ok": False,
            "fields": {},
        }

    op = p[0]
    if len(p) < 26:
        return {
            "family": "unknown",
            "opcode": op,
            "name": f"Short Frame (0x{op:02X}, {len(p)} B)",
            "tag_id": None,
            "app_crc_ok": False,
            "fields": {"len": len(p)},
        }

    # --- Gen3 (G3) uplinks ---
    if op in G3_CHECKIN_OPCODES:
        src = {
            0x81: "autonomous heartbeat",
            0x82: "variant",
            0x8F: "NFC-triggered",
        }[op]
        tag_id = fmt_mac(p[4:8])
        product = f"{safe_ascii(p[1])}{safe_ascii(p[2])} v{p[3]:02X}"
        return {
            "family": "G3",
            "opcode": op,
            "name": f"G3 Tag Check-In ({src})",
            "tag_id": tag_id,
            "app_crc_ok": g3_appcrc_ok(p),
            "fields": {
                "trigger": src,
                "product": product,
                "marker": f"0x{p[19]:02X}",
                "marker_ok": p[19] == 0x3E,
                "status": fmt_hex_spaced(p[8:12]),
                "telemetry": fmt_hex_spaced(p[12:19]),
                "trailer": fmt_hex_spaced(p[20:24]),
            },
        }

    if op in G3_OTHER_OPCODES:
        kind = "G3 Registration Uplink" if op == 0x84 else "G3 Capability Uplink"
        return {
            "family": "G3",
            "opcode": op,
            "name": kind,
            "tag_id": fmt_mac(p[4:8]),
            "app_crc_ok": g3_appcrc_ok(p),
            "fields": {},
        }

    # --- Gen4 (Nebular / Nebular Pro) uplinks ---
    tag_id = fmt_mac(p[1:5])
    crc_ok = g4_appcrc_ok(p)

    if op == 0x91:
        slot = p[9] | ((p[10] & 0x0F) << 8)
        batt = (p[10] >> 4) & 0x0F
        hw_prof = u32_le(p, 20)
        return {
            "family": "G4",
            "opcode": op,
            "name": "Tag Check-In",
            "tag_id": tag_id,
            "app_crc_ok": crc_ok,
            "fields": {
                "gw": fmt_mac(p[5:8]),
                "state": f"0x{p[8]:02X}",
                "model": hw_model_name(hw_prof),
                "model_hex": fmt_hex_spaced(p[20:24]),
                "slot": slot,
                "batt": batt,
                "batt_max": 15,
                "ch": p[11],
                "bcn_ch": p[12],
                "mask_idx": p[13],
                "temp_c": to_s8(p[14]),
                "build": f"0x{p[15]:02X}",
                "mark": safe_ascii(p[16]),
                "fw": fmt_hex_spaced(p[17:20]),
            },
        }

    if op == 0x8A:
        bcn_rssi = None if p[6] == 0xFF else -p[6]
        return {
            "family": "G4",
            "opcode": op,
            "name": "Periodic Diagnostic Check-In",
            "tag_id": tag_id,
            "app_crc_ok": crc_ok,
            "fields": {
                "bcn_rssi_dbm": bcn_rssi,
                "ota_loss_pct": p[7],
                "last_err": f"0x{p[8]:02X}",
                "temp_c": to_s8(p[9]),
                "resyncs": p[10],
            },
        }

    if op in (0x93, 0x96, 0x99):
        kind = {
            0x93: "Association Request",
            0x96: "Re-Association Request",
            0x99: "Roaming Request",
        }[op]
        slot = p[6] | ((p[7] & 0x0F) << 8)
        batt = (p[7] >> 5) & 0x07
        hw_prof = u32_le(p, 17)
        return {
            "family": "G4",
            "opcode": op,
            "name": kind,
            "tag_id": tag_id,
            "app_crc_ok": crc_ok,
            "fields": {
                "seq": f"0x{p[5]:02X}",
                "slot": slot,
                "batt": batt,
                "batt_max": 7,
                "ch": p[8],
                "state": f"0x{p[9]:02X}",
                "aux": fmt_hex_spaced(p[10:12]),
                "gw": fmt_mac(p[12:15]),
                "bcn_ch": p[15],
                "mask_idx": p[16],
                "model": hw_model_name(hw_prof),
                "model_hex": fmt_hex_spaced(p[17:21]),
                "fw": fmt_hex_spaced(p[21:24]),
            },
        }

    if op == 0x94:
        slot = p[6] | ((p[7] & 0x0F) << 8)
        batt = (p[7] >> 4) & 0x0F
        return {
            "family": "G4",
            "opcode": op,
            "name": "Fast-Poll / Assoc Status",
            "tag_id": tag_id,
            "app_crc_ok": crc_ok,
            "fields": {
                "seq": f"0x{p[5]:02X}",
                "slot": slot,
                "batt": batt,
                "batt_max": 15,
                "ch": p[8],
                "state": f"0x{p[9]:02X}",
                "flags": f"0x{p[10]:02X}",
                "bcd_id": p[11:15].hex().upper(),
                "gw": fmt_mac(p[15:19]),
                "bcn_ch": p[19],
                "mask_idx": p[20],
                "mark": fmt_hex_spaced(p[21:23]),
            },
        }

    if op == 0x97:
        slot = p[6] | ((p[7] & 0x0F) << 8)
        batt = (p[7] >> 5) & 0x07
        hw_prof = u32_le(p, 16)
        return {
            "family": "G4",
            "opcode": op,
            "name": "Sync / Retry Request",
            "tag_id": tag_id,
            "app_crc_ok": crc_ok,
            "fields": {
                "seq": f"0x{p[5]:02X}",
                "slot": slot,
                "batt": batt,
                "batt_max": 7,
                "ch": p[8],
                "state": f"0x{p[9]:02X}",
                "aux": f"0x{p[10]:02X}",
                "gw": fmt_mac(p[11:14]),
                "bcn_ch": p[14],
                "mask_idx": p[15],
                "model": hw_model_name(hw_prof),
                "model_hex": fmt_hex_spaced(p[16:20]),
                "fw": fmt_hex_spaced(p[20:23]),
                "sync_cnt": p[23],
            },
        }

    if op == 0x98:
        slot = p[6] | ((p[7] & 0x0F) << 8)
        tgt_slot = p[10] | ((p[11] & 0x0F) << 8)
        return {
            "family": "G4",
            "opcode": op,
            "name": "Neighbor / Channel Report",
            "tag_id": tag_id,
            "app_crc_ok": crc_ok,
            "fields": {
                "seq": f"0x{p[5]:02X}",
                "slot": slot,
                "ch": p[8],
                "state": f"0x{p[9]:02X}",
                "target_slot": tgt_slot,
                "target_ch": p[12],
            },
        }

    if op in (0x51, 0x52):
        slot = p[7] | ((p[8] & 0x0F) << 8)
        batt = (p[8] >> 4) & 0x0F
        subtype = p[10]
        sub_name = EVENT_SUBTYPES.get(subtype, "Unknown Subtype")
        fields: Dict[str, Any] = {
            "seq": f"0x{p[5]:02X}",
            "state": f"0x{p[6]:02X}",
            "slot": slot,
            "batt": batt,
            "batt_max": 15,
            "ch": p[9],
            "subtype": f"0x{subtype:02X}",
            "subtype_name": sub_name,
        }
        if subtype == 0x03:
            fields["status_code"] = f"0x{p[11]:02X}"
            fields["status_desc"] = OTA_ERROR_DESCS.get(p[12], "Unknown tag error") if p[11] == 0x00 and p[12] != 0x00 else OTA_ERROR_DESCS.get(p[11], "Unknown tag error")
            fields["detail"] = f"0x{p[12]:02X}"
            if p[12] in OTA_ERROR_DESCS:
                fields["detail_desc"] = OTA_ERROR_DESCS[p[12]]
        elif subtype == 0x04:
            fields["batt_adc"] = p[11]
        elif subtype == 0x06:
            fields["session"] = f"0x{p[11]:02X}"
            fields["start_idx"] = u16_le(p, 12)
            fields["end_idx"] = u16_le(p, 14)
            fields["mask"] = fmt_hex_spaced(p[16:24])
        elif subtype in (0x08, 0x09):
            fields["param"] = u16_le(p, 11)
            fields["flag"] = f"0x{p[13]:02X}"
        elif subtype == 0x0C:
            fields["value"] = f"0x{p[13]:02X}"
        elif subtype in (0x81, 0x82):
            fields["session"] = fmt_hex_spaced(p[11:13])
            if subtype == 0x81:
                fields["bind_data"] = fmt_hex_spaced(p[13:24])

        return {
            "family": "G4",
            "opcode": op,
            "name": f"{sub_name} (Sub 0x{subtype:02X})",
            "tag_id": tag_id,
            "app_crc_ok": crc_ok,
            "fields": fields,
        }

    if op in (0x70, 0x71):
        slot = p[19] | ((p[20] & 0x0F) << 8)
        batt = (p[20] >> 4) & 0x0F
        data_len = u16_le(p, 12)
        fields = {
            "seq": f"0x{p[5]:02X}",
            "data_ch": p[6],
            "len": data_len,
            "key": fmt_hex_spaced(p[15:19]),
            "slot": slot,
            "batt": batt,
            "batt_max": 15,
            "ch": p[21],
        }
        if op == 0x70:
            fields["upload_type"] = f"0x{p[7]:02X}"
        else:
            fields["status"] = f"0x{p[7]:02X}"
            fields["slot_type"] = fmt_hex_spaced(p[8:10])
            fields["offset"] = fmt_hex_spaced(p[10:12])
            fields["flags"] = f"0x{p[14]:02X}"

        return {
            "family": "G4",
            "opcode": op,
            "name": "Upload Request" if op == 0x70 else "Upload ACK",
            "tag_id": tag_id,
            "app_crc_ok": crc_ok,
            "fields": fields,
        }

    return {
        "family": "unknown",
        "opcode": op,
        "name": f"Unknown Opcode 0x{op:02X}",
        "tag_id": tag_id,
        "app_crc_ok": crc_ok,
        "fields": {},
    }


def format_dt(dt_us: Optional[int]) -> str:
    if dt_us is None:
        return "-"
    if dt_us >= 1000:
        return f"{dt_us // 1000}.{dt_us % 1000:03d} ms"
    return f"{dt_us} us"


def format_pretty(pkt_idx: int, meta: Dict[str, Any], dec: Dict[str, Any], raw: bytes) -> str:
    lines: List[str] = []
    op = dec["opcode"]
    op_str = f"0x{op:02X}" if op is not None else "NONE"
    crc_str = "OK" if dec["app_crc_ok"] else "FAIL"

    hdr_parts = [f"PKT #{pkt_idx}"]
    if meta.get("dt_us") is not None:
        hdr_parts.append(f"dt={format_dt(meta['dt_us'])}")
    if meta.get("rssi") is not None:
        hdr_parts.append(f"RSSI: {meta['rssi']} dBm")
    if meta.get("bit_errors") is not None:
        hdr_parts.append(f"BitErrs: {meta['bit_errors']}")
    hdr_parts.append(f"AppCRC: {crc_str}")

    lines.append("=" * 64)
    lines.append(" | ".join(hdr_parts))
    lines.append(f"  [{dec['family']}] {op_str} {dec['name']}")

    f = dec["fields"]
    if op == 0x91:
        lines.append(
            f"    Tag ID : {dec['tag_id']} | GW: {f['gw']} | State: {f['state']}"
        )
        lines.append(
            f"    Model  : {f['model']} ({f['model_hex']}) | Slot: {f['slot']} | "
            f"Batt: {f['batt']}/15 | Ch: {f['ch']}"
        )
        lines.append(
            f"    BcnCh  : {f['bcn_ch']} | MaskIdx: {f['mask_idx']} | Temp: {f['temp_c']} C | "
            f"Build: {f['build']} | Mark: '{f['mark']}' | FW: {f['fw']}"
        )
    elif op == 0x8A:
        rssi_s = "unsynced" if f["bcn_rssi_dbm"] is None else f"{f['bcn_rssi_dbm']} dBm"
        lines.append(f"    Tag ID : {dec['tag_id']}")
        lines.append(
            f"    BcnRSSI: {rssi_s} | OTALoss: {f['ota_loss_pct']}% | "
            f"LastErr: {f['last_err']} | Temp: {f['temp_c']} C | Resyncs: {f['resyncs']}"
        )
    elif op in (0x93, 0x96, 0x99):
        lines.append(
            f"    Tag ID : {dec['tag_id']} | Seq: {f['seq']} | Slot: {f['slot']} | "
            f"Batt: {f['batt']}/7 | Ch: {f['ch']}"
        )
        lines.append(
            f"    State  : {f['state']} | Aux: {f['aux']} | GW: {f['gw']} | "
            f"BcnCh: {f['bcn_ch']} | MaskIdx: {f['mask_idx']}"
        )
        lines.append(f"    Model  : {f['model']} ({f['model_hex']}) | FW: {f['fw']}")
    elif op == 0x94:
        lines.append(
            f"    Tag ID : {dec['tag_id']} | Seq: {f['seq']} | Slot: {f['slot']} | "
            f"Batt: {f['batt']}/15 | Ch: {f['ch']}"
        )
        lines.append(
            f"    State  : {f['state']} | Flags: {f['flags']} | BCD ID: {f['bcd_id']} | GW: {f['gw']}"
        )
        lines.append(
            f"    BcnCh  : {f['bcn_ch']} | MaskIdx: {f['mask_idx']} | Mark: {f['mark']}"
        )
    elif op == 0x97:
        lines.append(
            f"    Tag ID : {dec['tag_id']} | Seq: {f['seq']} | Slot: {f['slot']} | "
            f"Batt: {f['batt']}/7 | Ch: {f['ch']}"
        )
        lines.append(
            f"    State  : {f['state']} | Aux: {f['aux']} | GW: {f['gw']} | "
            f"BcnCh: {f['bcn_ch']} | MaskIdx: {f['mask_idx']} | Sync: {f['sync_cnt']}"
        )
        lines.append(f"    Model  : {f['model']} ({f['model_hex']}) | FW: {f['fw']}")
    elif op == 0x98:
        lines.append(
            f"    Tag ID : {dec['tag_id']} | Seq: {f['seq']} | Slot: {f['slot']} | "
            f"Ch: {f['ch']} | State: {f['state']}"
        )
        lines.append(f"    Target : Slot {f['target_slot']} | Ch {f['target_ch']}")
    elif op in (0x51, 0x52):
        lines.append(
            f"    Tag ID : {dec['tag_id']} | Seq: {f['seq']} | State: {f['state']} | "
            f"Slot: {f['slot']} | Batt: {f['batt']}/15 | Ch: {f['ch']}"
        )
        sub = f["subtype"]
        if sub == "0x03":
            desc = f.get("detail_desc") or f.get("status_desc") or ""
            lines.append(f"    Status : Code {f['status_code']} | Detail {f['detail']} ({desc})")
        elif sub == "0x04":
            lines.append(f"    Battery: ADC 0x{f['batt_adc']:02X} ({f['batt_adc']})")
        elif sub == "0x06":
            lines.append(
                f"    OTA    : Sess {f['session']} | Range {f['start_idx']}..{f['end_idx']} | Mask: {f['mask']}"
            )
        elif sub in ("0x08", "0x09"):
            lines.append(f"    Event  : Param 0x{f['param']:04X} ({f['param']}) | Flag {f['flag']}")
        elif sub == "0x0C":
            lines.append(f"    Event  : Value {f['value']}")
        elif sub in ("0x81", "0x82"):
            extra = f" | Data: {f['bind_data']}" if "bind_data" in f else ""
            lines.append(f"    Bind   : Session {f['session']}{extra}")
    elif op in (0x70, 0x71):
        lines.append(
            f"    Tag ID : {dec['tag_id']} | Seq: {f['seq']} | Slot: {f['slot']} | "
            f"Batt: {f['batt']}/15 | Ch: {f['ch']}"
        )
        if op == 0x70:
            lines.append(
                f"    Upload : DataCh {f['data_ch']} | Type {f['upload_type']} | "
                f"Len {f['len']} | Key {f['key']}"
            )
        else:
            lines.append(
                f"    Upload : DataCh {f['data_ch']} | St {f['status']} | Slot/Type {f['slot_type']} | "
                f"Off {f['offset']} | Len {f['len']} | Flg {f['flags']} | Key {f['key']}"
            )
    elif op in G3_CHECKIN_OPCODES:
        mk = "'>' (G3 OK)" if f["marker_ok"] else "(UNEXPECTED)"
        lines.append(f"    Tag ID : {dec['tag_id']} | Product: {f['product']}")
        lines.append(f"    Marker : {f['marker']} {mk} | Status: {f['status']}")
        lines.append(f"    Telem  : {f['telemetry']} | Trailer: {f['trailer']}")

    lines.append(f"    HEX    : {fmt_hex_spaced(raw)}")
    return "\n".join(lines)


def format_compact(meta: Dict[str, Any], dec: Dict[str, Any], raw: bytes) -> str:
    op = dec["opcode"]
    op_str = f"0x{op:02X}" if op is not None else "NONE"
    crc_s = "OK" if dec["app_crc_ok"] else "BAD"
    rssi_s = f"{meta['rssi']}dBm" if meta.get("rssi") is not None else "-"
    tag_s = dec["tag_id"] or "-"
    f = dec["fields"]

    detail = dec["name"]
    if op == 0x91:
        detail = f"slot={f['slot']} ch={f['ch']} batt={f['batt']}/15 temp={f['temp_c']}C {f['model']}"
    elif op == 0x8A:
        bcn = "unsynced" if f["bcn_rssi_dbm"] is None else f"{f['bcn_rssi_dbm']}dBm"
        detail = f"bcn={bcn} loss={f['ota_loss_pct']}% err={f['last_err']} temp={f['temp_c']}C"
    elif op in (0x51, 0x52):
        detail = f"sub={f['subtype']}({f['subtype_name']}) seq={f['seq']} ch={f['ch']}"
        if f["subtype"] == "0x03":
            detail += f" code={f['status_code']} det={f['detail']}"
    elif op in (0x93, 0x96, 0x97, 0x99):
        detail = f"{dec['name']} seq={f['seq']} slot={f['slot']} ch={f['ch']} {f['model']}"
    elif op == 0x94:
        detail = f"seq={f['seq']} slot={f['slot']} ch={f['ch']} bcd={f['bcd_id']}"
    elif op in G3_CHECKIN_OPCODES:
        detail = f"G3({f['trigger']}) prod={f['product']}"

    return f"[{dec['family']}] {op_str} {tag_s} rssi={rssi_s} crc={crc_s} | {detail} | {raw.hex().upper()}"


def parse_input_line(line: str) -> Optional[Dict[str, Any]]:
    """Accept bitrep_decode JSONL, sniffer_ctl JSONL, DEC/PKT text, or raw hex."""
    s = line.strip()
    if not s or s.startswith("#"):
        return None

    if s.startswith("{"):
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            return None
        if obj.get("type") not in ("decoded", "pkt") or "hex" not in obj:
            return None
        return {
            "ts_us": obj.get("ts_us"),
            "dt_us": obj.get("dt_us"),
            "rssi": obj.get("rssi"),
            "hw_crc": obj.get("crc"),
            "bit_errors": obj.get("bit_errors"),
            "hex": obj["hex"],
        }

    if s.startswith("DEC "):
        parts = s.split()
        meta: Dict[str, Any] = {}
        hex_str = None
        for tok in parts[1:]:
            if tok.startswith("ts="):
                meta["ts_us"] = int(tok[3:])
            elif tok.startswith("dt="):
                meta["dt_us"] = int(tok[3:])
            elif tok.startswith("rssi="):
                meta["rssi"] = int(tok[5:])
            elif tok.startswith("errs="):
                meta["bit_errors"] = int(tok[5:])
            elif "=" not in tok:
                hex_str = tok
        if hex_str:
            meta["hex"] = hex_str
            return meta
        return None

    if s.startswith("PKT "):
        parts = s.split()
        if len(parts) >= 7:
            try:
                return {
                    "ts_us": int(parts[1]),
                    "dt_us": int(parts[2]),
                    "rssi": int(parts[3]),
                    "hw_crc": int(parts[4]),
                    "bit_errors": None,
                    "hex": parts[6],
                }
            except ValueError:
                return None
        return None

    # Fallback: plain hex line (with or without spaces)
    cleaned = s.replace(" ", "").replace(":", "")
    if len(cleaned) >= 2 and len(cleaned) % 2 == 0:
        try:
            bytes.fromhex(cleaned)
            return {
                "ts_us": None,
                "dt_us": None,
                "rssi": None,
                "hw_crc": None,
                "bit_errors": None,
                "hex": cleaned,
            }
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


def normalize_tag_filter(tag: str) -> str:
    cleaned = tag.strip().replace(":", "").replace("-", "").upper()
    if len(cleaned) != 8:
        raise ValueError("Tag ID must be 8 hex chars (e.g. 01:02:03:04 or 01020304)")
    bytes.fromhex(cleaned)
    return ":".join(cleaned[i:i + 2] for i in range(0, 8, 2))


def parse_opcode_filter(spec: str) -> Set[int]:
    ops: Set[int] = set()
    for part in spec.split(","):
        tok = part.strip()
        if not tok:
            continue
        ops.add(int(tok, 16) if tok.lower().startswith("0x") else int(tok, 16))
    return ops


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Decode Hanshow Gen3/Gen4 ESL uplink packets from stdin or capture files."
    )
    p.add_argument("files", nargs="*", help="Input files to decode (default: stdin)")
    p.add_argument(
        "--out",
        choices=["pretty", "compact", "json"],
        default="pretty",
        help="Output format (default: pretty)",
    )
    p.add_argument(
        "--valid-crc",
        action="store_true",
        help="Only emit packets that pass the two-stage G4/G3 application CRC",
    )
    p.add_argument(
        "--tag",
        type=str,
        default=None,
        help="Filter by Tag ID (e.g. 01:02:03:04 or 01020304)",
    )
    p.add_argument(
        "--opcode",
        type=str,
        default=None,
        help="Comma-separated hex opcodes to include (e.g. 0x91,0x8A,0x52)",
    )
    return p


def main(argv=None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    tag_filter: Optional[str] = None
    if args.tag:
        try:
            tag_filter = normalize_tag_filter(args.tag)
        except ValueError as exc:
            parser.error(f"--tag: {exc}")

    op_filter: Optional[Set[int]] = None
    if args.opcode:
        try:
            op_filter = parse_opcode_filter(args.opcode)
        except ValueError as exc:
            parser.error(f"--opcode: {exc}")

    pkt_idx = 0
    try:
        for line in iter_lines(args.files):
            meta = parse_input_line(line)
            if meta is None:
                continue
            try:
                raw = bytes.fromhex(meta["hex"])
            except ValueError:
                continue

            dec = decode_esl_frame(raw)

            if args.valid_crc and not dec["app_crc_ok"]:
                continue
            if tag_filter and dec["tag_id"] != tag_filter:
                continue
            if op_filter is not None and dec["opcode"] not in op_filter:
                continue

            pkt_idx += 1
            if args.out == "json":
                out_obj = {
                    "type": "esl_uplink",
                    "family": dec["family"],
                    "opcode": f"0x{dec['opcode']:02X}" if dec["opcode"] is not None else None,
                    "name": dec["name"],
                    "tag_id": dec["tag_id"],
                    "app_crc_ok": dec["app_crc_ok"],
                    "ts_us": meta.get("ts_us"),
                    "dt_us": meta.get("dt_us"),
                    "rssi": meta.get("rssi"),
                    "bit_errors": meta.get("bit_errors"),
                    "fields": dec["fields"],
                    "hex": raw.hex().upper(),
                }
                sys.stdout.write(json.dumps(out_obj, separators=(",", ":")) + "\n")
            elif args.out == "compact":
                sys.stdout.write(format_compact(meta, dec, raw) + "\n")
            else:
                sys.stdout.write(format_pretty(pkt_idx, meta, dec, raw) + "\n")
            sys.stdout.flush()
    except BrokenPipeError:
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
