#!/usr/bin/env python3
"""
sniffer_ctl.py -- Serial CLI controller and pipe-friendly stream runner for gfsk_sniffer.

Configures a TLSR8258 running gfsk_sniffer.bin over UART (default 921600 8N1),
starts passive capture, streams cfg/pkt records unbuffered to stdout, and
optionally tees them to a capture file. Status/error records are routed to stderr
so downstream pipes remain clean.
"""

import argparse
import json
import signal
import sys
import time

try:
    import serial
except ImportError:
    serial = None


def parse_len_spec(spec: str) -> str:
    """Validate and normalize --len spec into a firmware CLI command."""
    s = spec.strip().lower()
    if s == "var":
        return "len var"
    if s == "hdr1":
        return "len hdr1"
    if s.startswith("hdr1:"):
        val = int(s.split(":", 1)[1])
        if not (1 <= val <= 240):
            raise ValueError("hdr1 max length must be 1..240")
        return f"len hdr1 {val}"
    if s.startswith("raw:"):
        val = int(s.split(":", 1)[1])
        if not (1 <= val <= 240):
            raise ValueError("raw length must be 1..240")
        return f"len raw {val}"
    raise ValueError("expected var, hdr1, hdr1:<1..240>, or raw:<1..240>")


def parse_sweep_spec(spec: str) -> tuple:
    """Parse --sweep <start:end> (or start-end) into (start_ch, end_ch)."""
    sep = ":" if ":" in spec else "-"
    parts = spec.strip().split(sep)
    if len(parts) != 2:
        raise ValueError("expected <start>:<end> (e.g. 0:160)")
    s_ch, e_ch = int(parts[0]), int(parts[1])
    if not (0 <= s_ch <= e_ch <= 160):
        raise ValueError("channels must satisfy 0 <= start <= end <= 160")
    return s_ch, e_ch


def classify_line(line: str) -> str:
    """Return 'stream' for cfg/pkt lines, 'meta' for info/err/other lines."""
    if line.startswith("{"):
        try:
            obj = json.loads(line)
            t = obj.get("type")
            if t in ("cfg", "pkt"):
                return "stream"
            return "meta"
        except json.JSONDecodeError:
            return "meta"
    if line.startswith("PKT ") or line.startswith("# CFG "):
        return "stream"
    return "meta"


def send_cmd(ser, cmd: str, delay: float = 0.03) -> None:
    ser.write((cmd + "\n").encode("ascii"))
    ser.flush()
    if delay > 0:
        time.sleep(delay)


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Configure and stream raw 2.4 GHz GFSK packets from gfsk_sniffer."
    )
    p.add_argument("-p", "--port", required=True, help="Serial port (e.g. /dev/ttyACM0)")
    p.add_argument("-b", "--baud", type=int, default=921600, help="Baud rate (default: 921600)")
    p.add_argument("--rate", choices=["250k", "500k", "1m", "2m"], help="GFSK data rate")

    freq_group = p.add_mutually_exclusive_group()
    freq_group.add_argument("--ch", type=int, help="RF channel 0..160 (2400.0 + ch*0.5 MHz)")
    freq_group.add_argument("--freq", type=str, help="RF frequency 2400..2480[.0|.5] MHz")
    freq_group.add_argument("--sweep", type=str, help="Sweep channel range <start:end> (0..160)")

    p.add_argument("--dwell", type=int, default=100, help="Sweep dwell per channel in ms (5..60000, default: 100)")
    p.add_argument("--step", type=int, default=1, help="Sweep channel step (1..10, default: 1 = 0.5 MHz)")
    p.add_argument("--lock", action="store_true", help="Lock onto traffic with adjacent-channel peak-RSSI refinement")
    p.add_argument("--crc-only", action="store_true", help="Only trigger sweep lock on HW-CRC-valid packets")
    p.add_argument("--hits", type=int, default=1, help="Minimum hits on a channel to trigger lock (default: 1)")
    p.add_argument("--hold", type=int, default=0, help="Auto-resume sweep after N ms of silence while locked (0=stay locked)")

    sync_group = p.add_mutually_exclusive_group()
    sync_group.add_argument("--sync", type=str, help="2-5B sync word in raw Telink register order (4, 6, 8, or 10 hex)")
    sync_group.add_argument("--sync-msb", type=str, help="2-5B sync word in MSB-first wire order (4, 6, 8, or 10 hex)")

    p.add_argument("--mode", choices=["telink", "nordic", "esb"], help="Radio preset (sets pn/preamble/len defaults)")
    p.add_argument("--preamble", type=int, help="Preamble length in bytes (1..16; default 4, Nordic 1)")
    p.add_argument(
        "--promisc",
        nargs="?",
        const="aa",
        choices=["aa", "55"],
        help="Promiscuous Nordic capture preset (2B AAAA/5555 sync + raw:48; combine with --prefix)",
    )
    p.add_argument("--prefix", type=str, help="Optional 1-2 byte MSB hex address prefix for --promisc (e.g. C2 or E7E7)")

    p.add_argument(
        "--len",
        dest="len_spec",
        type=str,
        help="Framing mode: var, hdr1, hdr1:<1..240>, or raw:<1..240>",
    )
    p.add_argument("--thresh", type=int, help="Correlator threshold bits (8..40)")
    p.add_argument("--pn", choices=["on", "off"], help="Hardware whitening (default: off)")
    p.add_argument("--fmt", choices=["json", "text"], help="Output format (default: json)")
    p.add_argument("--clear", action="store_true", help="Reset counters and timestamp origin")
    p.add_argument("--no-start", action="store_true", help="Configure without sending 'start'")
    p.add_argument("--stop-on-exit", action="store_true", help="Send 'stop' when exiting")
    p.add_argument("-o", "--out", type=str, help="Optional file path to tee cfg/pkt output")
    return p


def main(argv=None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if serial is None:
        print("Error: pyserial is required (pip install pyserial)", file=sys.stderr)
        return 1

    cmds = []
    if args.fmt:
        cmds.append(f"fmt {args.fmt}")
    if args.mode:
        cmds.append(f"mode {args.mode}")
    elif args.promisc:
        cmds.append("mode nordic")
    if args.preamble is not None:
        if not (1 <= args.preamble <= 16):
            parser.error("--preamble must be 1..16")
        cmds.append(f"preamble {args.preamble}")
    if args.rate:
        cmds.append(f"rate {args.rate}")
    if args.ch is not None:
        if not (0 <= args.ch <= 160):
            parser.error("--ch must be between 0 and 160")
        cmds.append(f"ch {args.ch}")
    elif args.freq is not None:
        cmds.append(f"freq {args.freq}")
    if args.sync:
        cmds.append(f"sync {args.sync}")
    elif args.sync_msb:
        cmds.append(f"sync msb {args.sync_msb}")
    elif args.promisc:
        lead = "AA" if args.promisc == "aa" else "55"
        if args.prefix:
            pref = args.prefix.strip().upper()
            if pref.startswith("0X"):
                pref = pref[2:]
            if len(pref) not in (2, 4):
                parser.error("--prefix must be 1 or 2 bytes (2 or 4 hex chars)")
            try:
                bytes.fromhex(pref)
            except ValueError:
                parser.error("--prefix must be valid hex")
            cmds.append(f"sync msb {lead}{pref}")
        else:
            cmds.append(f"sync msb {lead}{lead}")
    if args.len_spec:
        try:
            cmds.append(parse_len_spec(args.len_spec))
        except ValueError as exc:
            parser.error(f"--len: {exc}")
    elif args.promisc:
        cmds.append("len raw 48")
    if args.thresh is not None:
        cmds.append(f"thresh {args.thresh}")
    if args.pn:
        cmds.append(f"pn {args.pn}")
    if args.clear:
        cmds.append("clear")

    if args.sweep:
        try:
            s_ch, e_ch = parse_sweep_spec(args.sweep)
        except ValueError as exc:
            parser.error(f"--sweep: {exc}")
        if not (5 <= args.dwell <= 60000):
            parser.error("--dwell must be 5..60000 ms")
        if not (1 <= args.step <= 10):
            parser.error("--step must be 1..10")
        if not (1 <= args.hits <= 1000):
            parser.error("--hits must be 1..1000")
        if not (0 <= args.hold <= 60000):
            parser.error("--hold must be 0..60000 ms")
        sw_parts = [f"sweep {s_ch} {e_ch}", f"dwell={args.dwell}", f"step={args.step}"]
        sw_parts.append("lock" if args.lock else "scan")
        if args.crc_only:
            sw_parts.append("crc")
        if args.hits != 1:
            sw_parts.append(f"hits={args.hits}")
        if args.hold > 0:
            sw_parts.append(f"hold={args.hold}")
        if not args.no_start:
            cmds.append(" ".join(sw_parts))
    elif not args.no_start and (
        args.rate or args.ch is not None or args.freq or args.sync or args.sync_msb or args.promisc
    ):
        cmds.append("start")
    elif not cmds:
        cmds.append("status")

    stop_requested = False

    def handle_sig(signum, _frame):
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGINT, handle_sig)
    signal.signal(signal.SIGTERM, handle_sig)

    out_fh = open(args.out, "a", encoding="utf-8") if args.out else None
    try:
        with serial.Serial(args.port, args.baud, timeout=0.2) as ser:
            ser.reset_input_buffer()
            for cmd in cmds:
                send_cmd(ser, cmd)

            while not stop_requested:
                raw = ser.readline()
                if not raw:
                    continue
                line = raw.decode("utf-8", errors="replace").strip()
                if not line:
                    continue

                if classify_line(line) == "stream":
                    try:
                        sys.stdout.write(line + "\n")
                        sys.stdout.flush()
                    except BrokenPipeError:
                        break
                    if out_fh is not None:
                        out_fh.write(line + "\n")
                        out_fh.flush()
                else:
                    sys.stderr.write(line + "\n")
                    sys.stderr.flush()

            if args.stop_on_exit:
                send_cmd(ser, "stop", delay=0.02)
    except serial.SerialException as exc:
        print(f"Serial error: {exc}", file=sys.stderr)
        return 1
    finally:
        if out_fh is not None:
            out_fh.close()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
