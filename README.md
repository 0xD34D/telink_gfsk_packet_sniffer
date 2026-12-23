# Generic 2.4 GHz GFSK Packet Sniffer (`gfsk_sniffer`)

A modular, protocol-agnostic, passive 2.4 GHz GFSK raw packet sniffer for the **Telink TLSR8258** SoC.

The firmware performs zero protocol-specific parsing on-chip: it configures the radio from runtime UART commands, captures variable- or fixed-length raw frames via an IRQ-driven circular RX DMA ring buffer, and streams them as JSON Lines (default) or plain text for downstream piping or offline analysis.

---

## Features

- **Pure Passive RX (Idle on Boot):** TX paths are never armed. On power-up, the RF baseband remains powered down (`"active":false`) until configured (`rate`, `ch`/`freq`, `sync`) and started (`start`).
- **Configurable Radio PHY:**
  - Data rates: `250k`, `500k`, `1m`, `2m` (GFSK Private Mode).
  - Channels: `0..160` in 0.5 MHz steps (`2400.0` – `2480.0 MHz`), configurable via `ch` or `freq`.
  - Sync word: 4-byte or 5-byte, entered in raw Telink register order (`0x408..0x40C`) by default, with an optional `sync msb <hex>` helper for MSB-first wire order.
  - Framing modes:
    - `len var` — hardware TPLL/ESB variable-length packets (0–63 bytes).
    - `len hdr1 [max]` — 1-byte length-prefixed capture trimmed to `frame[0] + 3` (1..240 bytes).
    - `len raw <1..240>` — fixed-length raw ShockBurst capture.
- **IRQ-Driven 8-Slot Circular RX DMA Ring:** RAM-resident `irq_handler()` swaps `reg_dma2_addr` on `FLD_RF_IRQ_RX` with zero `memcpy` and `<5 µs` RX re-arm turnaround, tracking ring overflows in `drops`.
- **Pipe-Friendly Output (`921600 8N1`):**
  - Default **JSONL (`fmt json`)** with `cfg` records for constant parameters and compact `pkt` records for dynamic per-packet fields (`ts_us`, `dt_us`, `rssi`, `crc`, `len`, `hex`).
  - Plain-text mode (`fmt text`) also available live.
- **Decoupled Host Tooling:**
  - `scripts/sniffer_ctl.py` — configures the sniffer over serial, streams `cfg`/`pkt` unbuffered to `stdout`, optionally tees to `-o <file>`, and routes status/errors to `stderr`.
  - `scripts/decoders/bitrep_decode.py` — generic N× bit-repetition majority-vote decoder (default `--rep 5`) reading JSONL or text captures from `stdin` or saved files.

---

## Firmware Module Layout

| File | Responsibility |
|---|---|
| `board.h` / `board.c` | GPIO pinout (`PB4`/`PD3` LEDs, `PB1` TX / `PA0` RX), 921600-baud UART DMA RX/TX init |
| `radio.h` / `radio.c` | Runtime PHY tuning, 8-slot circular RX DMA ring buffer, RAM-resident `radio_irq_handler()`, lock-free `radio_pop_packet()` |
| `stream.h` / `stream.c` | JSONL (default) and plain-text `cfg`/`pkt`/`sweep`/`info`/`err` encoders |
| `sweep.h` / `sweep.c` | Channel sweep state machine with VCO/PLL settle and peak-RSSI adjacent-channel crosstalk refinement |
| `cli.h` / `cli.c` | Line-buffered UART command parser |
| `printf_uart.h` / `printf_uart.c` | Ping-pong DMA UART transmitter (`640 B` max line) |
| `main.c` | Entry point, `irq_handler()` dispatch, main polling loop |

---

## Building

```bash
make clean && make
```

This produces `gfsk_sniffer.bin` (and `gfsk_sniffer.elf`).

---

## UART Commands (`921600 8N1`)

| Command | Description |
|---|---|
| `rate <250k\|500k\|1m\|2m>` | Set GFSK data rate |
| `ch <0..160>` | Set channel in 0.5 MHz steps (`2400.0 + ch * 0.5 MHz`) |
| `freq <2400..2480[.0\|.5]>` | Set center frequency in MHz |
| `sync [msb] <4\|6\|8\|10 hex>` | Set 2–5 byte sync word (raw Telink register order by default; `msb` reverses bytes and bits) |
| `mode <telink\|nordic\|esb>` | Preset shortcut (`telink`: `pn off`, `preamble 4`; `nordic`: `pn off`, `preamble 1`; `esb`: `pn off`, `preamble 1`, `len var`) |
| `preamble <1..16>` | Set preamble length in bytes (default `4`; `1` for Nordic) |
| `len var` | Hardware variable-length TPLL/ESB mode (default) |
| `len hdr1 [1..240]` | 1-byte length-prefixed capture trimmed to `frame[0] + 3` (default max 64) |
| `len raw <1..240>` | Fixed-length raw ShockBurst capture |
| `thresh <8..40>` | Correlator match threshold bits (auto-set to `sync_len * 8` when `sync` changes) |
| `pn <on\|off>` | Toggle hardware whitening (default `off`) |
| `fmt <json\|text>` | Select output format (default `json`) |
| `sweep <s_ch> <e_ch> [opts]` | Sweep channels `s_ch..e_ch` (`dwell=<ms>`, `step=<1..10>`, `lock\|scan`, `crc`, `hits=<N>`, `hold=<ms>`) |
| `sweep <stop\|resume>` | Stop sweeping (stay on current channel) or unlock and resume sweeping |
| `start` / `stop` | Arm passive RX (requires `rate`, `ch`/`freq`, and `sync`) / power radio down |
| `status` | Emit current `cfg` record (including `drops`) |
| `clear` | Reset packet counter, `drops` counter, and timestamp origin |
| `help` / `?` | Print command summary and current `cfg` |

---

## Stream Schema

**JSON Lines (`fmt json`, default):**
```json
{"type":"cfg","active":true,"rate":"500k","freq_mhz":2401.0,"ch":2,"sync":"E7E7E7E7","len_mode":"var","len":0,"thresh":32,"pn":false,"drops":0}
{"type":"pkt","ts_us":14820312,"dt_us":100421,"rssi":-48,"crc":1,"len":16,"hex":"0102030405060708090A0B0C0D0E0F10"}
```

**Plain Text (`fmt text`):**
```text
# CFG active=1 rate=500k freq=2401.0 ch=2 sync=E7E7E7E7 len=var:0 thresh=32 pn=off drops=0
PKT 14820312 100421 -48 1 16 0102030405060708090A0B0C0D0E0F10
```

---

## Host Usage Examples

Requires `pyserial` for `sniffer_ctl.py`; `bitrep_decode.py` uses only the Python 3 standard library.

```bash
# 1. Capture variable-length 1 Mbps frames to stdout and a JSONL file
python3 scripts/sniffer_ctl.py -p /dev/ttyACM0 \
    --rate 1m --freq 2440 --sync E7E7E7E7 --len var -o capture.jsonl

# 2. Capture fixed-length 5x bit-repeated frames and pipe directly into the majority-vote decoder
python3 scripts/sniffer_ctl.py -p /dev/ttyACM0 \
    --rate 500k --ch 2 --sync A5A5A5A5A5 --len raw:180 -o raw_capture.jsonl \
  | python3 scripts/decoders/bitrep_decode.py --rep 5 --offset 40 --bytes 26

# 3. Replay a saved capture offline
python3 scripts/decoders/bitrep_decode.py --rep 5 --offset 40 --bytes 26 --out hex raw_capture.jsonl

# 4. Sweep channels 0..160 (100 ms/ch) and lock onto traffic after peak-RSSI crosstalk refinement
python3 scripts/sniffer_ctl.py -p /dev/ttyACM0 \
    --rate 500k --sync A5A5A5A5A5 --len raw:180 --sweep 0:160 --dwell 100 --lock

# 5. Sniff Nordic ESB packets on Ch 40 (2440 MHz) with known 5-byte MSB-first address
python3 scripts/sniffer_ctl.py -p /dev/ttyACM0 \
    --mode esb --rate 1m --freq 2440 --sync-msb E7E7E7E7E7 --len raw:42 \
  | python3 scripts/decoders/nordic_sb_decode.py --addr E7E7E7E7E7 --valid-crc

# 6. Promiscuously hunt unknown Nordic ESB addresses (optional --prefix C2 to cut noise)
python3 scripts/sniffer_ctl.py -p /dev/ttyACM0 \
    --promisc aa --prefix C2 --rate 2m --freq 2440 \
  | python3 scripts/decoders/nordic_sb_decode.py --promisc --sync-prefix C2 --valid-crc
```
