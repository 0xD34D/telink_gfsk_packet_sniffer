/*
 * cli.c -- Line-buffered UART command parser for the generic GFSK sniffer.
 */

#include "cli.h"
#include "board.h"
#include "stream.h"
#include "sweep.h"
#include "types.h"
#include <string.h>

#define CLI_BUF_LEN 120
#define CLI_MAX_ARGS 10

static char    cli_buf[CLI_BUF_LEN];
static uint8_t cli_idx = 0;

static char to_lower(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

static bool streq_ci(const char *a, const char *b)
{
    while (*a && *b) {
        if (to_lower(*a) != to_lower(*b)) {
            return false;
        }
        a++;
        b++;
    }
    return (*a == '\0' && *b == '\0');
}

static bool starts_with_ci(const char *s, const char *prefix)
{
    while (*prefix) {
        if (to_lower(*s) != to_lower(*prefix)) {
            return false;
        }
        s++;
        prefix++;
    }
    return true;
}

static bool parse_uint(const char *s, uint32_t *out)
{
    if (!s || *s < '0' || *s > '9') {
        return false;
    }
    uint32_t v = 0;
    while (*s >= '0' && *s <= '9') {
        v = v * 10 + (uint32_t)(*s - '0');
        s++;
    }
    if (*s != '\0') {
        return false;
    }
    *out = v;
    return true;
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static bool parse_hex_bytes(const char *s, uint8_t *out, uint8_t *out_len)
{
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s += 2;
    }
    unsigned int slen = strlen(s);
    if (slen != 4 && slen != 6 && slen != 8 && slen != 10) {
        return false;
    }
    uint8_t nbytes = (uint8_t)(slen / 2);
    for (uint8_t i = 0; i < nbytes; i++) {
        int hi = hex_nibble(s[i * 2]);
        int lo = hex_nibble(s[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = nbytes;
    return true;
}

static bool parse_freq_to_ch(const char *s, int16_t *ch_out)
{
    if (!s || *s < '0' || *s > '9') {
        return false;
    }
    uint32_t mhz = 0;
    while (*s >= '0' && *s <= '9') {
        mhz = mhz * 10 + (uint32_t)(*s - '0');
        s++;
    }
    int half = 0;
    if (*s == '.') {
        s++;
        if (*s == '0' && s[1] == '\0') {
            half = 0;
        } else if (*s == '5' && s[1] == '\0') {
            half = 1;
        } else {
            return false;
        }
    } else if (*s != '\0') {
        return false;
    }

    if (mhz < 2400 || mhz > 2480) {
        return false;
    }
    int ch = (int)(mhz - 2400) * 2 + half;
    if (ch < 0 || ch > SNIFFER_MAX_CH) {
        return false;
    }
    *ch_out = (int16_t)ch;
    return true;
}

static void apply_if_active(sniffer_cfg_t *cfg)
{
    if (cfg->active) {
        radio_apply_config(cfg);
    }
    stream_emit_cfg(cfg);
}

static void dispatch_line(sniffer_cfg_t *cfg, char *line)
{
    char *argv[CLI_MAX_ARGS];
    int argc = 0;

    char *p = line;
    while (*p && argc < CLI_MAX_ARGS) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        argv[argc++] = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        if (*p) {
            *p++ = '\0';
        }
    }

    if (argc == 0) {
        return;
    }

    const char *cmd = argv[0];

    if (streq_ci(cmd, "rate")) {
        if (argc != 2) {
            stream_emit_err(cfg, "Usage: rate <250k|500k|1m|2m>");
            return;
        }
        if (streq_ci(argv[1], "250k"))      cfg->rate = RATE_250K;
        else if (streq_ci(argv[1], "500k")) cfg->rate = RATE_500K;
        else if (streq_ci(argv[1], "1m"))   cfg->rate = RATE_1M;
        else if (streq_ci(argv[1], "2m"))   cfg->rate = RATE_2M;
        else {
            stream_emit_err(cfg, "Invalid rate (use 250k, 500k, 1m, 2m)");
            return;
        }
        apply_if_active(cfg);
    } else if (streq_ci(cmd, "ch")) {
        uint32_t ch = 0;
        if (argc != 2 || !parse_uint(argv[1], &ch) || ch > SNIFFER_MAX_CH) {
            stream_emit_err(cfg, "Usage: ch <0..160>");
            return;
        }
        sweep_stop(cfg, true);
        cfg->ch = (int16_t)ch;
        apply_if_active(cfg);
    } else if (streq_ci(cmd, "freq")) {
        int16_t ch = -1;
        if (argc != 2 || !parse_freq_to_ch(argv[1], &ch)) {
            stream_emit_err(cfg, "Usage: freq <2400..2480[.0|.5]>");
            return;
        }
        sweep_stop(cfg, true);
        cfg->ch = ch;
        apply_if_active(cfg);
    } else if (streq_ci(cmd, "sync")) {
        bool msb_mode = false;
        const char *hex_arg = NULL;
        if (argc == 2) {
            hex_arg = argv[1];
        } else if (argc == 3 && streq_ci(argv[1], "msb")) {
            msb_mode = true;
            hex_arg = argv[2];
        } else {
            stream_emit_err(cfg, "Usage: sync [msb] <4, 6, 8, or 10 hex chars>");
            return;
        }
        uint8_t raw[5];
        uint8_t slen = 0;
        if (!parse_hex_bytes(hex_arg, raw, &slen)) {
            stream_emit_err(cfg, "Sync must be 4 (2B), 6 (3B), 8 (4B), or 10 (5B) hex chars");
            return;
        }
        if (msb_mode) {
            radio_sync_msb_to_reg(raw, cfg->sync, slen);
        } else {
            memcpy(cfg->sync, raw, slen);
        }
        cfg->sync_len = slen;
        cfg->thresh   = (uint8_t)(slen * 8);
        apply_if_active(cfg);
    } else if (streq_ci(cmd, "len")) {
        if (argc < 2) {
            stream_emit_err(cfg, "Usage: len <var|hdr1 [max]|raw <1..240>>");
            return;
        }
        if (streq_ci(argv[1], "var") && argc == 2) {
            cfg->len_mode  = LEN_MODE_VAR;
            cfg->len_param = 0;
        } else if (streq_ci(argv[1], "hdr1") && (argc == 2 || argc == 3)) {
            uint32_t max_len = 64;
            if (argc == 3 && (!parse_uint(argv[2], &max_len) || max_len < 1 || max_len > SNIFFER_MAX_PAYLOAD)) {
                stream_emit_err(cfg, "Usage: len hdr1 [1..240]");
                return;
            }
            cfg->len_mode  = LEN_MODE_HDR1;
            cfg->len_param = (uint16_t)max_len;
        } else if (streq_ci(argv[1], "raw") && argc == 3) {
            uint32_t raw_len = 0;
            if (!parse_uint(argv[2], &raw_len) || raw_len < 1 || raw_len > SNIFFER_MAX_PAYLOAD) {
                stream_emit_err(cfg, "Usage: len raw <1..240>");
                return;
            }
            cfg->len_mode  = LEN_MODE_RAW;
            cfg->len_param = (uint16_t)raw_len;
        } else {
            stream_emit_err(cfg, "Usage: len <var|hdr1 [max]|raw <1..240>>");
            return;
        }
        apply_if_active(cfg);
    } else if (streq_ci(cmd, "mode")) {
        if (argc != 2) {
            stream_emit_err(cfg, "Usage: mode <telink|nordic|esb>");
            return;
        }
        if (streq_ci(argv[1], "telink")) {
            cfg->pn           = false;
            cfg->preamble_len = 4;
        } else if (streq_ci(argv[1], "nordic")) {
            cfg->pn           = false;
            cfg->preamble_len = 1;
        } else if (streq_ci(argv[1], "esb")) {
            cfg->pn           = false;
            cfg->preamble_len = 1;
            cfg->len_mode     = LEN_MODE_VAR;
            cfg->len_param    = 0;
        } else {
            stream_emit_err(cfg, "Usage: mode <telink|nordic|esb>");
            return;
        }
        apply_if_active(cfg);
    } else if (streq_ci(cmd, "preamble")) {
        uint32_t pl = 0;
        if (argc != 2 || !parse_uint(argv[1], &pl) || pl < 1 || pl > 16) {
            stream_emit_err(cfg, "Usage: preamble <1..16>");
            return;
        }
        cfg->preamble_len = (uint8_t)pl;
        apply_if_active(cfg);
    } else if (streq_ci(cmd, "thresh")) {
        uint32_t t = 0;
        uint32_t max_t = (cfg->sync_len >= 2 && cfg->sync_len <= 5) ? (uint32_t)(cfg->sync_len * 8) : 40;
        if (argc != 2 || !parse_uint(argv[1], &t) || t < 8 || t > max_t) {
            stream_emit_err(cfg, "Usage: thresh <8..40> (<= sync bits)");
            return;
        }
        cfg->thresh = (uint8_t)t;
        apply_if_active(cfg);
    } else if (streq_ci(cmd, "pn")) {
        if (argc != 2) {
            stream_emit_err(cfg, "Usage: pn <on|off>");
            return;
        }
        if (streq_ci(argv[1], "on") || streq_ci(argv[1], "1") || streq_ci(argv[1], "true")) {
            cfg->pn = true;
        } else if (streq_ci(argv[1], "off") || streq_ci(argv[1], "0") || streq_ci(argv[1], "false")) {
            cfg->pn = false;
        } else {
            stream_emit_err(cfg, "Usage: pn <on|off>");
            return;
        }
        apply_if_active(cfg);
    } else if (streq_ci(cmd, "fmt")) {
        if (argc != 2) {
            stream_emit_err(cfg, "Usage: fmt <json|text>");
            return;
        }
        if (streq_ci(argv[1], "json")) {
            cfg->fmt = FMT_JSON;
        } else if (streq_ci(argv[1], "text")) {
            cfg->fmt = FMT_TEXT;
        } else {
            stream_emit_err(cfg, "Usage: fmt <json|text>");
            return;
        }
        stream_emit_cfg(cfg);
    } else if (streq_ci(cmd, "sweep")) {
        if (argc == 2 && streq_ci(argv[1], "stop")) {
            sweep_stop(cfg, true);
            return;
        }
        if (argc == 2 && streq_ci(argv[1], "resume")) {
            if (!sweep_resume(cfg)) {
                stream_emit_err(cfg, "Sweep is not currently locked");
            }
            return;
        }
        if (argc < 3) {
            stream_emit_err(cfg, "Usage: sweep <start_ch> <end_ch> [dwell=<ms>] [step=<1..10>] [lock|scan] [crc] [hits=<N>] [hold=<ms>]");
            return;
        }
        uint32_t s_ch = 0, e_ch = 0;
        if (!parse_uint(argv[1], &s_ch) || !parse_uint(argv[2], &e_ch) ||
            s_ch > SNIFFER_MAX_CH || e_ch > SNIFFER_MAX_CH || s_ch > e_ch) {
            stream_emit_err(cfg, "Invalid sweep range (0 <= start_ch <= end_ch <= 160)");
            return;
        }
        sweep_cfg_t scfg;
        scfg.start_ch        = (int16_t)s_ch;
        scfg.end_ch          = (int16_t)e_ch;
        scfg.dwell_ms        = 100;
        scfg.step            = 1;
        scfg.lock_on_traffic = false;
        scfg.crc_only        = false;
        scfg.min_hits        = 1;
        scfg.hold_ms         = 0;

        for (int i = 3; i < argc; i++) {
            const char *a = argv[i];
            uint32_t val = 0;
            if (streq_ci(a, "lock")) {
                scfg.lock_on_traffic = true;
            } else if (streq_ci(a, "scan")) {
                scfg.lock_on_traffic = false;
            } else if (streq_ci(a, "crc")) {
                scfg.crc_only = true;
            } else if (starts_with_ci(a, "dwell=") && parse_uint(a + 6, &val) && val >= 5 && val <= 60000) {
                scfg.dwell_ms = (uint16_t)val;
            } else if (starts_with_ci(a, "step=") && parse_uint(a + 5, &val) && val >= 1 && val <= 10) {
                scfg.step = (uint8_t)val;
            } else if (starts_with_ci(a, "hits=") && parse_uint(a + 5, &val) && val >= 1 && val <= 1000) {
                scfg.min_hits = (uint16_t)val;
            } else if (starts_with_ci(a, "hold=") && parse_uint(a + 5, &val) && val <= 60000) {
                scfg.hold_ms = val;
            } else {
                stream_emit_err(cfg, "Unknown or invalid sweep option");
                return;
            }
        }
        if (!radio_config_ready_for_sweep(cfg)) {
            stream_emit_err(cfg, "Configure rate and sync before sweep");
            return;
        }
        sweep_start(cfg, &scfg);
    } else if (streq_ci(cmd, "start")) {
        sweep_stop(cfg, false);
        if (!radio_config_ready(cfg)) {
            stream_emit_err(cfg, "Configure rate, ch/freq, and sync before start");
            return;
        }
        radio_apply_config(cfg);
        stream_emit_cfg(cfg);
    } else if (streq_ci(cmd, "stop")) {
        sweep_stop(cfg, true);
        radio_stop(cfg);
        stream_emit_cfg(cfg);
    } else if (streq_ci(cmd, "status")) {
        stream_emit_cfg(cfg);
    } else if (streq_ci(cmd, "clear")) {
        radio_clear_stats();
        stream_emit_info(cfg, "Stats cleared");
    } else if (streq_ci(cmd, "help") || streq_ci(cmd, "?")) {
        stream_emit_help(cfg);
        stream_emit_cfg(cfg);
    } else {
        stream_emit_err(cfg, "Unknown command (type 'help')");
    }
}

void cli_init(void)
{
    cli_idx = 0;
}

void cli_poll(sniffer_cfg_t *cfg)
{
    uint8_t rx[64];
    uint32_t n = board_uart_read(rx, sizeof(rx));
    for (uint32_t i = 0; i < n; i++) {
        uint8_t b = rx[i];
        if (b == '\r' || b == '\n') {
            if (cli_idx > 0) {
                cli_buf[cli_idx] = '\0';
                dispatch_line(cfg, cli_buf);
                cli_idx = 0;
            }
        } else if (b == '\b' || b == 0x7F) {
            if (cli_idx > 0) {
                cli_idx--;
            }
        } else if (cli_idx < (CLI_BUF_LEN - 1) && b >= 0x20 && b < 0x7F) {
            cli_buf[cli_idx++] = (char)b;
        }
    }
}
