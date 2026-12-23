/*
 * stream.c -- Protocol-agnostic JSONL (default) and plain-text stream encoder.
 */

#include "stream.h"
#include "printf_uart.h"
#include <string.h>

static const char HEX_DIGITS[] = "0123456789ABCDEF";

static unsigned int append_str(char *dst, unsigned int pos, unsigned int cap, const char *s)
{
    while (*s && pos < cap) {
        dst[pos++] = *s++;
    }
    return pos;
}

static unsigned int append_uint(char *dst, unsigned int pos, unsigned int cap, uint32_t val)
{
    char tmp[12];
    int n = 0;
    if (val == 0) {
        tmp[n++] = '0';
    } else {
        while (val > 0) {
            tmp[n++] = (char)('0' + (val % 10));
            val /= 10;
        }
    }
    while (n > 0 && pos < cap) {
        dst[pos++] = tmp[--n];
    }
    return pos;
}

static unsigned int append_int(char *dst, unsigned int pos, unsigned int cap, int32_t val)
{
    if (val < 0) {
        if (pos < cap) {
            dst[pos++] = '-';
        }
        return append_uint(dst, pos, cap, (uint32_t)(-val));
    }
    return append_uint(dst, pos, cap, (uint32_t)val);
}

static unsigned int append_hex(char *dst, unsigned int pos, unsigned int cap,
                               const uint8_t *data, uint16_t len)
{
    for (uint16_t i = 0; i < len && (pos + 2) <= cap; i++) {
        dst[pos++] = HEX_DIGITS[data[i] >> 4];
        dst[pos++] = HEX_DIGITS[data[i] & 0x0F];
    }
    return pos;
}

void stream_emit_cfg(const sniffer_cfg_t *cfg)
{
    char sync_hex[12];
    unsigned int spos = 0;
    if (cfg->sync_len >= 2 && cfg->sync_len <= 5) {
        spos = append_hex(sync_hex, 0, sizeof(sync_hex) - 1, cfg->sync, cfg->sync_len);
    }
    sync_hex[spos] = '\0';

    uint32_t drops = radio_get_drops();

    if (cfg->fmt == FMT_JSON) {
        if (cfg->ch >= 0) {
            int mhz_int  = 2400 + (cfg->ch / 2);
            int mhz_frac = (cfg->ch & 1) ? 5 : 0;
            printf("{\"type\":\"cfg\",\"active\":%s,\"rate\":\"%s\",\"freq_mhz\":%d.%d,"
                   "\"ch\":%d,\"sync\":\"%s\",\"len_mode\":\"%s\",\"len\":%u,"
                   "\"preamble\":%u,\"thresh\":%u,\"pn\":%s,\"drops\":%u}\n",
                   cfg->active ? "true" : "false",
                   radio_rate_str(cfg->rate),
                   mhz_int, mhz_frac,
                   (int)cfg->ch,
                   sync_hex,
                   radio_len_mode_str(cfg->len_mode),
                   (unsigned)(cfg->len_mode == LEN_MODE_VAR ? 0 : cfg->len_param),
                   (unsigned)cfg->preamble_len,
                   (unsigned)cfg->thresh,
                   cfg->pn ? "true" : "false",
                   (unsigned)drops);
        } else {
            printf("{\"type\":\"cfg\",\"active\":%s,\"rate\":\"%s\",\"freq_mhz\":null,"
                   "\"ch\":null,\"sync\":\"%s\",\"len_mode\":\"%s\",\"len\":%u,"
                   "\"preamble\":%u,\"thresh\":%u,\"pn\":%s,\"drops\":%u}\n",
                   cfg->active ? "true" : "false",
                   radio_rate_str(cfg->rate),
                   sync_hex,
                   radio_len_mode_str(cfg->len_mode),
                   (unsigned)(cfg->len_mode == LEN_MODE_VAR ? 0 : cfg->len_param),
                   (unsigned)cfg->preamble_len,
                   (unsigned)cfg->thresh,
                   cfg->pn ? "true" : "false",
                   (unsigned)drops);
        }
    } else {
        if (cfg->ch >= 0) {
            int mhz_int  = 2400 + (cfg->ch / 2);
            int mhz_frac = (cfg->ch & 1) ? 5 : 0;
            printf("# CFG active=%d rate=%s freq=%d.%d ch=%d sync=%s len=%s:%u pre=%u thresh=%u pn=%s drops=%u\n",
                   cfg->active ? 1 : 0,
                   radio_rate_str(cfg->rate),
                   mhz_int, mhz_frac,
                   (int)cfg->ch,
                   spos ? sync_hex : "unset",
                   radio_len_mode_str(cfg->len_mode),
                   (unsigned)(cfg->len_mode == LEN_MODE_VAR ? 0 : cfg->len_param),
                   (unsigned)cfg->preamble_len,
                   (unsigned)cfg->thresh,
                   cfg->pn ? "on" : "off",
                   (unsigned)drops);
        } else {
            printf("# CFG active=%d rate=%s freq=unset ch=unset sync=%s len=%s:%u pre=%u thresh=%u pn=%s drops=%u\n",
                   cfg->active ? 1 : 0,
                   radio_rate_str(cfg->rate),
                   spos ? sync_hex : "unset",
                   radio_len_mode_str(cfg->len_mode),
                   (unsigned)(cfg->len_mode == LEN_MODE_VAR ? 0 : cfg->len_param),
                   (unsigned)cfg->preamble_len,
                   (unsigned)cfg->thresh,
                   cfg->pn ? "on" : "off",
                   (unsigned)drops);
        }
    }
}

void stream_emit_pkt(const sniffer_cfg_t *cfg, const sniffer_pkt_t *pkt)
{
    /* Max line: ~96 B header + 480 B hex = 576 B, fits cleanly in 620 B buffer */
    static char line[620];
    const unsigned int cap = sizeof(line);
    unsigned int pos = 0;

    if (cfg->fmt == FMT_JSON) {
        pos = append_str(line, pos, cap, "{\"type\":\"pkt\",\"ch\":");
        pos = append_int(line, pos, cap, (int32_t)pkt->ch);
        pos = append_str(line, pos, cap, ",\"ts_us\":");
        pos = append_uint(line, pos, cap, pkt->ts_us);
        pos = append_str(line, pos, cap, ",\"dt_us\":");
        pos = append_uint(line, pos, cap, pkt->dt_us);
        pos = append_str(line, pos, cap, ",\"rssi\":");
        pos = append_int(line, pos, cap, (int32_t)pkt->rssi);
        pos = append_str(line, pos, cap, ",\"crc\":");
        pos = append_uint(line, pos, cap, pkt->crc_ok);
        pos = append_str(line, pos, cap, ",\"len\":");
        pos = append_uint(line, pos, cap, pkt->len);
        pos = append_str(line, pos, cap, ",\"hex\":\"");
        pos = append_hex(line, pos, cap, pkt->data, pkt->len);
        pos = append_str(line, pos, cap, "\"}");
    } else {
        pos = append_str(line, pos, cap, "PKT ");
        pos = append_uint(line, pos, cap, pkt->ts_us);
        pos = append_str(line, pos, cap, " ");
        pos = append_uint(line, pos, cap, pkt->dt_us);
        pos = append_str(line, pos, cap, " ");
        pos = append_int(line, pos, cap, (int32_t)pkt->rssi);
        pos = append_str(line, pos, cap, " ");
        pos = append_uint(line, pos, cap, pkt->crc_ok);
        pos = append_str(line, pos, cap, " ");
        pos = append_uint(line, pos, cap, pkt->len);
        pos = append_str(line, pos, cap, " ");
        pos = append_hex(line, pos, cap, pkt->data, pkt->len);
    }

    uart_write_line(line, pos);
}

void stream_emit_sweep(const sniffer_cfg_t *cfg, const char *state,
                       int16_t ch, int16_t aux_ch, int8_t rssi, uint16_t hits)
{
    int mhz_int  = (ch >= 0) ? (2400 + (ch / 2)) : 0;
    int mhz_frac = (ch >= 0 && (ch & 1)) ? 5 : 0;

    if (cfg->fmt == FMT_JSON) {
        if (strcmp(state, "locked") == 0 || strcmp(state, "refining") == 0) {
            printf("{\"type\":\"sweep\",\"state\":\"%s\",\"ch\":%d,\"freq_mhz\":%d.%d,"
                   "\"initial_ch\":%d,\"rssi\":%d,\"hits\":%u}\n",
                   state, (int)ch, mhz_int, mhz_frac,
                   (int)aux_ch, (int)rssi, (unsigned)hits);
        } else if (strcmp(state, "started") == 0) {
            printf("{\"type\":\"sweep\",\"state\":\"started\",\"start_ch\":%d,\"end_ch\":%d}\n",
                   (int)ch, (int)aux_ch);
        } else if (ch >= 0) {
            printf("{\"type\":\"sweep\",\"state\":\"%s\",\"ch\":%d,\"freq_mhz\":%d.%d}\n",
                   state, (int)ch, mhz_int, mhz_frac);
        } else {
            printf("{\"type\":\"sweep\",\"state\":\"%s\"}\n", state);
        }
    } else {
        if (strcmp(state, "locked") == 0 || strcmp(state, "refining") == 0) {
            printf("# SWEEP state=%s ch=%d freq=%d.%d initial_ch=%d rssi=%d hits=%u\n",
                   state, (int)ch, mhz_int, mhz_frac,
                   (int)aux_ch, (int)rssi, (unsigned)hits);
        } else if (strcmp(state, "started") == 0) {
            printf("# SWEEP state=started start_ch=%d end_ch=%d\n", (int)ch, (int)aux_ch);
        } else if (ch >= 0) {
            printf("# SWEEP state=%s ch=%d freq=%d.%d\n", state, (int)ch, mhz_int, mhz_frac);
        } else {
            printf("# SWEEP state=%s\n", state);
        }
    }
}

void stream_emit_info(const sniffer_cfg_t *cfg, const char *msg)
{
    if (cfg->fmt == FMT_JSON) {
        printf("{\"type\":\"info\",\"msg\":\"%s\"}\n", msg);
    } else {
        printf("# INFO %s\n", msg);
    }
}

void stream_emit_err(const sniffer_cfg_t *cfg, const char *msg)
{
    if (cfg->fmt == FMT_JSON) {
        printf("{\"type\":\"err\",\"msg\":\"%s\"}\n", msg);
    } else {
        printf("# ERR %s\n", msg);
    }
}

void stream_emit_help(const sniffer_cfg_t *cfg)
{
    stream_emit_info(cfg, "Commands: rate <250k|500k|1m|2m> | ch <0..160> | freq <2400..2480[.5]>");
    stream_emit_info(cfg, "          sync [msb] <4|6|8|10 hex> | len <var|hdr1 [max]|raw <1..240>>");
    stream_emit_info(cfg, "          mode <telink|nordic|esb> | preamble <1..16> | thresh <8..40> | pn <on|off> | fmt <json|text>");
    stream_emit_info(cfg, "          sweep <s_ch> <e_ch> [dwell=<ms>] [step=<1..10>] [lock|scan] [crc] [hits=<N>] [hold=<ms>]");
    stream_emit_info(cfg, "          sweep <stop|resume> | start | stop | status | clear | help");
}
