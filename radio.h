#ifndef RADIO_H
#define RADIO_H

#include "types.h"

#define SNIFFER_MAX_PAYLOAD 240
#define SNIFFER_MAX_CH      160  /* 2400.0 .. 2480.0 MHz in 0.5 MHz steps */

typedef enum {
    RATE_UNSET = 0,
    RATE_250K,
    RATE_500K,
    RATE_1M,
    RATE_2M
} sniffer_rate_t;

typedef enum {
    LEN_MODE_VAR = 0,  /* Hardware TPLL/ESB variable-length (0..63 B) */
    LEN_MODE_HDR1,     /* 1-byte length-prefixed capture trimmed to frame[0] + 3 */
    LEN_MODE_RAW       /* Fixed-length raw ShockBurst capture (1..240 B) */
} sniffer_len_mode_t;

typedef enum {
    FMT_JSON = 0,
    FMT_TEXT
} sniffer_fmt_t;

typedef struct {
    bool               active;
    sniffer_rate_t     rate;
    int16_t            ch;        /* -1 = unset; 0..160 => 2400.0 + ch * 0.5 MHz */
    uint8_t            sync[5];   /* Raw Telink register order (0x408..0x40C) */
    uint8_t            sync_len;  /* 0 = unset, 2..5 */
    uint8_t            thresh;    /* Correlator threshold bits (8..40) */
    uint8_t            preamble_len; /* Preamble bytes (1..16, default 4; 1 for Nordic) */
    sniffer_len_mode_t len_mode;
    uint16_t           len_param; /* Max len for hdr1, exact len for raw (1..240) */
    bool               pn;        /* Hardware whitening enable (default false) */
    sniffer_fmt_t      fmt;       /* Output format (default FMT_JSON) */
} sniffer_cfg_t;

typedef struct {
    int16_t  ch;
    uint32_t ts_us;
    uint32_t dt_us;
    int8_t   rssi;
    uint8_t  crc_ok;
    uint16_t len;
    uint8_t  data[SNIFFER_MAX_PAYLOAD];
} sniffer_pkt_t;

void radio_init_idle(sniffer_cfg_t *cfg);
bool radio_config_ready(const sniffer_cfg_t *cfg);
bool radio_config_ready_for_sweep(const sniffer_cfg_t *cfg);
bool radio_apply_config(sniffer_cfg_t *cfg);
bool radio_retune_channel(sniffer_cfg_t *cfg, int16_t ch);
void radio_stop(sniffer_cfg_t *cfg);
void radio_irq_handler(void);
bool radio_pop_packet(const sniffer_cfg_t *cfg, sniffer_pkt_t *out);
uint32_t radio_get_drops(void);
uint32_t radio_get_pkt_count(void);
void radio_clear_stats(void);
void radio_sync_msb_to_reg(const uint8_t *msb, uint8_t *reg_out, uint8_t len);
const char *radio_rate_str(sniffer_rate_t rate);
const char *radio_len_mode_str(sniffer_len_mode_t mode);

#endif /* RADIO_H */
