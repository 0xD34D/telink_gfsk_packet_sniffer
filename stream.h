#ifndef STREAM_H
#define STREAM_H

#include "radio.h"

void stream_emit_cfg(const sniffer_cfg_t *cfg);
void stream_emit_pkt(const sniffer_cfg_t *cfg, const sniffer_pkt_t *pkt);
void stream_emit_sweep(const sniffer_cfg_t *cfg, const char *state,
                       int16_t ch, int16_t aux_ch, int8_t rssi, uint16_t hits);
void stream_emit_info(const sniffer_cfg_t *cfg, const char *msg);
void stream_emit_err(const sniffer_cfg_t *cfg, const char *msg);
void stream_emit_help(const sniffer_cfg_t *cfg);

#endif /* STREAM_H */
