#ifndef SWEEP_H
#define SWEEP_H

#include "radio.h"

typedef enum {
    SWEEP_OFF = 0,
    SWEEP_SCANNING,
    SWEEP_REFINING,
    SWEEP_LOCKED
} sweep_state_t;

typedef struct {
    int16_t  start_ch;
    int16_t  end_ch;
    uint16_t dwell_ms;
    uint8_t  step;
    bool     lock_on_traffic;
    bool     crc_only;
    uint16_t min_hits;
    uint32_t hold_ms;
} sweep_cfg_t;

void sweep_init(void);
bool sweep_start(sniffer_cfg_t *cfg, const sweep_cfg_t *scfg);
void sweep_stop(sniffer_cfg_t *cfg, bool emit_event);
bool sweep_resume(sniffer_cfg_t *cfg);
void sweep_on_packet(sniffer_cfg_t *cfg, const sniffer_pkt_t *pkt);
void sweep_poll(sniffer_cfg_t *cfg);
sweep_state_t sweep_get_state(void);

#endif /* SWEEP_H */
