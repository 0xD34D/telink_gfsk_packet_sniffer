/*
 * sweep.c -- Channel sweep and signal-hunting state machine with
 *            adjacent-channel crosstalk rejection via peak-RSSI refinement.
 */

#include "driver.h"
#include <string.h>
#include "sweep.h"
#include "stream.h"

#define SWEEP_MAX_REFINE_SLOTS 9 /* Max 2*W + 1 for 2 Mbps (W = 4) */

typedef struct {
    int16_t  ch;
    uint16_t hits;
    uint16_t crc_ok_hits;
    int32_t  rssi_sum;
    int8_t   max_rssi;
} refine_slot_t;

static sweep_state_t s_state = SWEEP_OFF;
static sweep_cfg_t   s_cfg;
static int16_t       s_cur_ch = 0;
static uint32_t      s_dwell_t0 = 0;
static uint32_t      s_lock_rx_t0 = 0;

/* Scan-phase accumulator for current channel */
static uint16_t s_scan_hits     = 0;
static uint16_t s_scan_crc_hits = 0;
static int32_t  s_scan_rssi_sum = 0;
static int8_t   s_scan_max_rssi = -128;

/* Refinement-phase probe window */
static refine_slot_t s_refine[SWEEP_MAX_REFINE_SLOTS];
static uint8_t       s_refine_count = 0;
static uint8_t       s_refine_idx   = 0;
static int16_t       s_refine_init_ch = 0;

static int16_t refine_half_width(sniffer_rate_t rate)
{
    switch (rate) {
        case RATE_250K: return 2; /* +/- 1.0 MHz */
        case RATE_500K: return 2; /* +/- 1.0 MHz */
        case RATE_1M:   return 3; /* +/- 1.5 MHz */
        case RATE_2M:   return 4; /* +/- 2.0 MHz */
        default:        return 2;
    }
}

static void reset_scan_accum(void)
{
    s_scan_hits     = 0;
    s_scan_crc_hits = 0;
    s_scan_rssi_sum = 0;
    s_scan_max_rssi = -128;
}

static void enter_scan_channel(sniffer_cfg_t *cfg, int16_t ch)
{
    s_cur_ch = ch;
    reset_scan_accum();
    radio_retune_channel(cfg, ch);
    s_dwell_t0 = clock_time();
}

static void enter_refining(sniffer_cfg_t *cfg, int16_t hit_ch)
{
    int16_t w = refine_half_width(cfg->rate);
    int16_t lo = hit_ch - w;
    int16_t hi = hit_ch + w;
    if (lo < s_cfg.start_ch) lo = s_cfg.start_ch;
    if (hi > s_cfg.end_ch)   hi = s_cfg.end_ch;

    s_refine_count   = 0;
    s_refine_idx     = 0;
    s_refine_init_ch = hit_ch;

    for (int16_t c = lo; c <= hi && s_refine_count < SWEEP_MAX_REFINE_SLOTS; c++) {
        refine_slot_t *slot = &s_refine[s_refine_count++];
        slot->ch          = c;
        slot->hits        = 0;
        slot->crc_ok_hits = 0;
        slot->rssi_sum    = 0;
        slot->max_rssi    = -128;

        /* Pre-seed hit_ch with the scan observations that triggered refinement */
        if (c == hit_ch) {
            slot->hits        = s_scan_hits;
            slot->crc_ok_hits = s_scan_crc_hits;
            slot->rssi_sum    = s_scan_rssi_sum;
            slot->max_rssi    = s_scan_max_rssi;
        }
    }

    s_state = SWEEP_REFINING;
    stream_emit_sweep(cfg, "refining", hit_ch, hit_ch, s_scan_max_rssi, s_scan_hits);

    s_cur_ch = s_refine[0].ch;
    radio_retune_channel(cfg, s_cur_ch);
    s_dwell_t0 = clock_time();
}

static void finalize_refinement(sniffer_cfg_t *cfg)
{
    bool any_crc = false;
    for (uint8_t i = 0; i < s_refine_count; i++) {
        if (s_refine[i].crc_ok_hits > 0) {
            any_crc = true;
            break;
        }
    }

    int best_idx = -1;
    int32_t best_avg = -1000;
    for (uint8_t i = 0; i < s_refine_count; i++) {
        const refine_slot_t *s = &s_refine[i];
        if (s->hits == 0) {
            continue;
        }
        if (any_crc && s->crc_ok_hits == 0) {
            continue;
        }
        int32_t avg = s->rssi_sum / (int32_t)s->hits;
        if (best_idx < 0 ||
            avg > best_avg ||
            (avg == best_avg && s->max_rssi > s_refine[best_idx].max_rssi) ||
            (avg == best_avg && s->max_rssi == s_refine[best_idx].max_rssi &&
             s->hits > s_refine[best_idx].hits)) {
            best_idx = (int)i;
            best_avg = avg;
        }
    }

    int16_t  lock_ch   = s_refine_init_ch;
    int8_t   lock_rssi = s_scan_max_rssi;
    uint16_t lock_hits = s_scan_hits;
    if (best_idx >= 0) {
        lock_ch   = s_refine[best_idx].ch;
        lock_rssi = s_refine[best_idx].max_rssi;
        lock_hits = s_refine[best_idx].hits;
    }

    s_state      = SWEEP_LOCKED;
    s_cur_ch     = lock_ch;
    s_lock_rx_t0 = clock_time();
    radio_retune_channel(cfg, lock_ch);

    stream_emit_sweep(cfg, "locked", lock_ch, s_refine_init_ch, lock_rssi, lock_hits);
    stream_emit_cfg(cfg);
}

void sweep_init(void)
{
    s_state = SWEEP_OFF;
    memset(&s_cfg, 0, sizeof(s_cfg));
}

bool sweep_start(sniffer_cfg_t *cfg, const sweep_cfg_t *scfg)
{
    if (!radio_config_ready_for_sweep(cfg)) {
        return false;
    }
    if (scfg->start_ch < 0 || scfg->end_ch > SNIFFER_MAX_CH || scfg->start_ch > scfg->end_ch) {
        return false;
    }

    s_cfg = *scfg;
    if (s_cfg.dwell_ms < 5)     s_cfg.dwell_ms = 5;
    if (s_cfg.dwell_ms > 60000) s_cfg.dwell_ms = 60000;
    if (s_cfg.step < 1)         s_cfg.step = 1;
    if (s_cfg.step > 10)        s_cfg.step = 10;
    if (s_cfg.min_hits < 1)     s_cfg.min_hits = 1;

    cfg->ch = s_cfg.start_ch;
    if (!cfg->active) {
        if (!radio_apply_config(cfg)) {
            return false;
        }
    } else {
        radio_retune_channel(cfg, s_cfg.start_ch);
    }

    s_state  = SWEEP_SCANNING;
    s_cur_ch = s_cfg.start_ch;
    reset_scan_accum();
    s_dwell_t0 = clock_time();

    stream_emit_sweep(cfg, "started", s_cur_ch, s_cfg.end_ch, 0, 0);
    stream_emit_cfg(cfg);
    return true;
}

void sweep_stop(sniffer_cfg_t *cfg, bool emit_event)
{
    if (s_state == SWEEP_OFF) {
        return;
    }
    s_state = SWEEP_OFF;
    if (emit_event) {
        stream_emit_sweep(cfg, "stopped", cfg->ch, -1, 0, 0);
    }
}

bool sweep_resume(sniffer_cfg_t *cfg)
{
    if (s_state != SWEEP_LOCKED) {
        return false;
    }
    int16_t next_ch = (int16_t)(s_cur_ch + s_cfg.step);
    if (next_ch > s_cfg.end_ch) {
        next_ch = s_cfg.start_ch;
    }
    s_state = SWEEP_SCANNING;
    enter_scan_channel(cfg, next_ch);
    stream_emit_sweep(cfg, "resumed", next_ch, -1, 0, 0);
    return true;
}

void sweep_on_packet(sniffer_cfg_t *cfg, const sniffer_pkt_t *pkt)
{
    if (s_state == SWEEP_OFF) {
        return;
    }
    if (s_cfg.crc_only && !pkt->crc_ok) {
        return;
    }

    if (s_state == SWEEP_LOCKED) {
        s_lock_rx_t0 = clock_time();
        return;
    }

    if (s_state == SWEEP_SCANNING) {
        if (pkt->ch != s_cur_ch) {
            return;
        }
        s_scan_hits++;
        if (pkt->crc_ok) {
            s_scan_crc_hits++;
        }
        s_scan_rssi_sum += (int32_t)pkt->rssi;
        if (pkt->rssi > s_scan_max_rssi) {
            s_scan_max_rssi = pkt->rssi;
        }
        if (s_cfg.lock_on_traffic && s_scan_hits >= s_cfg.min_hits) {
            enter_refining(cfg, s_cur_ch);
        }
        return;
    }

    if (s_state == SWEEP_REFINING) {
        if (s_refine_idx < s_refine_count && pkt->ch == s_refine[s_refine_idx].ch) {
            refine_slot_t *slot = &s_refine[s_refine_idx];
            slot->hits++;
            if (pkt->crc_ok) {
                slot->crc_ok_hits++;
            }
            slot->rssi_sum += (int32_t)pkt->rssi;
            if (pkt->rssi > slot->max_rssi) {
                slot->max_rssi = pkt->rssi;
            }
        }
    }
}

void sweep_poll(sniffer_cfg_t *cfg)
{
    if (s_state == SWEEP_OFF || !cfg->active) {
        return;
    }

    uint32_t dwell_us = (uint32_t)s_cfg.dwell_ms * 1000U;

    if (s_state == SWEEP_SCANNING) {
        if (clock_time_exceed(s_dwell_t0, dwell_us)) {
            int16_t next_ch = (int16_t)(s_cur_ch + s_cfg.step);
            if (next_ch > s_cfg.end_ch) {
                next_ch = s_cfg.start_ch;
            }
            enter_scan_channel(cfg, next_ch);
        }
        return;
    }

    if (s_state == SWEEP_REFINING) {
        if (clock_time_exceed(s_dwell_t0, dwell_us)) {
            s_refine_idx++;
            if (s_refine_idx >= s_refine_count) {
                finalize_refinement(cfg);
            } else {
                s_cur_ch = s_refine[s_refine_idx].ch;
                radio_retune_channel(cfg, s_cur_ch);
                s_dwell_t0 = clock_time();
            }
        }
        return;
    }

    if (s_state == SWEEP_LOCKED && s_cfg.hold_ms > 0) {
        uint32_t hold_us = s_cfg.hold_ms * 1000U;
        if (clock_time_exceed(s_lock_rx_t0, hold_us)) {
            sweep_resume(cfg);
        }
    }
}

sweep_state_t sweep_get_state(void)
{
    return s_state;
}
