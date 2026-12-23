/*
 * radio.c -- Generic 2.4 GHz GFSK passive RX driver with an IRQ-driven
 *            8-slot circular RX DMA ring buffer for Telink TLSR8258.
 */

#include "driver.h"
#include <string.h>
#include "radio.h"

#define RX_RING_SLOTS 8
#define RX_RING_MASK  (RX_RING_SLOTS - 1)
#define RX_SLOT_SIZE  288 /* Multiple of 16; holds up to 240 B payload + DMA header/trailer */

__attribute__((aligned(4))) static uint8_t rx_ring[RX_RING_SLOTS][RX_SLOT_SIZE];
static uint32_t          rx_ts[RX_RING_SLOTS];
static int16_t           rx_ch[RX_RING_SLOTS];
static volatile int16_t  rx_active_ch = -1;
static volatile uint8_t  rx_trx_off   = 0x45;
static volatile uint8_t  rx_head  = 0;
static volatile uint8_t  rx_tail  = 0;
static volatile uint32_t rx_drops = 0;

static uint32_t boot_tick    = 0;
static uint32_t last_rx_tick = 0;
static bool     have_last_rx = false;
static uint32_t pkt_count    = 0;

static uint8_t reverse_bits8(uint8_t b)
{
    b = (uint8_t)(((b & 0xF0) >> 4) | ((b & 0x0F) << 4));
    b = (uint8_t)(((b & 0xCC) >> 2) | ((b & 0x33) << 2));
    b = (uint8_t)(((b & 0xAA) >> 1) | ((b & 0x55) << 1));
    return b;
}

void radio_sync_msb_to_reg(const uint8_t *msb, uint8_t *reg_out, uint8_t len)
{
    for (uint8_t i = 0; i < len; i++) {
        reg_out[i] = reverse_bits8(msb[len - 1 - i]);
    }
}

const char *radio_rate_str(sniffer_rate_t rate)
{
    switch (rate) {
        case RATE_250K: return "250k";
        case RATE_500K: return "500k";
        case RATE_1M:   return "1m";
        case RATE_2M:   return "2m";
        default:        return "unset";
    }
}

const char *radio_len_mode_str(sniffer_len_mode_t mode)
{
    switch (mode) {
        case LEN_MODE_VAR:  return "var";
        case LEN_MODE_HDR1: return "hdr1";
        case LEN_MODE_RAW:  return "raw";
        default:            return "var";
    }
}

void radio_init_idle(sniffer_cfg_t *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->active    = false;
    cfg->rate      = RATE_UNSET;
    cfg->ch        = -1;
    cfg->sync_len     = 0;
    cfg->thresh       = 0;
    cfg->preamble_len = 4;
    cfg->len_mode     = LEN_MODE_VAR;
    cfg->len_param = 64;
    cfg->pn        = false;
    cfg->fmt       = FMT_JSON;

    rf_irq_disable(FLD_RF_IRQ_ALL);
    irq_disable_type(FLD_IRQ_ZB_RT_EN);
    rf_set_tx_rx_off();
    write_reg8(0xf02, 0x45);

    rx_head      = 0;
    rx_tail      = 0;
    rx_drops     = 0;
    boot_tick    = clock_time();
    last_rx_tick = boot_tick;
    have_last_rx = false;
    pkt_count    = 0;
}

bool radio_config_ready_for_sweep(const sniffer_cfg_t *cfg)
{
    if (cfg->rate == RATE_UNSET) {
        return false;
    }
    if (cfg->sync_len < 2 || cfg->sync_len > 5) {
        return false;
    }
    return true;
}

bool radio_config_ready(const sniffer_cfg_t *cfg)
{
    if (!radio_config_ready_for_sweep(cfg)) {
        return false;
    }
    if (cfg->ch < 0 || cfg->ch > SNIFFER_MAX_CH) {
        return false;
    }
    return true;
}

static RF_ModeTypeDef rate_to_sdk_mode(sniffer_rate_t rate)
{
    switch (rate) {
        case RATE_250K: return RF_MODE_PRIVATE_250K;
        case RATE_500K: return RF_MODE_PRIVATE_500K;
        case RATE_1M:   return RF_MODE_PRIVATE_1M;
        case RATE_2M:   return RF_MODE_PRIVATE_2M;
        default:        return RF_MODE_PRIVATE_500K;
    }
}

static inline void radio_arm_rx(void)
{
    write_reg8(0x800428, RF_TRX_MODE | BIT(0));
    write_reg8(0x800f02, (uint8_t)(rx_trx_off | BIT(5)));
}

static uint8_t rate_to_trx_off(sniffer_rate_t rate)
{
    return (rate == RATE_2M) ? 0x44 : 0x45;
}

bool radio_apply_config(sniffer_cfg_t *cfg)
{
    if (!radio_config_ready(cfg)) {
        return false;
    }

    rf_irq_disable(FLD_RF_IRQ_RX);
    irq_disable_type(FLD_IRQ_ZB_RT_EN);

    rf_set_tx_rx_off();
    reset_baseband();
    rf_multi_mode_drv_init(rate_to_sdk_mode(cfg->rate));

    if (!cfg->pn) {
        rf_pn_disable();
    }
    uint8_t pre_len = cfg->preamble_len;
    if (pre_len < 1 || pre_len > 16) {
        pre_len = 4;
        cfg->preamble_len = pre_len;
    }
    rf_set_preamble_len(pre_len);

    rx_trx_off = rate_to_trx_off(cfg->rate);
    rf_trx_state_set(RF_MODE_RX, (signed char)(cfg->ch / 2));
    write_reg8(0xf02, rx_trx_off);
    rf_set_channel_500k(cfg->ch, 0);

    if (cfg->len_mode == LEN_MODE_HDR1 || cfg->len_mode == LEN_MODE_RAW) {
        /* ShockBurst raw fixed-length capture mode */
        uint16_t raw_len = cfg->len_param;
        if (raw_len < 1) {
            raw_len = 1;
        } else if (raw_len > SNIFFER_MAX_PAYLOAD) {
            raw_len = SNIFFER_MAX_PAYLOAD;
        }
        write_reg8(0x404, (read_reg8(0x404) & ~0x07) | 0x03);
        write_reg8(0x406, (uint8_t)raw_len);
    }

    /* Program 2..5 byte sync word in raw Telink register order (0x408..0x40C) */
    uint8_t thresh = cfg->thresh;
    if (thresh < 8 || thresh > (uint8_t)(cfg->sync_len * 8)) {
        thresh = (uint8_t)(cfg->sync_len * 8);
        cfg->thresh = thresh;
    }
    rf_acc_len_set(cfg->sync_len);
    write_reg8(0x405, cfg->sync_len);
    write_reg8(0x420, thresh);
    for (uint8_t i = 0; i < cfg->sync_len; i++) {
        write_reg8(0x408 + i, cfg->sync[i]);
    }
    write_reg8(0x407, 0x01); /* Enable Pipe 0 only */

    /* Reset circular DMA ring and arm passive RX */
    rx_active_ch = cfg->ch;
    rx_head = 0;
    rx_tail = 0;
    rx_ring[0][0] = 0;
    rx_ring[0][1] = 0;
    rf_rx_buffer_set(rx_ring[0], RX_SLOT_SIZE, 0);
    rf_rx_buffer_reconfig((unsigned short)(uint32_t)rx_ring[0]);

    rf_irq_clr_src(FLD_RF_IRQ_ALL);
    rf_rx_finish_clear_flag();
    radio_arm_rx();
    sleep_us(200); /* PLL/VCO + AGC settle guard */
    rf_irq_clr_src(FLD_RF_IRQ_ALL);
    rf_rx_finish_clear_flag();
    rx_ring[0][0] = 0;
    rx_ring[0][1] = 0;
    rf_irq_enable(FLD_RF_IRQ_RX);
    irq_enable_type(FLD_IRQ_ZB_RT_EN);

    cfg->active  = true;
    have_last_rx = false;
    return true;
}

bool radio_retune_channel(sniffer_cfg_t *cfg, int16_t ch)
{
    if (ch < 0 || ch > SNIFFER_MAX_CH) {
        return false;
    }
    if (!cfg->active) {
        cfg->ch = ch;
        return radio_apply_config(cfg);
    }

    rf_irq_disable(FLD_RF_IRQ_RX);
    irq_disable_type(FLD_IRQ_ZB_RT_EN);

    rf_set_tx_rx_off();
    rf_trx_state_set(RF_MODE_RX, (signed char)(ch / 2));
    write_reg8(0xf02, rate_to_trx_off(cfg->rate));
    rf_set_channel_500k(ch, 0);

    cfg->ch      = ch;
    rx_active_ch = ch;
    rx_head      = 0;
    rx_tail      = 0;
    rx_ring[0][0] = 0;
    rx_ring[0][1] = 0;
    rf_rx_buffer_reconfig((unsigned short)(uint32_t)rx_ring[0]);

    rf_irq_clr_src(FLD_RF_IRQ_ALL);
    rf_rx_finish_clear_flag();
    radio_arm_rx();

    /* Allow VCO/PLL and AGC to settle before enabling RX capture on new channel */
    sleep_us(200);
    rf_irq_clr_src(FLD_RF_IRQ_ALL);
    rf_rx_finish_clear_flag();
    rx_ring[0][0] = 0;
    rx_ring[0][1] = 0;

    rf_irq_enable(FLD_RF_IRQ_RX);
    irq_enable_type(FLD_IRQ_ZB_RT_EN);
    return true;
}

void radio_stop(sniffer_cfg_t *cfg)
{
    rf_irq_disable(FLD_RF_IRQ_RX);
    irq_disable_type(FLD_IRQ_ZB_RT_EN);
    rf_set_tx_rx_off();
    write_reg8(0xf02, rate_to_trx_off(cfg->rate));
    rf_irq_clr_src(FLD_RF_IRQ_ALL);

    rx_head      = 0;
    rx_tail      = 0;
    cfg->active  = false;
    have_last_rx = false;
}

/*
 * RAM-resident RF RX interrupt handler.
 * Performs zero-copy DMA slot rotation into the 8-slot circular ring and
 * immediately re-arms passive RX (<5 us turnaround).
 */
_attribute_ram_code_sec_noinline_ void radio_irq_handler(void)
{
    unsigned short rf_irq = rf_irq_src_get();
    if (rf_irq & FLD_RF_IRQ_RX) {
        rf_irq_clr_src(FLD_RF_IRQ_RX);

        uint8_t head = rx_head;
        uint8_t next = (uint8_t)((head + 1) & RX_RING_MASK);

        if (next == rx_tail) {
            /* Ring full: count drop and reuse current uncommitted slot */
            rx_drops++;
            rx_ring[head][0] = 0;
            rx_ring[head][1] = 0;
            rf_rx_buffer_reconfig((unsigned short)(uint32_t)rx_ring[head]);
        } else {
            rx_ts[head] = clock_time();
            rx_ch[head] = rx_active_ch;
            rx_head = next;
            rx_ring[next][0] = 0;
            rx_ring[next][1] = 0;
            rf_rx_buffer_reconfig((unsigned short)(uint32_t)rx_ring[next]);
        }

        radio_arm_rx();
    }
}

bool radio_pop_packet(const sniffer_cfg_t *cfg, sniffer_pkt_t *out)
{
    uint8_t tail = rx_tail;
    if (tail == rx_head) {
        return false;
    }

    const uint8_t *buf = rx_ring[tail];
    uint32_t tick = rx_ts[tail];
    out->ch = rx_ch[tail];

    uint32_t dma_len = (uint32_t)buf[0] | ((uint32_t)buf[1] << 8);
    if (dma_len < 4 || (dma_len + 4) > RX_SLOT_SIZE) {
        rx_tail = (uint8_t)((tail + 1) & RX_RING_MASK);
        return false;
    }

    uint8_t raw_rssi = buf[dma_len + 2];
    out->rssi = (int8_t)((int)raw_rssi - 110);

    const uint8_t *src = &buf[4];
    uint32_t plen = 0;

    if (cfg->len_mode == LEN_MODE_VAR) {
        out->crc_ok = RF_TPLL_PACKET_CRC_OK(buf) ? 1 : 0;
        src = &buf[6];
        if (RF_TPLL_PACKET_LENGTH_OK(buf)) {
            plen = (uint32_t)(buf[4] & 0x3F);
        } else if (dma_len > 11) {
            plen = dma_len - 11;
        }
        if (6 + plen > RX_SLOT_SIZE) {
            plen = RX_SLOT_SIZE - 6;
        }
    } else {
        out->crc_ok = RF_SB_PACKET_CRC_OK(buf) ? 1 : 0;
        uint32_t avail = (dma_len >= 10) ? (dma_len - 10) : 0;
        if (avail > cfg->len_param) {
            avail = cfg->len_param;
        }
        if (cfg->len_mode == LEN_MODE_HDR1 && avail > 0) {
            uint32_t want = (uint32_t)src[0] + 3; /* 1B len + payload + 2B CRC */
            plen = (want <= avail) ? want : avail;
        } else {
            plen = avail;
        }
    }

    if (plen > SNIFFER_MAX_PAYLOAD) {
        plen = SNIFFER_MAX_PAYLOAD;
    }
    if (plen > 0) {
        memcpy(out->data, src, plen);
    }
    out->len = (uint16_t)plen;

    out->ts_us = (tick - boot_tick) / 16;
    if (have_last_rx) {
        out->dt_us = (tick - last_rx_tick) / 16;
    } else {
        out->dt_us = 0;
        have_last_rx = true;
    }
    last_rx_tick = tick;
    pkt_count++;

    rx_tail = (uint8_t)((tail + 1) & RX_RING_MASK);
    return true;
}

uint32_t radio_get_drops(void)
{
    return rx_drops;
}

uint32_t radio_get_pkt_count(void)
{
    return pkt_count;
}

void radio_clear_stats(void)
{
    unsigned char irq_st = irq_disable();
    rx_drops     = 0;
    boot_tick    = clock_time();
    last_rx_tick = boot_tick;
    have_last_rx = false;
    pkt_count    = 0;
    irq_restore(irq_st);
}
