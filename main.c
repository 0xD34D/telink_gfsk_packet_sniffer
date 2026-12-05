#include "driver.h"
#include <string.h>
#include "printf_uart.h"

#ifndef _attribute_ram_code_
#define _attribute_ram_code_ _attribute_ram_code_sec_
#endif

#ifndef rf_rx_finish
#define rf_rx_finish rf_is_rx_finish
#endif

#define rf_rx_buffer_reconfig(buf) rf_rx_buffer_reconfig((unsigned short)(uint32_t)(buf))

/* =========================================================================
 * Hardware Pinout (Nebular Tag / TLSR8258)
 * ========================================================================= */
#define LED_RED     GPIO_PB4
#define LED_GREEN   GPIO_PD3
#define UART_TXD    GPIO_PB1
#define UART_RXD    GPIO_PA0

static inline void led_red_on(void)     { gpio_write(LED_RED, 0); }
static inline void led_red_off(void)    { gpio_write(LED_RED, 1); }
static inline void led_green_on(void)   { gpio_write(LED_GREEN, 0); }
static inline void led_green_off(void)  { gpio_write(LED_GREEN, 1); }

static void led_init(void) {
    gpio_set_func(LED_RED, AS_GPIO);
    gpio_set_output_en(LED_RED, 1);
    gpio_set_input_en(LED_RED, 0);
    led_red_off();

    gpio_set_func(LED_GREEN, AS_GPIO);
    gpio_set_output_en(LED_GREEN, 1);
    gpio_set_input_en(LED_GREEN, 0);
    led_green_off();
}

/* =========================================================================
 * UART Low-Level Functions (921600 8N1 on PB1 TX, PA0 RX)
 * ========================================================================= */
#define UART_RX_DMA_BUF_LEN 64
__attribute__((aligned(4))) static uint8_t uart_rx_dma_buf[UART_RX_DMA_BUF_LEN];

static void uart_init_sniffer(void) {
    gpio_set_func(UART_TXD, AS_UART);
    gpio_set_func(UART_RXD, AS_GPIO);
    gpio_set_input_en(UART_RXD, 1);
    gpio_set_output_en(UART_RXD, 0);

    uart_recbuff_init(uart_rx_dma_buf, sizeof(uart_rx_dma_buf));
    uart_gpio_set(UART_TX_PB1, UART_RX_PA0);

    /* 921600 baud @ 24MHz sys_clk: (div+1)*(bwpc+1) = 2*13 = 26 -> 923077 baud (+0.16%) */
    uart_reset();
    uart_init(1, 12, PARITY_NONE, STOP_BIT_ONE);

    uart_dma_enable(1, 1); /* TX and RX via hardware DMA */
    dma_chn_irq_status_clr(FLD_DMA_CHN_UART_RX);
    irq_disable_type(FLD_IRQ_UART_EN);

    sleep_us(10000);
}

/* =========================================================================
 * Radio Configuration — Native 5B Check-In Correlator
 * ========================================================================= */
#define RF_RX_BUF_SIZE 256
static uint8_t rf_rx_buf[RF_RX_BUF_SIZE] __attribute__((aligned(4)));

/* Two listen modes, toggled live with 'm':
 *   MODE_TAG    - 5-byte native correlator, 180-byte 5x-repetition tag check-in frames.
 *   MODE_BEACON - 4-byte store-beacon correlator, direct (non-5x) AP beacon frames. */
typedef enum { MODE_TAG = 0, MODE_BEACON = 1 } sniff_mode_t;

static const uint8_t acc_native_sync[5] = {0xF8, 0x3E, 0x0F, 0x83, 0xE0}; /* 5B native checkin */
static const uint8_t acc_beacon_sync[4] = {0x53, 0x3E, 0x6C, 0x8D};       /* 4B AP store beacon */

/* Fixed RX capture length written to reg 0x406 in ShockBurst Mode 3.
 * Telink DMA appends 10 bytes of metadata, so dma_len arrives as BEACON_MAX_LEN + 10. */
#define BEACON_MAX_LEN 64

static sniff_mode_t current_mode     = MODE_TAG; /* 'm' toggles */
static int16_t  current_500k_chn = 2; /* 2401.0 MHz */
static uint32_t packet_count     = 0;
static uint32_t last_rx_tick     = 0;
static bool     verbose_output   = true;  /* 'v' toggles. Off => raw HEX line per packet only. */

static void set_rx_hardware(void) {
    rf_set_tx_rx_off();
    rf_trx_state_set(RF_MODE_RX, (signed char)(current_500k_chn / 2));
    write_reg8(0xf02, 0x45);
    rf_set_channel_500k(current_500k_chn, 0);

    /* ShockBurst 500 kbps Mode 3 */
    write_reg8(0x404, (read_reg8(0x404) & ~0x07) | 0x03);

    if (current_mode == MODE_TAG) {
        /* 5-byte native sync word, fixed 180-byte 5x-repetition check-in frame */
        rf_acc_len_set(5);
        write_reg8(0x405, 5);
        write_reg8(0x420, 5 * 8);
        for (uint8_t i = 0; i < 5; i++) {
            write_reg8(0x408 + i, acc_native_sync[i]);
        }
        write_reg8(0x407, 0x01); /* Enable Pipe 0 only */
        write_reg8(0x406, 180);  /* 180-byte 5x-repetition check-in frame */
    } else {
        /* 4-byte store-beacon sync word, short direct (non-5x) beacon frame */
        rf_acc_len_set(4);
        write_reg8(0x405, 4);
        write_reg8(0x420, 4 * 8);
        for (uint8_t i = 0; i < 4; i++) {
            write_reg8(0x408 + i, acc_beacon_sync[i]);
        }
        write_reg8(0x407, 0x01);           /* Enable Pipe 0 only */
        write_reg8(0x406, BEACON_MAX_LEN);  /* max-length filter for the short beacon frame */
    }

    rf_rx_buf[0] = 0;
    rf_rx_buf[1] = 0;
    rf_rx_buffer_reconfig(rf_rx_buf);
    rf_rx_finish_clear_flag();
    rf_set_rxmode();
}

static void radio_init_sniffer(void) {
    reset_baseband();
    rf_drv_init(RF_MODE_PRIVATE_500K);
    rf_set_preamble_len(4);
    rf_set_power_level_index(RF_POWER_P10p46dBm);

    rf_rx_buffer_set(rf_rx_buf, RF_RX_BUF_SIZE, 0);
    set_rx_hardware();
}

/* =========================================================================
 * 5x-Repetition Majority-Voting Decoder
 * ========================================================================= */
static void decode_5x_repetition_range(const uint8_t *in_bytes, uint8_t *out_bytes, int start_byte, int count_bytes) {
    int start_bit = start_byte * 8;
    int end_bit = (start_byte + count_bytes) * 8;
    for (int b = start_byte; b < start_byte + count_bytes; b++) {
        out_bytes[b] = 0;
    }
    for (int out_bit = start_bit; out_bit < end_bit; out_bit++) {
        int ones = 0;
        for (int k = 0; k < 5; k++) {
            int idx = out_bit * 5 + k;
            uint8_t b = in_bytes[idx >> 3];
            if ((b >> (7 - (idx & 7))) & 1) ones++;
        }
        if (ones >= 3) {
            out_bytes[out_bit >> 3] |= (1 << (7 - (out_bit & 7)));
        }
    }
}

/* =========================================================================
 * Packet Processing & Diagnostic Logging
 * ========================================================================= */
/* CRC-16/CCITT (poly 0x1021), arbitrary seed. Used for the G3 two-stage application CRC. */
static uint16_t crc16_ccitt(const uint8_t *data, int len, uint16_t seed) {
    uint16_t c = seed;
    for (int i = 0; i < len; i++) {
        c ^= (uint16_t)data[i] << 8;
        for (int b = 0; b < 8; b++)
            c = (c & 0x8000) ? (uint16_t)((c << 1) ^ 0x1021) : (uint16_t)(c << 1);
    }
    return c;
}

/* Two-stage app CRC for G3 frames: CRC over frame[0..23] (seed 0), then fold the
 * 4-byte Tag ID (frame[4..7]); compared against the little-endian value at frame[24..25]. */
static bool g3_appcrc_ok(const uint8_t *p) {
    uint16_t s1 = crc16_ccitt(p, 24, 0x0000);
    uint16_t s2 = crc16_ccitt(&p[4], 4, s1);
    return p[24] == (uint8_t)(s2 & 0xFF) && p[25] == (uint8_t)(s2 >> 8);
}

/* Two-stage app CRC for G4 frames: CRC over frame[0..23] (seed 0), then fold the
 * 4-byte Tag ID (frame[1..4]); compared against the little-endian value at frame[24..25]. */
static bool g4_appcrc_ok(const uint8_t *p) {
    uint16_t s1 = crc16_ccitt(p, 24, 0x0000);
    uint16_t s2 = crc16_ccitt(&p[1], 4, s1);
    return p[24] == (uint8_t)(s2 & 0xFF) && p[25] == (uint8_t)(s2 >> 8);
}

static const char *hw_model_name(uint32_t hw_prof) {
    if (hw_prof == 0x0C610D49) return "1.54\" BWRY";
    if (hw_prof == 0x0C860DFE || hw_prof == 0x0C5B0D3D) return "2.66\" BWRY";
    return "Nebular ESL";
}

static void process_tag_packet(uint32_t rx_tick) {
    uint32_t dma_len = rf_rx_buf[0] | (rf_rx_buf[1] << 8);
    if (dma_len < 180 || dma_len > 220) {
        /* Native 5B check-in frames are 180 bytes; anything else is noise on this sync word. */
        return;
    }

    /* Snapshot current DMA buffer so radio can immediately re-arm without collision */
    static uint8_t pkt_copy[RF_RX_BUF_SIZE];
    memcpy(pkt_copy, rf_rx_buf, (dma_len + 6 > RF_RX_BUF_SIZE) ? RF_RX_BUF_SIZE : (dma_len + 6));

    /* Decode the full 32-byte frame from the 5x-repetition payload */
    uint8_t decoded_buf[32];
    decode_5x_repetition_range(&pkt_copy[24], decoded_buf, 0, 32);

    uint8_t *payload = &decoded_buf[4];
    uint8_t payload_len = 26;

    /* Re-arm RX buffer immediately */
    rf_rx_buf[0] = 0;
    rf_rx_buf[1] = 0;
    rf_rx_buffer_reconfig(rf_rx_buf);
    rf_rx_finish_clear_flag();
    rf_set_rxmode();

    uint8_t ftype = payload[0];

    /* Turnaround / Delta T Calculation */
    uint32_t delta_ticks = rx_tick - last_rx_tick;
    uint32_t delta_us    = delta_ticks / 16;
    last_rx_tick         = rx_tick;

    /* Verbose mode: full decoded output. Non-verbose: only the raw HEX line per packet
     * (for noisy environments with hundreds of tags transmitting). Toggle with 'v'. */
    if (verbose_output) {
    uint8_t raw_rssi = pkt_copy[dma_len + 2];
    int8_t rssi_dbm = (int8_t)raw_rssi - 110;
    uint8_t pipe = (pkt_copy[dma_len + 3] >> 3) & 0x07;
    bool hw_crc_ok = RF_SB_PACKET_CRC_OK(pkt_copy);

    printf("\n============================================================\n");
    printf("📡 [SNIFFER] PKT #%d | ", (int)packet_count);

    /* Microsecond Delta since previous packet */
    if (packet_count > 1) {
        if (delta_us >= 1000) {
            printf("Δt=%d.%03d ms | ", (int)(delta_us / 1000), (int)(delta_us % 1000));
        } else {
            printf("Δt=%d us | ", (int)delta_us);
        }
    }

    printf("RSSI: %d dBm | Pipe: %d | CRC: %s\n", (int)rssi_dbm, (int)pipe, hw_crc_ok ? "OK" : "CRC_FAIL");
    printf("------------------------------------------------------------\n");

    /* Classification & Opcode Decoding */
    if (ftype == 0x91) {
        /* Periodic check-in (sent on check-ins 0..8 of each 10-beacon cycle). */
        uint16_t slot_val = (uint16_t)payload[9] | ((uint16_t)(payload[10] & 0x0F) << 8);
        uint8_t  batt_adc = (payload[10] >> 4) & 0x0F;
        uint32_t hw_prof  = (uint32_t)payload[20] | ((uint32_t)payload[21] << 8) |
                            ((uint32_t)payload[22] << 16) | ((uint32_t)payload[23] << 24);
        printf("  🔼 [UPLINK] 0x91 Tag Check-In\n");
        printf("     Tag ID : %02X:%02X:%02X:%02X | GW: %02X:%02X:%02X | State: 0x%02X | App CRC: %s\n",
               payload[1], payload[2], payload[3], payload[4],
               payload[5], payload[6], payload[7], payload[8],
               g4_appcrc_ok(payload) ? "OK" : "FAIL");
        printf("     Model  : %s (%02X %02X %02X %02X) | Slot: %u | Batt: %u/15 | Ch: %u\n",
               hw_model_name(hw_prof), payload[20], payload[21], payload[22], payload[23],
               (unsigned)slot_val, (unsigned)batt_adc, (unsigned)payload[11]);
        printf("     BcnCh  : %u | MaskIdx: %u | Temp: %d C | Build: 0x%02X | Mark: '%c' | FW: %02X %02X %02X\n",
               (unsigned)payload[12], (unsigned)payload[13], (int)(int8_t)payload[14], payload[15],
               (payload[16] >= 0x20 && payload[16] < 0x7F) ? payload[16] : '.',
               payload[17], payload[18], payload[19]);
    } else if (ftype == 0x8A) {
        /* Periodic diagnostic check-in (sent every 10th check-in instead of 0x91). */
        printf("  🔼 [UPLINK] 0x8A Periodic Diagnostic Check-In\n");
        printf("     Tag ID : %02X:%02X:%02X:%02X | App CRC: %s\n",
               payload[1], payload[2], payload[3], payload[4],
               g4_appcrc_ok(payload) ? "OK" : "FAIL");
        if (payload[6] == 0xFF) {
            printf("     BcnRSSI: unsynced | OTALoss: %u%% | LastErr: 0x%02X | Temp: %d C | Resyncs: %u\n",
                   (unsigned)payload[7], payload[8], (int)(int8_t)payload[9], (unsigned)payload[10]);
        } else {
            printf("     BcnRSSI: -%u dBm | OTALoss: %u%% | LastErr: 0x%02X | Temp: %d C | Resyncs: %u\n",
                   (unsigned)payload[6], (unsigned)payload[7], payload[8],
                   (int)(int8_t)payload[9], (unsigned)payload[10]);
        }
    } else if (ftype == 0x93 || ftype == 0x96 || ftype == 0x99) {
        /* Association (0x93), re-association (0x96), and roaming (0x99) requests. */
        const char *kind = (ftype == 0x93) ? "Association Request" :
                           (ftype == 0x96) ? "Re-Association Request" : "Roaming Request";
        uint16_t slot_val = (uint16_t)payload[6] | ((uint16_t)(payload[7] & 0x0F) << 8);
        uint8_t  batt_adc = (payload[7] >> 5) & 0x07;
        uint32_t hw_prof  = (uint32_t)payload[17] | ((uint32_t)payload[18] << 8) |
                            ((uint32_t)payload[19] << 16) | ((uint32_t)payload[20] << 24);
        printf("  🔼 [UPLINK] 0x%02X %s\n", ftype, kind);
        printf("     Tag ID : %02X:%02X:%02X:%02X | Seq: 0x%02X | Slot: %u | Batt: %u/7 | Ch: %u | App CRC: %s\n",
               payload[1], payload[2], payload[3], payload[4], payload[5],
               (unsigned)slot_val, (unsigned)batt_adc, (unsigned)payload[8],
               g4_appcrc_ok(payload) ? "OK" : "FAIL");
        printf("     State  : 0x%02X | Aux: %02X %02X | GW: %02X:%02X:%02X | BcnCh: %u | MaskIdx: %u\n",
               payload[9], payload[10], payload[11],
               payload[12], payload[13], payload[14], (unsigned)payload[15], (unsigned)payload[16]);
        printf("     Model  : %s (%02X %02X %02X %02X) | FW: %02X %02X %02X\n",
               hw_model_name(hw_prof), payload[17], payload[18], payload[19], payload[20],
               payload[21], payload[22], payload[23]);
    } else if (ftype == 0x94) {
        /* Fast-poll / association status uplink. */
        uint16_t slot_val = (uint16_t)payload[6] | ((uint16_t)(payload[7] & 0x0F) << 8);
        uint8_t  batt_adc = (payload[7] >> 4) & 0x0F;
        printf("  🔼 [UPLINK] 0x94 Fast-Poll / Assoc Status\n");
        printf("     Tag ID : %02X:%02X:%02X:%02X | Seq: 0x%02X | Slot: %u | Batt: %u/15 | Ch: %u | App CRC: %s\n",
               payload[1], payload[2], payload[3], payload[4], payload[5],
               (unsigned)slot_val, (unsigned)batt_adc, (unsigned)payload[8],
               g4_appcrc_ok(payload) ? "OK" : "FAIL");
        printf("     State  : 0x%02X | Flags: 0x%02X | BCD ID: %02X%02X%02X%02X | GW: %02X:%02X:%02X:%02X\n",
               payload[9], payload[10],
               payload[11], payload[12], payload[13], payload[14],
               payload[15], payload[16], payload[17], payload[18]);
        printf("     BcnCh  : %u | MaskIdx: %u | Mark: %02X %02X\n",
               (unsigned)payload[19], (unsigned)payload[20], payload[21], payload[22]);
    } else if (ftype == 0x97) {
        /* Sync / retry uplink. */
        uint16_t slot_val = (uint16_t)payload[6] | ((uint16_t)(payload[7] & 0x0F) << 8);
        uint8_t  batt_adc = (payload[7] >> 5) & 0x07;
        uint32_t hw_prof  = (uint32_t)payload[16] | ((uint32_t)payload[17] << 8) |
                            ((uint32_t)payload[18] << 16) | ((uint32_t)payload[19] << 24);
        printf("  🔼 [UPLINK] 0x97 Sync / Retry Request\n");
        printf("     Tag ID : %02X:%02X:%02X:%02X | Seq: 0x%02X | Slot: %u | Batt: %u/7 | Ch: %u | App CRC: %s\n",
               payload[1], payload[2], payload[3], payload[4], payload[5],
               (unsigned)slot_val, (unsigned)batt_adc, (unsigned)payload[8],
               g4_appcrc_ok(payload) ? "OK" : "FAIL");
        printf("     State  : 0x%02X | Aux: 0x%02X | GW: %02X:%02X:%02X | BcnCh: %u | MaskIdx: %u | Sync: %u\n",
               payload[9], payload[10], payload[11], payload[12], payload[13],
               (unsigned)payload[14], (unsigned)payload[15], (unsigned)payload[23]);
        printf("     Model  : %s (%02X %02X %02X %02X) | FW: %02X %02X %02X\n",
               hw_model_name(hw_prof), payload[16], payload[17], payload[18], payload[19],
               payload[20], payload[21], payload[22]);
    } else if (ftype == 0x98) {
        /* Neighbor / channel report uplink. */
        uint16_t slot_val = (uint16_t)payload[6] | ((uint16_t)(payload[7] & 0x0F) << 8);
        uint16_t tgt_slot = (uint16_t)payload[10] | ((uint16_t)(payload[11] & 0x0F) << 8);
        printf("  🔼 [UPLINK] 0x98 Neighbor / Channel Report\n");
        printf("     Tag ID : %02X:%02X:%02X:%02X | Seq: 0x%02X | Slot: %u | Ch: %u | State: 0x%02X | App CRC: %s\n",
               payload[1], payload[2], payload[3], payload[4], payload[5],
               (unsigned)slot_val, (unsigned)payload[8], payload[9],
               g4_appcrc_ok(payload) ? "OK" : "FAIL");
        printf("     Target : Slot %u | Ch %u\n", (unsigned)tgt_slot, (unsigned)payload[12]);
    } else if (ftype == 0x51 || ftype == 0x52) {
        /* Event / status / NFC fast-bind uplink (0x51 = strict sync, 0x52 = standard). */
        uint16_t raw_slot = (uint16_t)payload[7] | ((uint16_t)(payload[8] & 0x0F) << 8);
        uint8_t  batt_adc = (payload[8] >> 4) & 0x0F;
        uint8_t  subtype  = payload[10];
        const char *sub_str = (subtype == 0x03) ? "Task Status" :
                              (subtype == 0x04) ? "Battery Report" :
                              (subtype == 0x06) ? "OTA Missing-Chunk Report" :
                              (subtype == 0x08) ? "Event Status 0x08" :
                              (subtype == 0x09) ? "Event Status 0x09" :
                              (subtype == 0x0C) ? "State Event" :
                              (subtype == 0x81) ? "NFC Fast-Bind (payload)" :
                              (subtype == 0x82) ? "NFC Fast-Bind (short)" : "Unknown Subtype";
        printf("  🔼 [UPLINK] 0x%02X %s (Sub 0x%02X)\n", ftype, sub_str, subtype);
        printf("     Tag ID : %02X:%02X:%02X:%02X | Seq: 0x%02X | State: 0x%02X | Slot: %u | Batt: %u/15 | Ch: %u | App CRC: %s\n",
               payload[1], payload[2], payload[3], payload[4], payload[5], payload[6],
               (unsigned)raw_slot, (unsigned)batt_adc, (unsigned)payload[9],
               g4_appcrc_ok(payload) ? "OK" : "FAIL");
        if (subtype == 0x03) {
            printf("     Status : Code 0x%02X | Detail 0x%02X\n", payload[11], payload[12]);
        } else if (subtype == 0x04) {
            printf("     Battery: ADC 0x%02X (%u)\n", payload[11], (unsigned)payload[11]);
        } else if (subtype == 0x06) {
            uint16_t start_idx = (uint16_t)payload[12] | ((uint16_t)payload[13] << 8);
            uint16_t end_idx   = (uint16_t)payload[14] | ((uint16_t)payload[15] << 8);
            printf("     OTA    : Sess 0x%02X | Range %u..%u | Mask: %02X %02X %02X %02X %02X %02X %02X %02X\n",
                   payload[11], (unsigned)start_idx, (unsigned)end_idx,
                   payload[16], payload[17], payload[18], payload[19],
                   payload[20], payload[21], payload[22], payload[23]);
        } else if (subtype == 0x08 || subtype == 0x09) {
            uint16_t param = (uint16_t)payload[11] | ((uint16_t)payload[12] << 8);
            printf("     Event  : Param 0x%04X (%u) | Flag 0x%02X\n",
                   (unsigned)param, (unsigned)param, payload[13]);
        } else if (subtype == 0x0C) {
            printf("     Event  : Value 0x%02X\n", payload[13]);
        } else if (subtype == 0x81 || subtype == 0x82) {
            printf("     Bind   : Session %02X %02X", payload[11], payload[12]);
            if (subtype == 0x81) {
                printf(" | Data: %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X",
                       payload[13], payload[14], payload[15], payload[16],
                       payload[17], payload[18], payload[19], payload[20],
                       payload[21], payload[22], payload[23]);
            }
            printf("\n");
        }
    } else if (ftype == 0x70 || ftype == 0x71) {
        /* Diagnostic / flash-readback upload request (0x70) and ACK (0x71). */
        uint16_t slot_val = (uint16_t)payload[19] | ((uint16_t)(payload[20] & 0x0F) << 8);
        uint8_t  batt_adc = (payload[20] >> 4) & 0x0F;
        uint16_t data_len = (uint16_t)payload[12] | ((uint16_t)payload[13] << 8);
        printf("  🔼 [UPLINK] 0x%02X Upload %s\n",
               ftype, (ftype == 0x70) ? "Request" : "ACK");
        printf("     Tag ID : %02X:%02X:%02X:%02X | Seq: 0x%02X | Slot: %u | Batt: %u/15 | Ch: %u | App CRC: %s\n",
               payload[1], payload[2], payload[3], payload[4], payload[5],
               (unsigned)slot_val, (unsigned)batt_adc, (unsigned)payload[21],
               g4_appcrc_ok(payload) ? "OK" : "FAIL");
        if (ftype == 0x70) {
            printf("     Upload : DataCh %u | Type 0x%02X | Len %u | Key %02X %02X %02X %02X\n",
                   (unsigned)payload[6], payload[7], (unsigned)data_len,
                   payload[15], payload[16], payload[17], payload[18]);
        } else {
            printf("     Upload : DataCh %u | St 0x%02X | Slot/Type %02X %02X | Off %02X %02X | Len %u | Flg 0x%02X | Key %02X %02X %02X %02X\n",
                   (unsigned)payload[6], payload[7], payload[8], payload[9],
                   payload[10], payload[11], (unsigned)data_len, payload[14],
                   payload[15], payload[16], payload[17], payload[18]);
        }
    } else if (ftype == 0x8F || ftype == 0x81 || ftype == 0x82) {
        /* Gen3 (G3) check-in family: a 26B frame sharing the same 2.4 GHz GenFSK PHY,
         * 5x-repetition codec and access code, so it arrives on this path. The opcode
         * encodes the trigger (0x81 autonomous heartbeat, 0x82 variant, 0x8F NFC-triggered),
         * family marker '>' (0x3E) at payload[19]. Telemetry fields shown raw.
         *   [0]=opcode  [1..3]=product code  [4..7]=Tag ID  [8..11]=identity/status
         *   [12..18]=telemetry  [19]='>' marker  [20..23]=trailer  [24..25]=app CRC */
        const char *g3src = (ftype == 0x81) ? "autonomous heartbeat, ~minutes" :
                            (ftype == 0x82) ? "variant" : "NFC-triggered";
        printf("  🔼 [UPLINK/G3] 0x%02X Tag Check-In (%s, 180B 5x-repetition on Ch 2)\n", ftype, g3src);
        printf("     Tag ID : %02X:%02X:%02X:%02X | Product: '%c%c' v%02X | App CRC: %s\n",
               payload[4], payload[5], payload[6], payload[7],
               (payload[1] >= 0x20 && payload[1] < 0x7F) ? payload[1] : '.',
               (payload[2] >= 0x20 && payload[2] < 0x7F) ? payload[2] : '.', payload[3],
               g3_appcrc_ok(payload) ? "OK" : "FAIL");
        printf("     Marker : 0x%02X %s | Status: %02X %02X %02X %02X\n",
               payload[19], (payload[19] == 0x3E) ? "'>' (G3 OK)" : "(UNEXPECTED!)",
               payload[8], payload[9], payload[10], payload[11]);
        printf("     Telemetry: %02X %02X %02X %02X %02X %02X %02X | Trailer: %02X %02X %02X %02X\n",
               payload[12], payload[13], payload[14], payload[15], payload[16], payload[17], payload[18],
               payload[20], payload[21], payload[22], payload[23]);
    } else if (ftype == 0x84 || ftype == 0x86) {
        /* G3 registration (0x84) / capability (0x86) uplinks; layout differs from the
         * 0x8F check-in, so identify and raw-dump only. */
        printf("  🔼 [UPLINK/G3] 0x%02X %s uplink\n",
               ftype, (ftype == 0x84) ? "Registration" : "Capability");
    } else {
        printf("  📦 [FRAME] Raw Opcode: 0x%02X (Len %dB)\n", ftype, payload_len);
    }
    } /* end verbose_output */

    /* Raw Hex Dump of the decoded 26-byte frame (printed in both modes) */
    printf(verbose_output ? "     HEX: " : "HEX: ");
    for (uint8_t i = 0; i < payload_len && i < 220; i += 16) {
        /* One printf() per 16 bytes (not per byte) so each DMA transfer carries a useful amount of data */
        char hexline[16 * 3 + 1];
        int n = 0;
        for (uint8_t j = i; j < payload_len && j < 220 && j < i + 16; j++) {
            hexline[n++] = "0123456789ABCDEF"[payload[j] >> 4];
            hexline[n++] = "0123456789ABCDEF"[payload[j] & 0x0F];
            hexline[n++] = ' ';
        }
        hexline[n] = '\0';
        printf("%s", hexline);
    }
    printf("\n");
}

/* =========================================================================
 * AP Store-Beacon Processing (direct, non-5x; 4-byte correlator)
 * ========================================================================= */
static void process_beacon_packet(uint32_t rx_tick) {
    uint32_t dma_len = rf_rx_buf[0] | (rf_rx_buf[1] << 8);
    if (dma_len < 4 || dma_len > (BEACON_MAX_LEN + 16)) {
        return;
    }

    /* Snapshot the DMA buffer so the radio can re-arm without colliding with the decode. */
    static uint8_t pkt_copy[RF_RX_BUF_SIZE];
    uint32_t copy_len = (dma_len + 6 > RF_RX_BUF_SIZE) ? RF_RX_BUF_SIZE : (dma_len + 6);
    memcpy(pkt_copy, rf_rx_buf, copy_len);

    /* Re-arm RX buffer immediately */
    rf_rx_buf[0] = 0;
    rf_rx_buf[1] = 0;
    rf_rx_buffer_reconfig(rf_rx_buf);
    rf_rx_finish_clear_flag();
    rf_set_rxmode();

    const uint8_t *frame = &pkt_copy[4];
    const uint8_t *b = frame;
    bool has_sb_len = false;
    bool known_beacon = false;
    uint32_t frame_len = (dma_len > BEACON_MAX_LEN) ? BEACON_MAX_LEN : dma_len;

    if ((frame[0] == 0x12 && frame[1] == 0x14) || (frame[0] == 0x0F && frame[1] == 0x11)) {
        has_sb_len = true;
        known_beacon = true;
        b = &frame[1];
        frame_len = (uint32_t)frame[0] + 3;
    } else if (frame[0] == 0x11 || frame[0] == 0x14) {
        known_beacon = true;
        frame_len = frame[0];
    }
    if (frame_len > BEACON_MAX_LEN) {
        frame_len = BEACON_MAX_LEN;
    }

    /* Turnaround / Delta T since previous captured frame */
    uint32_t delta_ticks = rx_tick - last_rx_tick;
    uint32_t delta_us    = delta_ticks / 16;
    last_rx_tick         = rx_tick;

    if (verbose_output) {
        uint8_t raw_rssi   = pkt_copy[dma_len + 2];
        int8_t  rssi_dbm   = (int8_t)raw_rssi - 110;
        bool    hw_crc_ok  = RF_SB_PACKET_CRC_OK(pkt_copy);

        printf("\n============================================================\n");
        printf("📡 [BEACON] PKT #%d | ", (int)packet_count);
        if (packet_count > 1) {
            if (delta_us >= 1000) {
                printf("Δt=%d.%03d ms | ", (int)(delta_us / 1000), (int)(delta_us % 1000));
            } else {
                printf("Δt=%d us | ", (int)delta_us);
            }
        }
        printf("RSSI: %d dBm | CRC: %s\n", (int)rssi_dbm, hw_crc_ok ? "OK" : "CRC_FAIL");
        printf("------------------------------------------------------------\n");

        if (known_beacon) {
            uint16_t slot        = (uint16_t)b[2] | ((uint16_t)(b[3] & 0x0F) << 8);
            uint16_t sched_100us = (uint16_t)b[7] | ((uint16_t)b[8] << 8);
            if (b[0] == 0x11) {
                uint16_t pan_val = (uint16_t)b[1] | ((uint16_t)(b[3] & 0xF0) << 4);
                printf("  🏪 [STORE BEACON] short (0x11%s) | PAN: 0x%04X | Slot: %d | Ch: %d (hw:%d)\n",
                       has_sb_len ? ", SB-len" : "", pan_val, (int)slot, b[4], b[10]);
            } else {
                printf("  🏪 [STORE BEACON] extended (0x14%s) | Slot: %d | Ch: %d (hw:%d) | Cad: 0x%02X\n",
                       has_sb_len ? ", SB-len" : "", (int)slot, b[4], b[10], b[9]);
            }
            printf("     Sched: %u.%u ms (%u x100us) | SubIdx: 0x%02X | TimeoutMult: %u | Cad: 0x%02X\n",
                   (unsigned)(sched_100us / 10), (unsigned)(sched_100us % 10),
                   (unsigned)sched_100us, b[5], b[6], b[9]);
        } else {
            printf("  📦 [FRAME] Beacon sync, lead byte 0x%02X (Len %dB, dma %dB)\n",
                   frame[0], (int)frame_len, (int)dma_len);
        }
    }

    /* Raw Hex Dump of the direct beacon frame (printed in both modes) */
    printf(verbose_output ? "     HEX: " : "HEX: ");
    for (uint32_t i = 0; i < frame_len; i += 16) {
        char hexline[16 * 3 + 1];
        int n = 0;
        for (uint32_t j = i; j < frame_len && j < i + 16; j++) {
            hexline[n++] = "0123456789ABCDEF"[frame[j] >> 4];
            hexline[n++] = "0123456789ABCDEF"[frame[j] & 0x0F];
            hexline[n++] = ' ';
        }
        hexline[n] = '\0';
        printf("%s", hexline);
    }
    printf("\n");
}

/* =========================================================================
 * Packet Dispatcher — routes to the active listen mode
 * ========================================================================= */
static void process_packet(uint32_t rx_tick) {
    packet_count++;
    led_green_on();
    if (current_mode == MODE_TAG) {
        process_tag_packet(rx_tick);
    } else {
        process_beacon_packet(rx_tick);
    }
    led_green_off();
}

/* =========================================================================
 * User Interaction & Help
 * ========================================================================= */
static void print_banner(void) {
    int mhz_int  = 2400 + (current_500k_chn / 2);
    int mhz_frac = (current_500k_chn & 1) ? 5 : 0;
    printf("\n");
    printf("============================================================\n");
    printf("  🛰️  HANSHOW NEBULAR DEDICATED GFSK RF PACKET SNIFFER\n");
    printf("  Channel  : %d (%d.%d MHz, 500 kbps GFSK ShockBurst Mode 3)\n",
           (int)current_500k_chn, mhz_int, mhz_frac);
    printf("============================================================\n");
    printf(" Mode       : %s\n",
           current_mode == MODE_TAG
               ? "TAG  (5B sync F8 3E 0F 83 E0, 180B 5x-repetition check-ins)"
               : "BEACON (4B sync 53 3E 6C 8D, direct AP store beacons)");
    printf(" Verbose    : %s  ('v' toggles; off = raw HEX line per packet only)\n",
           verbose_output ? "ON" : "OFF");
    printf(" Commands   : [m] Mode  [c <ch>] Channel  [v] Verbose  [x] Clear Stats  [?] Help\n");
    printf("============================================================\n\n");
}

static bool parse_uint_arg(const char *s, int *out) {
    while (*s == ' ' || *s == '\t') s++;
    if (*s < '0' || *s > '9') return false;
    int val = 0;
    while (*s >= '0' && *s <= '9') {
        val = val * 10 + (*s - '0');
        s++;
    }
    *out = val;
    return true;
}

#define CMD_BUF_LEN 48
static char cmd_buf[CMD_BUF_LEN];
static uint8_t cmd_idx = 0;

static void dispatch_cmd_line(void) {
    cmd_buf[cmd_idx] = '\0';
    char cmd = cmd_buf[0];

    if (cmd == '?' || cmd == 'h') {
        print_banner();
    } else if (cmd == 'm') {
        current_mode = (current_mode == MODE_TAG) ? MODE_BEACON : MODE_TAG;
        set_rx_hardware();        /* re-arm radio with the new correlator/length */
        last_rx_tick = clock_time(); /* avoid a bogus Δt on the first new-mode packet */
        printf("[SNIFFER] Mode -> %s.\n",
               current_mode == MODE_TAG
                   ? "TAG (F8 3E 0F 83 E0, 5x-repetition check-ins)"
                   : "BEACON (53 3E 6C 8D, direct AP store beacons)");
    } else if (cmd == 'c') {
        int ch = -1;
        if (parse_uint_arg(&cmd_buf[1], &ch)) {
            if (ch >= 0 && ch <= 160) {
                current_500k_chn = (int16_t)ch;
                set_rx_hardware();
                last_rx_tick = clock_time();
                printf("[SNIFFER] Channel -> %d (%d.%d MHz).\n",
                       ch, 2400 + (ch / 2), (ch & 1) ? 5 : 0);
            } else {
                printf("[SNIFFER] Invalid channel %d (valid: 0..160).\n", ch);
            }
        } else {
            printf("[SNIFFER] Current channel: %d (%d.%d MHz). Usage: c <0..160>\n",
                   (int)current_500k_chn,
                   2400 + (current_500k_chn / 2),
                   (current_500k_chn & 1) ? 5 : 0);
        }
    } else if (cmd == 'v') {
        verbose_output = !verbose_output;
        printf("[SNIFFER] Verbose output %s.\n", verbose_output ? "ON (full decode)" : "OFF (raw HEX only)");
    } else if (cmd == 'x') {
        packet_count = 0;
        printf("[SNIFFER] Packet counter reset to 0.\n");
    }
    cmd_idx = 0;
}

static void poll_uart_rx(void) {
    if (uart_is_parity_error()) {
        uart_clear_parity_error();
    }
    if (!(dma_chn_irq_status_get() & FLD_DMA_CHN_UART_RX)) {
        return;
    }

    uint32_t len = (uint32_t)uart_rx_dma_buf[0] |
                   ((uint32_t)uart_rx_dma_buf[1] << 8) |
                   ((uint32_t)uart_rx_dma_buf[2] << 16) |
                   ((uint32_t)uart_rx_dma_buf[3] << 24);
    if (len > (UART_RX_DMA_BUF_LEN - 4)) {
        len = UART_RX_DMA_BUF_LEN - 4;
    }

    uint8_t tmp[UART_RX_DMA_BUF_LEN - 4];
    memcpy(tmp, &uart_rx_dma_buf[4], len);
    dma_chn_irq_status_clr(FLD_DMA_CHN_UART_RX);

    for (uint32_t i = 0; i < len; i++) {
        uint8_t byte = tmp[i];
        if (byte == '\r' || byte == '\n') {
            if (cmd_idx > 0) dispatch_cmd_line();
        } else if (byte == '\b' || byte == 0x7F) {
            if (cmd_idx > 0) cmd_idx--;
        } else if (cmd_idx < (CMD_BUF_LEN - 1) && byte >= 0x20) {
            cmd_buf[cmd_idx++] = (char)byte;
        }
    }
}

_attribute_ram_code_ void irq_handler(void) {}

/* =========================================================================
 * Main Program Loop
 * ========================================================================= */
int main(void) {
    cpu_wakeup_init();
    clock_init(SYS_CLK_24M_Crystal);
    led_init();
    uart_init_sniffer();

    /* Sign of life: Red LED on during initialization */
    led_red_on();
    sleep_us(50000);
    led_red_off();

    radio_init_sniffer();

    print_banner();

    uint32_t last_heartbeat = clock_time();

    while (1) {
        wd_clear();
        poll_uart_rx();

        /* Check for received RF packet */
        if (rf_rx_finish()) {
            uint32_t rx_tick = clock_time();
            rf_rx_finish_clear_flag();
            process_packet(rx_tick);

            /* Only re-arm if another packet did not arrive during processing */
            if (!rf_rx_finish()) {
                rf_rx_buf[0] = 0;
                rf_rx_buf[1] = 0;
                rf_rx_buffer_reconfig(rf_rx_buf);
                rf_set_rxmode();
            }
        }

        /* Periodic heartbeat blink (every 5 seconds) */
        if (clock_time_exceed(last_heartbeat, 5000000)) {
            last_heartbeat = clock_time();
            led_green_on();
            sleep_us(10000);
            led_green_off();
        }
    }

    return 0;
}
