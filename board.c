/*
 * board.c -- GPIO LEDs and 921600-baud UART DMA initialization for TLSR8258.
 */

#include "driver.h"
#include <string.h>
#include "board.h"

#define UART_RX_DMA_BUF_LEN 128

__attribute__((aligned(4))) static uint8_t uart_rx_dma_buf[UART_RX_DMA_BUF_LEN];

void board_led_red(bool on)
{
    gpio_write(BOARD_LED_RED, on ? 0 : 1);
}

void board_led_green(bool on)
{
    gpio_write(BOARD_LED_GREEN, on ? 0 : 1);
}

static void led_init(void)
{
    gpio_set_func(BOARD_LED_RED, AS_GPIO);
    gpio_set_output_en(BOARD_LED_RED, 1);
    gpio_set_input_en(BOARD_LED_RED, 0);
    board_led_red(false);

    gpio_set_func(BOARD_LED_GREEN, AS_GPIO);
    gpio_set_output_en(BOARD_LED_GREEN, 1);
    gpio_set_input_en(BOARD_LED_GREEN, 0);
    board_led_green(false);
}

static void uart_init_board(void)
{
    gpio_set_func(BOARD_UART_TXD, AS_UART);
    gpio_set_func(BOARD_UART_RXD, AS_GPIO);
    gpio_set_input_en(BOARD_UART_RXD, 1);
    gpio_set_output_en(BOARD_UART_RXD, 0);

    uart_recbuff_init(uart_rx_dma_buf, sizeof(uart_rx_dma_buf));
    uart_gpio_set(UART_TX_PB1, UART_RX_PA0);

    /* 921600 baud @ 24 MHz sys_clk: (div+1)*(bwpc+1) = 2*13 = 26 -> 923077 baud (+0.16%) */
    uart_reset();
    uart_init(1, 12, PARITY_NONE, STOP_BIT_ONE);

    uart_dma_enable(1, 1);
    dma_chn_irq_status_clr(FLD_DMA_CHN_UART_RX);
    irq_disable_type(FLD_IRQ_UART_EN);

    sleep_us(10000);
}

void board_init(void)
{
    led_init();
    uart_init_board();
}

uint32_t board_uart_read(uint8_t *out, uint32_t max_len)
{
    if (uart_is_parity_error()) {
        uart_clear_parity_error();
    }
    if (!(dma_chn_irq_status_get() & FLD_DMA_CHN_UART_RX)) {
        return 0;
    }

    uint32_t len = (uint32_t)uart_rx_dma_buf[0] |
                   ((uint32_t)uart_rx_dma_buf[1] << 8) |
                   ((uint32_t)uart_rx_dma_buf[2] << 16) |
                   ((uint32_t)uart_rx_dma_buf[3] << 24);
    uint32_t avail = UART_RX_DMA_BUF_LEN - 4;
    if (len > avail) {
        len = avail;
    }
    if (len > max_len) {
        len = max_len;
    }

    memcpy(out, &uart_rx_dma_buf[4], len);
    dma_chn_irq_status_clr(FLD_DMA_CHN_UART_RX);
    return len;
}
