#ifndef BOARD_H
#define BOARD_H

#include "types.h"

/* TLSR8258 board pinout */
#define BOARD_LED_RED   GPIO_PB4
#define BOARD_LED_GREEN GPIO_PD3
#define BOARD_UART_TXD  GPIO_PB1
#define BOARD_UART_RXD  GPIO_PA0

void board_init(void);
void board_led_red(bool on);
void board_led_green(bool on);
uint32_t board_uart_read(uint8_t *out, uint32_t max_len);

#endif /* BOARD_H */
