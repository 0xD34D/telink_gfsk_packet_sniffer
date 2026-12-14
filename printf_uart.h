#ifndef PRINTF_UART_H
#define PRINTF_UART_H

#ifdef printf
#undef printf
#endif

int printf(const char *fmt, ...);
void uart_write_line(const char *s, unsigned int len);

#endif /* PRINTF_UART_H */
