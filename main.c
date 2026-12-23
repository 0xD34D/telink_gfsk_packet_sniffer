/*
 * main.c -- Entry point for generic 2.4 GHz GFSK raw packet sniffer (TLSR8258).
 */

#include "driver.h"
#include "board.h"
#include "radio.h"
#include "stream.h"
#include "sweep.h"
#include "cli.h"

_attribute_ram_code_sec_noinline_ void irq_handler(void)
{
    radio_irq_handler();
}

int main(void)
{
    cpu_wakeup_init();
    clock_init(SYS_CLK_24M_Crystal);
    board_init();

    /* Brief power-on indicator */
    board_led_red(true);
    sleep_us(40000);
    board_led_red(false);

    sniffer_cfg_t cfg;
    radio_init_idle(&cfg);
    sweep_init();
    cli_init();
    irq_enable();

    /* Emit initial idle configuration record */
    stream_emit_cfg(&cfg);

    sniffer_pkt_t pkt;
    uint32_t last_heartbeat = clock_time();

    while (1) {
        wd_clear();
        cli_poll(&cfg);
        sweep_poll(&cfg);

        while (cfg.active && radio_pop_packet(&cfg, &pkt)) {
            board_led_green(true);
            stream_emit_pkt(&cfg, &pkt);
            sweep_on_packet(&cfg, &pkt);
            board_led_green(false);
            cli_poll(&cfg);
        }

        if (clock_time_exceed(last_heartbeat, 5000000)) {
            last_heartbeat = clock_time();
            board_led_green(true);
            sleep_us(8000);
            board_led_green(false);
        }
    }

    return 0;
}
