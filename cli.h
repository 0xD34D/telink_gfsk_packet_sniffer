#ifndef CLI_H
#define CLI_H

#include "radio.h"

void cli_init(void);
void cli_poll(sniffer_cfg_t *cfg);

#endif /* CLI_H */
