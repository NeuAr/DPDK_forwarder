#ifndef FWD_FORWARD_H
#define FWD_FORWARD_H

#include <stdint.h>

constexpr uint32_t FWD_FORWARD_BATCH_SIZE = 32;

int fwd_forward(void* lcore_config_argument);

#endif /* FWD_FORWARD_H */