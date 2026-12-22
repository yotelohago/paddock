// SMC (System Management Controller) reads through the AppleSMC IOKit user
// client: temperatures and fans. No root and no TCC permission needed.
#ifndef PADDOCK_SMC_DARWIN_H
#define PADDOCK_SMC_DARWIN_H
#include <stdint.h>

int paddock_smc_open(void);                          // 0 ok, -1 no AppleSMC
uint32_t paddock_smc_key_count(void);                // "#KEY"; 0 on failure
int paddock_smc_key_at(uint32_t index, uint32_t *key); // 0 ok
// Reads a key: its 4-char type code and up to 32 data bytes. Returns the data size, -1 on failure.
int paddock_smc_read(uint32_t key, uint32_t *type, uint8_t *bytes);

#endif
