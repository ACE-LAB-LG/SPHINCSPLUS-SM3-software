#ifndef _KAT_DRBG_H_
#define _KAT_DRBG_H_

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t key[32];
    uint8_t ctr[16];
    uint32_t rk[60];
} aes256_ctr_drbg_t;

void aes256ctr_xof_init(aes256_ctr_drbg_t *ctx, const uint8_t input48[48]);
void aes256ctr_xof(aes256_ctr_drbg_t *ctx, uint8_t *x, size_t xlen);

#endif
