// SPDX-License-Identifier: BSD-3-Clause
// SM3 adaptation: Copyright (c) 2026, Gang Liang, ACE-LAB, Shanghai University

//  sm3_api.h
//  SM3 Hash Function API (GB/T 32905-2016)

#ifndef _SM3_API_H_
#define _SM3_API_H_

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

//  SM3 context structure
typedef struct {
    uint32_t s[8 + 24];  //  State (8) + message block (16)
    size_t i;            //  Buffer index
    size_t len;          //  Total message length
} sm3_t;

//  Initialize SM3 context
void sm3_init(sm3_t *sm3);

//  Copy SM3 context
void sm3_copy(sm3_t *dst, const sm3_t *src);

//  Update SM3 with data
void sm3_update(sm3_t *sm3, const uint8_t *m, size_t mlen);

//  Finalize and output hash
void sm3_final(sm3_t *sm3, uint8_t *h);

//  Finalize and output hash with specified length
void sm3_final_len(sm3_t *sm3, uint8_t *h, size_t hlen);

//  Finalize padding (internal)
void sm3_final_pad(sm3_t *sm3);

//  Single-call interface
void sm3(uint8_t *h, const void *m, size_t mlen);

//  SM3 compression function
void sm3_compress(void *v);

#ifdef __cplusplus
}
#endif

#endif  //  _SM3_API_H_
