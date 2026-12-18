#ifndef _PLAT_LOCAL_H_
#define _PLAT_LOCAL_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

static inline uint32_t rol32(uint32_t x, uint32_t n)
{
    // SM3 rounds 0 and 32 rotate by zero; neither shift may reach 32.
    n &= 31u;
    return (x << n) | (x >> ((32u - n) & 31u));
}
static inline uint64_t rol64(uint64_t x,uint64_t n){return (x<<n)|(x>>(64-n));}
static inline uint32_t ror32(uint32_t x,uint32_t n){return (x>>n)|(x<<(32-n));}
static inline uint64_t ror64(uint64_t x,uint64_t n){return (x>>n)|(x<<(64-n));}

static inline uint32_t rev8_be32(uint32_t x){return ((x&0xFF000000)>>24)|((x&0x00FF0000)>>8)|((x&0x0000FF00)<<8)|((x&0x000000FF)<<24);} 
static inline uint64_t rev8_be64(uint64_t x){return (x<<56)|((x&0x000000000000FF00ULL)<<40)|((x&0x0000000000FF0000ULL)<<24)|((x&0x00000000FF000000ULL)<<8)|((x&0x000000FF00000000ULL)>>8)|((x&0x0000FF0000000000ULL)>>24)|((x&0x00FF000000000000ULL)>>40)|(x>>56);} 

static inline uint16_t get16u_le(const uint8_t *v){return (((uint16_t)v[1])<<8)|((uint16_t)v[0]);}
static inline void put16u_le(uint8_t *v,uint16_t x){v[0]=x;v[1]=x>>8;}
static inline uint32_t get32u_le(const uint8_t *v){return ((uint32_t)v[0])|(((uint32_t)v[1])<<8)|(((uint32_t)v[2])<<16)|(((uint32_t)v[3])<<24);} 
static inline void put32u_le(uint8_t *v,uint32_t x){v[0]=x;v[1]=x>>8;v[2]=x>>16;v[3]=x>>24;} 
static inline uint64_t get64u_le(const uint8_t *v){return ((uint64_t)v[0])|(((uint64_t)v[1])<<8)|(((uint64_t)v[2])<<16)|(((uint64_t)v[3])<<24)|(((uint64_t)v[4])<<32)|(((uint64_t)v[5])<<40)|(((uint64_t)v[6])<<48)|(((uint64_t)v[7])<<56);} 
static inline void put64u_le(uint8_t *v,uint64_t x){v[0]=x;v[1]=x>>8;v[2]=x>>16;v[3]=x>>24;v[4]=x>>32;v[5]=x>>40;v[6]=x>>48;v[7]=x>>56;} 

static inline uint16_t get16u_be(const uint8_t *v){return (((uint16_t)v[0])<<8)|((uint16_t)v[1]);}
static inline void put16u_be(uint8_t *v,uint16_t x){v[0]=x>>8;v[1]=x;}
static inline uint32_t get32u_be(const uint8_t *v){return (((uint32_t)v[0])<<24)|(((uint32_t)v[1])<<16)|(((uint32_t)v[2])<<8)|((uint32_t)v[3]);}
static inline void put32u_be(uint8_t *v,uint32_t x){v[0]=x>>24;v[1]=x>>16;v[2]=x>>8;v[3]=x;}
static inline uint64_t get64u_be(const uint8_t *v){return (((uint64_t)v[0])<<56)|(((uint64_t)v[1])<<48)|(((uint64_t)v[2])<<40)|(((uint64_t)v[3])<<32)|(((uint64_t)v[4])<<24)|(((uint64_t)v[5])<<16)|(((uint64_t)v[6])<<8)|((uint64_t)v[7]);}
static inline void put64u_be(uint8_t *v,uint64_t x){v[0]=x>>56;v[1]=x>>48;v[2]=x>>40;v[3]=x>>32;v[4]=x>>24;v[5]=x>>16;v[6]=x>>8;v[7]=x;}

static inline uint32_t sm3_p0(uint32_t x){return x^rol32(x,9)^rol32(x,17);} 
static inline uint32_t sm3_p1(uint32_t x){return x^rol32(x,15)^rol32(x,23);} 

#endif
