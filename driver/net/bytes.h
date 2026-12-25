#ifndef PROCWIRE_NET_BYTES_H
#define PROCWIRE_NET_BYTES_H

#include <stdint.h>

static inline uint16_t ReadBe16(const uint8_t* bytes)
{
    return (uint16_t)(((uint16_t)bytes[0] << 8) | bytes[1]);
}

static inline uint32_t ReadBe32(const uint8_t* bytes)
{
    return ((uint32_t)ReadBe16(bytes) << 16) | ReadBe16(bytes + 2);
}

#endif
