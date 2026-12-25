#ifndef PROCWIRE_NET_IPV4_H
#define PROCWIRE_NET_IPV4_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define IPV4_MIN_HEADER_BYTES 20
#define IPV4_MAX_HEADER_BYTES 60
#define IPV4_PROTOCOL_TCP 6
#define IPV4_PROTOCOL_UDP 17

typedef struct _PROCWIRE_IPV4_HEADER {
    uint8_t SourceAddress[4];
    uint8_t DestinationAddress[4];
    uint16_t TotalLength;
    uint16_t Identification;
    uint16_t FragmentOffsetBytes;
    uint8_t HeaderLength;
    uint8_t Protocol;
    uint8_t Ttl;
    bool DontFragment;
    bool MoreFragments;
} PROCWIRE_IPV4_HEADER;

bool ParseIpv4Header(
    const uint8_t* bytes, size_t headerBytes, size_t packetBytes, PROCWIRE_IPV4_HEADER* header
);

#endif
