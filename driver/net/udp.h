#ifndef PROCWIRE_NET_UDP_H
#define PROCWIRE_NET_UDP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define UDP_HEADER_BYTES 8

typedef struct _PROCWIRE_UDP_HEADER {
    uint16_t SourcePort;
    uint16_t DestinationPort;
    uint16_t Length;
    uint16_t Checksum;
} PROCWIRE_UDP_HEADER;

// headerBytes is the readable prefix; payloadBytes is the enclosing IP payload length.
bool ParseUdpHeader(
    const uint8_t* bytes, size_t headerBytes, size_t payloadBytes, PROCWIRE_UDP_HEADER* header
);

#endif
