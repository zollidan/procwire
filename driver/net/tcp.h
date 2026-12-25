#ifndef PROCWIRE_NET_TCP_H
#define PROCWIRE_NET_TCP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define TCP_MIN_HEADER_BYTES 20

typedef struct _PROCWIRE_TCP_HEADER {
    uint16_t SourcePort;
    uint16_t DestinationPort;
    uint32_t SequenceNumber;
    uint32_t AcknowledgmentNumber;
    uint16_t WindowSize;
    uint16_t Checksum;
    uint16_t UrgentPointer;
    uint8_t HeaderLength;
    uint8_t Flags;
} PROCWIRE_TCP_HEADER;

// headerBytes is the readable prefix; segmentBytes includes any options and payload.
bool ParseTcpHeader(
    const uint8_t* bytes, size_t headerBytes, size_t segmentBytes, PROCWIRE_TCP_HEADER* header
);

#endif
