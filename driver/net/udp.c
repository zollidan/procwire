#include "udp.h"
#include "bytes.h"

bool ParseUdpHeader(
    const uint8_t* bytes, size_t headerBytes, size_t payloadBytes, PROCWIRE_UDP_HEADER* header
)
{
    if (bytes == NULL || headerBytes < UDP_HEADER_BYTES) {
        return false;
    }

    uint16_t length = ReadBe16(bytes + 4);
    if (length < UDP_HEADER_BYTES || length > payloadBytes) {
        return false;
    }

    header->SourcePort = ReadBe16(bytes);
    header->DestinationPort = ReadBe16(bytes + 2);
    header->Length = length;
    header->Checksum = ReadBe16(bytes + 6);
    return true;
}
