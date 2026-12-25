#include "tcp.h"
#include "bytes.h"

bool ParseTcpHeader(
    const uint8_t* bytes, size_t headerBytes, size_t segmentBytes, PROCWIRE_TCP_HEADER* header
)
{
    if (bytes == NULL || headerBytes < TCP_MIN_HEADER_BYTES) {
        return false;
    }

    uint8_t headerLength = (uint8_t)((bytes[12] >> 4) * 4);
    if (headerLength < TCP_MIN_HEADER_BYTES || headerLength > segmentBytes) {
        return false;
    }

    header->SourcePort = ReadBe16(bytes);
    header->DestinationPort = ReadBe16(bytes + 2);
    header->SequenceNumber = ReadBe32(bytes + 4);
    header->AcknowledgmentNumber = ReadBe32(bytes + 8);
    header->HeaderLength = headerLength;
    header->Flags = bytes[13];
    header->WindowSize = ReadBe16(bytes + 14);
    header->Checksum = ReadBe16(bytes + 16);
    header->UrgentPointer = ReadBe16(bytes + 18);
    return true;
}
