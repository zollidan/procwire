#include "ipv4.h"
#include "bytes.h"

bool ParseIpv4Header(
    const uint8_t* bytes, size_t headerBytes, size_t packetBytes, PROCWIRE_IPV4_HEADER* header
)
{
    if (bytes == NULL || headerBytes < IPV4_MIN_HEADER_BYTES || (bytes[0] >> 4) != 4) {
        return false;
    }

    uint8_t headerLength = (uint8_t)((bytes[0] & 0x0F) * 4);
    uint16_t totalLength = ReadBe16(bytes + 2);
    if (headerLength < IPV4_MIN_HEADER_BYTES || totalLength < headerLength || totalLength > packetBytes) {
        return false;
    }

    uint16_t fragment = ReadBe16(bytes + 6);
    header->TotalLength = totalLength;
    header->Identification = ReadBe16(bytes + 4);
    header->FragmentOffsetBytes = (uint16_t)((fragment & 0x1FFF) * 8);
    header->HeaderLength = headerLength;
    header->Protocol = bytes[9];
    header->Ttl = bytes[8];
    header->DontFragment = (fragment & 0x4000) != 0;
    header->MoreFragments = (fragment & 0x2000) != 0;
    for (size_t i = 0; i < sizeof(header->SourceAddress); ++i) {
        header->SourceAddress[i] = bytes[12 + i];
        header->DestinationAddress[i] = bytes[16 + i];
    }
    return true;
}
