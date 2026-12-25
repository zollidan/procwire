#ifndef PROCWIRE_PROTOCOL_H
#define PROCWIRE_PROTOCOL_H

#include <stdint.h>

#define PROCWIRE_PROTOCOL_MAJOR 1u
#define PROCWIRE_PROTOCOL_MINOR 4u

// IOCTL codes
// CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800,
//          METHOD_BUFFERED, FILE_READ_ACCESS)

#define PROCWIRE_IOCTL_GET_VERSION 0x00226000u

// FILE_DEVICE_UNKNOWN, functions 0x801 and 0x802, METHOD_BUFFERED, FILE_WRITE_ACCESS.
#define PROCWIRE_IOCTL_START_CAPTURE 0x0022A004u
#define PROCWIRE_IOCTL_STOP_CAPTURE  0x0022A008u

// Function 0x805, METHOD_BUFFERED, FILE_READ_ACCESS.
#define PROCWIRE_IOCTL_READ_CAPTURE 0x00226014u
#define PROCWIRE_CAPTURE_BATCH_SIZE 64u
#define PROCWIRE_MAX_PATH 256u

typedef struct _PROCWIRE_VERSION {
    uint32_t Major;
    uint32_t Minor;
} PROCWIRE_VERSION, *PPROCWIRE_VERSION;

typedef struct _PROCWIRE_CONNECTION_EVENT {
    uint64_t ProcessId;
    uint32_t RemoteAddress; // Host byte order.
    uint16_t RemotePort;    // Host byte order.
    uint8_t Protocol;
    uint8_t HasProcessId;
    uint64_t Timestamp100ns; // UTC ticks since 1601-01-01.
    uint32_t LocalAddress;   // Host byte order.
    uint16_t LocalPort;      // Host byte order.
    uint16_t Reserved;
    uint16_t ProcessPathLength; // UTF-16 code units, excluding any terminator.
    uint8_t HasProcessPath;
    uint8_t ProcessPathTruncated;
    uint16_t ProcessPath[PROCWIRE_MAX_PATH];
    uint32_t ReservedTail;
} PROCWIRE_CONNECTION_EVENT;

typedef struct _PROCWIRE_CAPTURE_BATCH {
    uint64_t Dropped;
    uint32_t Count;
    uint32_t Active;
    PROCWIRE_CONNECTION_EVENT Events[PROCWIRE_CAPTURE_BATCH_SIZE];
} PROCWIRE_CAPTURE_BATCH;

#endif // PROCWIRE_PROTOCOL_H
