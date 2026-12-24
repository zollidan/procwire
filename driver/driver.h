#ifndef PROCWIRE_DRIVER_H
#define PROCWIRE_DRIVER_H

#include <ntddk.h>
#include <wdf.h>

NTSTATUS CreateControlDevice(_In_ WDFDRIVER Driver);
NTSTATUS CreateDefaultIoQueue(_In_ WDFDEVICE Device);

#endif // PROCWIRE_DRIVER_H
