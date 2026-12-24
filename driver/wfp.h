#ifndef PROCWIRE_WFP_H
#define PROCWIRE_WFP_H

#include <ntddk.h>

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS ProcWireWfpInitialize(_In_ PDEVICE_OBJECT DeviceObject);

_IRQL_requires_(PASSIVE_LEVEL)
VOID ProcWireWfpUninitialize(VOID);

#endif // PROCWIRE_WFP_H
