#ifndef PROCWIRE_CAPTURE_H
#define PROCWIRE_CAPTURE_H

#include "driver.h"
#include "../protocol/procwire.h"

VOID ProcWireCaptureInitialize(VOID);
NTSTATUS ProcWireCaptureStart(_In_ WDFFILEOBJECT FileObject);
VOID ProcWireCaptureStop(VOID);
VOID ProcWireCaptureClose(_In_ WDFFILEOBJECT FileObject);
VOID ProcWireCapturePush(_In_ const PROCWIRE_CONNECTION_EVENT* Event);
NTSTATUS ProcWireCaptureRead(
    _In_ WDFFILEOBJECT FileObject,
    _Out_ PROCWIRE_CAPTURE_BATCH* Batch
);

#endif // PROCWIRE_CAPTURE_H
