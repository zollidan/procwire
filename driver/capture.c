#include "capture.h"

#define CAPTURE_QUEUE_SIZE 1024u

C_ASSERT(sizeof(PROCWIRE_CONNECTION_EVENT) == 552);
C_ASSERT(FIELD_OFFSET(PROCWIRE_CONNECTION_EVENT, ProcessPath) == 36);
C_ASSERT(FIELD_OFFSET(PROCWIRE_CAPTURE_BATCH, Events) == 16);

static KSPIN_LOCK g_Lock;
static WDFFILEOBJECT g_Owner;
static BOOLEAN g_Active;
static ULONG g_Head;
static ULONG g_Count;
static UINT64 g_Dropped;
static PROCWIRE_CONNECTION_EVENT g_Events[CAPTURE_QUEUE_SIZE];

VOID ProcWireCaptureInitialize(VOID)
{
    KeInitializeSpinLock(&g_Lock);
}

NTSTATUS ProcWireCaptureStart(_In_ WDFFILEOBJECT FileObject)
{
    KIRQL irql;
    NTSTATUS status = STATUS_SUCCESS;

    if (FileObject == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    KeAcquireSpinLock(&g_Lock, &irql);
    if (g_Owner != NULL && g_Owner != FileObject) {
        status = STATUS_DEVICE_BUSY;
    } else {
        g_Owner = FileObject;
        g_Active = TRUE;
    }
    KeReleaseSpinLock(&g_Lock, irql);
    return status;
}

VOID ProcWireCaptureStop(VOID)
{
    KIRQL irql;

    // A separate administrator CLI can stop capture; only the owner can drain it.
    KeAcquireSpinLock(&g_Lock, &irql);
    g_Active = FALSE;
    KeReleaseSpinLock(&g_Lock, irql);
}

VOID ProcWireCaptureClose(_In_ WDFFILEOBJECT FileObject)
{
    KIRQL irql;

    KeAcquireSpinLock(&g_Lock, &irql);
    if (g_Owner == FileObject) {
        g_Active = FALSE;
        g_Owner = NULL;
        g_Head = 0;
        g_Count = 0;
        g_Dropped = 0;
    }
    KeReleaseSpinLock(&g_Lock, irql);
}

VOID ProcWireCapturePush(_In_ const PROCWIRE_CONNECTION_EVENT* Event)
{
    KIRQL irql;

    KeAcquireSpinLock(&g_Lock, &irql);
    if (g_Active) {
        if (g_Count == CAPTURE_QUEUE_SIZE) {
            ++g_Dropped;
        } else {
            g_Events[(g_Head + g_Count) % CAPTURE_QUEUE_SIZE] = *Event;
            ++g_Count;
        }
    }
    KeReleaseSpinLock(&g_Lock, irql);
}

NTSTATUS ProcWireCaptureRead(
    _In_ WDFFILEOBJECT FileObject,
    _Out_ PROCWIRE_CAPTURE_BATCH* Batch
)
{
    KIRQL irql;
    RtlZeroMemory(Batch, sizeof(*Batch));

    KeAcquireSpinLock(&g_Lock, &irql);
    if (g_Owner == NULL || g_Owner != FileObject) {
        KeReleaseSpinLock(&g_Lock, irql);
        return STATUS_ACCESS_DENIED;
    }

    Batch->Active = g_Active;
    Batch->Dropped = g_Dropped;
    Batch->Count = min(g_Count, PROCWIRE_CAPTURE_BATCH_SIZE);
    for (ULONG index = 0; index < Batch->Count; ++index) {
        Batch->Events[index] = g_Events[(g_Head + index) % CAPTURE_QUEUE_SIZE];
    }
    g_Head = (g_Head + Batch->Count) % CAPTURE_QUEUE_SIZE;
    g_Count -= Batch->Count;
    g_Dropped = 0;
    KeReleaseSpinLock(&g_Lock, irql);
    return STATUS_SUCCESS;
}
