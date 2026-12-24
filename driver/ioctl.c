#include "driver.h"
#include "capture.h"

static EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL DeviceIoControlCallback;

NTSTATUS CreateDefaultIoQueue(
    _In_ WDFDEVICE Device
)
{
    WDF_IO_QUEUE_CONFIG queueConfig;

    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(
        &queueConfig,
        WdfIoQueueDispatchSequential
    );

    queueConfig.PowerManaged = WdfFalse;
    queueConfig.EvtIoDeviceControl = DeviceIoControlCallback;

    return WdfIoQueueCreate(
        Device,
        &queueConfig,
        WDF_NO_OBJECT_ATTRIBUTES,
        WDF_NO_HANDLE
    );
}

static VOID DeviceIoControlCallback(
    WDFQUEUE Queue,
    WDFREQUEST Request,
    size_t OutputBufferLength,
    size_t InputBufferLength,
    ULONG IoControlCode
)
{
    UNREFERENCED_PARAMETER(Queue);
    NTSTATUS status;

    switch (IoControlCode) {

        case PROCWIRE_IOCTL_GET_VERSION: {
            PPROCWIRE_VERSION version;

            if (InputBufferLength != 0) {
                WdfRequestComplete(
                    Request,
                    STATUS_INVALID_PARAMETER
                );

                return;
            }

            status = WdfRequestRetrieveOutputBuffer(
                Request,
                sizeof(PROCWIRE_VERSION),
                (PVOID*)&version,
                NULL
            );

            if (!NT_SUCCESS(status)) {
                WdfRequestComplete(Request, status);
                return;
            }

            version->Major = PROCWIRE_PROTOCOL_MAJOR;
            version->Minor = PROCWIRE_PROTOCOL_MINOR;

            WdfRequestCompleteWithInformation(
                Request,
                STATUS_SUCCESS,
                sizeof(PROCWIRE_VERSION)
            );

            return;
        }

        case PROCWIRE_IOCTL_START_CAPTURE:
        case PROCWIRE_IOCTL_STOP_CAPTURE:
            if (InputBufferLength != 0 || OutputBufferLength != 0) {
                WdfRequestComplete(Request, STATUS_INVALID_PARAMETER);
                return;
            }

            if (IoControlCode == PROCWIRE_IOCTL_START_CAPTURE) {
                status = ProcWireCaptureStart(WdfRequestGetFileObject(Request));
            } else {
                ProcWireCaptureStop();
                status = STATUS_SUCCESS;
            }
            WdfRequestComplete(Request, status);
            return;

        case PROCWIRE_IOCTL_READ_CAPTURE: {
            PROCWIRE_CAPTURE_BATCH* batch;

            if (InputBufferLength != 0) {
                WdfRequestComplete(Request, STATUS_INVALID_PARAMETER);
                return;
            }

            status = WdfRequestRetrieveOutputBuffer(
                Request, sizeof(*batch), (PVOID*)&batch, NULL
            );
            if (NT_SUCCESS(status)) {
                status = ProcWireCaptureRead(WdfRequestGetFileObject(Request), batch);
            }
            WdfRequestCompleteWithInformation(
                Request, status, NT_SUCCESS(status) ? sizeof(*batch) : 0
            );
            return;
        }

        default:
            WdfRequestComplete(
                Request,
                STATUS_INVALID_DEVICE_REQUEST
            );

            return;
    }
}
