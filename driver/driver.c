#include <ntddk.h>
#include <wdf.h>

#include "../protocol/procwire.h"

DRIVER_INITIALIZE DriverEntry;

EVT_WDF_DRIVER_UNLOAD DriverUnload;
EVT_WDF_DEVICE_FILE_CREATE DeviceFileCreate;
EVT_WDF_FILE_CLOSE DeviceFileClose;

EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL DeviceIoControlCallback;

typedef struct _DEVICE_CONTEXT {
    ULONG PacketCount;
} DEVICE_CONTEXT, *PDEVICE_CONTEXT;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(
    DEVICE_CONTEXT,
    GetDeviceContext
);

UNICODE_STRING g_DeviceName =
    RTL_CONSTANT_STRING(L"\\Device\\ProcWire");

UNICODE_STRING g_SymLinkName =
    RTL_CONSTANT_STRING(L"\\DosDevices\\ProcWire");


NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath
)
{
    NTSTATUS status;

    WDFDRIVER driver;
    WDFDEVICE device;

    WDF_DRIVER_CONFIG config;
    WDF_OBJECT_ATTRIBUTES attributes;
    WDF_FILEOBJECT_CONFIG fileConfig;
    WDF_IO_QUEUE_CONFIG queueConfig;

    PWDFDEVICE_INIT deviceInit;

    UNICODE_STRING sddl = RTL_CONSTANT_STRING(
        L"D:P(A;;GA;;;SY)(A;;GA;;;BA)"
    );

    WDF_DRIVER_CONFIG_INIT(
        &config,
        WDF_NO_EVENT_CALLBACK
    );

    config.DriverInitFlags |= WdfDriverInitNonPnpDriver;
    config.EvtDriverUnload = DriverUnload;

    status = WdfDriverCreate(
        DriverObject,
        RegistryPath,
        WDF_NO_OBJECT_ATTRIBUTES,
        &config,
        &driver
    );

    if (!NT_SUCCESS(status)) {
        return status;
    }

    deviceInit = WdfControlDeviceInitAllocate(
        driver,
        &sddl
    );

    if (deviceInit == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    WdfDeviceInitSetDeviceType(
        deviceInit,
        FILE_DEVICE_UNKNOWN
    );

    WdfDeviceInitSetIoType(
        deviceInit,
        WdfDeviceIoBuffered
    );

    WdfDeviceInitSetExclusive(deviceInit, FALSE);

    status = WdfDeviceInitAssignName(
        deviceInit,
        &g_DeviceName
    );

    if (!NT_SUCCESS(status)) {
        WdfDeviceInitFree(deviceInit);
        return status;
    }

    WDF_FILEOBJECT_CONFIG_INIT(
        &fileConfig,
        DeviceFileCreate,
        DeviceFileClose,
        WDF_NO_EVENT_CALLBACK
    );

    WdfDeviceInitSetFileObjectConfig(
        deviceInit,
        &fileConfig,
        WDF_NO_OBJECT_ATTRIBUTES
    );

    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(
        &attributes,
        DEVICE_CONTEXT
    );

    status = WdfDeviceCreate(
        &deviceInit,
        &attributes,
        &device
    );

    if (!NT_SUCCESS(status)) {
        WdfDeviceInitFree(deviceInit);
        return status;
    }

    PDEVICE_CONTEXT context = GetDeviceContext(device);
    context->PacketCount = 0;

    status = WdfDeviceCreateSymbolicLink(
        device,
        &g_SymLinkName
    );

    if (!NT_SUCCESS(status)) {
        WdfObjectDelete(device);
        return status;
    }

    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(
        &queueConfig,
        WdfIoQueueDispatchSequential
    );

    queueConfig.PowerManaged = WdfFalse;
    queueConfig.EvtIoDeviceControl = DeviceIoControlCallback;

    status = WdfIoQueueCreate(
        device,
        &queueConfig,
        WDF_NO_OBJECT_ATTRIBUTES,
        WDF_NO_HANDLE
    );

    if (!NT_SUCCESS(status)) {
        WdfObjectDelete(device);
        return status;
    }

    WdfControlFinishInitializing(device);

    DbgPrintEx(
        DPFLTR_IHVDRIVER_ID,
        DPFLTR_INFO_LEVEL,
        "[ProcWire] Driver loaded\n"
    );

    return STATUS_SUCCESS;
}

VOID DeviceFileCreate(
    _In_ WDFDEVICE Device,
    _In_ WDFREQUEST Request,
    _In_ WDFFILEOBJECT FileObject
)
{
    UNREFERENCED_PARAMETER(Device);
    UNREFERENCED_PARAMETER(FileObject);

    DbgPrintEx(
        DPFLTR_IHVDRIVER_ID,
        DPFLTR_INFO_LEVEL,
        "[ProcWire] Device opened\n"
    );

    WdfRequestComplete(Request, STATUS_SUCCESS);
}

VOID DeviceFileClose(
    _In_ WDFFILEOBJECT FileObject
)
{
    UNREFERENCED_PARAMETER(FileObject);

    DbgPrintEx(
        DPFLTR_IHVDRIVER_ID,
        DPFLTR_INFO_LEVEL,
        "[ProcWire] Device closed\n"
    );
}

VOID DriverUnload(
    _In_ WDFDRIVER Driver
)
{
    UNREFERENCED_PARAMETER(Driver);

    DbgPrintEx(
        DPFLTR_IHVDRIVER_ID,
        DPFLTR_INFO_LEVEL,
        "[ProcWire] Driver unloaded\n"
    );
}

VOID DeviceIoControlCallback(
    WDFQUEUE Queue,
    WDFREQUEST Request,
    size_t OutputBufferLength,
    size_t InputBufferLength,
    ULONG IoControlCode
)
{
    UNREFERENCED_PARAMETER(Queue);
    UNREFERENCED_PARAMETER(OutputBufferLength);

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

        default:
            WdfRequestComplete(
                Request,
                STATUS_INVALID_DEVICE_REQUEST
            );

            return;
    }
}