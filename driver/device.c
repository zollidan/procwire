#include "driver.h"

static EVT_WDF_DEVICE_FILE_CREATE DeviceFileCreate;
static EVT_WDF_FILE_CLOSE DeviceFileClose;

typedef struct _DEVICE_CONTEXT {
    ULONG PacketCount;
} DEVICE_CONTEXT, *PDEVICE_CONTEXT;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(
    DEVICE_CONTEXT,
    GetDeviceContext
);

static UNICODE_STRING g_DeviceName =
    RTL_CONSTANT_STRING(L"\\Device\\ProcWire");

static UNICODE_STRING g_SymLinkName =
    RTL_CONSTANT_STRING(L"\\DosDevices\\ProcWire");

NTSTATUS CreateControlDevice(
    _In_ WDFDRIVER Driver
)
{
    NTSTATUS status;
    WDFDEVICE device;
    WDF_OBJECT_ATTRIBUTES attributes;
    WDF_FILEOBJECT_CONFIG fileConfig;
    PWDFDEVICE_INIT deviceInit;

    UNICODE_STRING sddl = RTL_CONSTANT_STRING(
        L"D:P(A;;GA;;;SY)(A;;GA;;;BA)"
    );

    deviceInit = WdfControlDeviceInitAllocate(
        Driver,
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

    status = CreateDefaultIoQueue(device);
    if (!NT_SUCCESS(status)) {
        WdfObjectDelete(device);
        return status;
    }

    WdfControlFinishInitializing(device);
    return STATUS_SUCCESS;
}

static VOID DeviceFileCreate(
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

static VOID DeviceFileClose(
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
