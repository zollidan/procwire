#include "wfp.h"
#include "capture.h"

// fwpsk.h needs the NDIS 6 declarations even for an ALE callout.
#define NDIS630 1
#include <fwpsk.h>
#include <initguid.h>
#include <fwpmk.h>

static const GUID g_CalloutKey = {
    0x33ef28da, 0x8ddc, 0x4334, {0xaf, 0xdc, 0xf1, 0x2a, 0x97, 0x35, 0xfb, 0x40}
};

static const GUID g_SubLayerKey = {
    0x85e88dde, 0xe9a1, 0x4c0d, {0xa5, 0x19, 0x7d, 0x93, 0xdb, 0xab, 0x5c, 0x20}
};

// Only driver initialization and unload access this state.
static HANDLE g_Engine;
static UINT32 g_CalloutId;

static VOID NTAPI ClassifyConnectV4(
    _In_ const FWPS_INCOMING_VALUES0* FixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* Metadata,
    _Inout_opt_ VOID* LayerData,
    _In_ const FWPS_FILTER0* Filter,
    _In_ UINT64 FlowContext,
    _Inout_ FWPS_CLASSIFY_OUT0* ClassifyOut
)
{
    PROCWIRE_CONNECTION_EVENT event = {0};
    UNREFERENCED_PARAMETER(LayerData);
    UNREFERENCED_PARAMETER(Filter);
    UNREFERENCED_PARAMETER(FlowContext);

    if (ClassifyOut->rights & FWPS_RIGHT_ACTION_WRITE) {
        ClassifyOut->actionType = FWP_ACTION_CONTINUE;
    }

    if (FixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_FLAGS].value.uint32
        & FWP_CONDITION_FLAG_IS_REAUTHORIZE) {
        return;
    }

    event.RemoteAddress =
        FixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_ADDRESS].value.uint32;
    event.RemotePort =
        FixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_PORT].value.uint16;
    event.Protocol =
        FixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_PROTOCOL].value.uint8;
    if (FWPS_IS_METADATA_FIELD_PRESENT(Metadata, FWPS_METADATA_FIELD_PROCESS_ID)) {
        event.HasProcessId = TRUE;
        event.ProcessId = Metadata->processId;
    }
    ProcWireCapturePush(&event);
}

static NTSTATUS NTAPI NotifyFilter(
    _In_ FWPS_CALLOUT_NOTIFY_TYPE Type,
    _In_ const GUID* FilterKey,
    _Inout_ FWPS_FILTER0* Filter
)
{
    UNREFERENCED_PARAMETER(Type);
    UNREFERENCED_PARAMETER(FilterKey);
    UNREFERENCED_PARAMETER(Filter);
    return STATUS_SUCCESS;
}

NTSTATUS ProcWireWfpInitialize(
    _In_ PDEVICE_OBJECT DeviceObject
)
{
    FWPM_SESSION0 session = {0};
    FWPS_CALLOUT0 runtimeCallout = {0};
    FWPM_SUBLAYER0 subLayer = {0};
    FWPM_CALLOUT0 callout = {0};
    FWPM_FILTER0 filter = {0};
    NTSTATUS status;
    const CHAR* operation;

    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    operation = "FwpmEngineOpen0";
    status = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &g_Engine);
    if (!NT_SUCCESS(status)) {
        goto failed;
    }

    runtimeCallout.calloutKey = g_CalloutKey;
    runtimeCallout.classifyFn = ClassifyConnectV4;
    runtimeCallout.notifyFn = NotifyFilter;
    operation = "FwpsCalloutRegister0";
    status = FwpsCalloutRegister0(DeviceObject, &runtimeCallout, &g_CalloutId);
    if (!NT_SUCCESS(status)) {
        goto failed;
    }

    subLayer.subLayerKey = g_SubLayerKey;
    subLayer.displayData.name = L"ProcWire inspection";
    operation = "FwpmSubLayerAdd0";
    status = FwpmSubLayerAdd0(g_Engine, &subLayer, NULL);
    if (!NT_SUCCESS(status)) {
        goto failed;
    }

    callout.calloutKey = g_CalloutKey;
    callout.displayData.name = L"ProcWire outbound IPv4 callout";
    callout.applicableLayer = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
    operation = "FwpmCalloutAdd0";
    status = FwpmCalloutAdd0(g_Engine, &callout, NULL, NULL);
    if (!NT_SUCCESS(status)) {
        goto failed;
    }

    filter.displayData.name = L"ProcWire outbound IPv4 inspection";
    filter.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
    filter.subLayerKey = g_SubLayerKey;
    filter.action.type = FWP_ACTION_CALLOUT_INSPECTION;
    filter.action.calloutKey = g_CalloutKey;
    filter.weight.type = FWP_EMPTY;
    operation = "FwpmFilterAdd0";
    status = FwpmFilterAdd0(g_Engine, &filter, NULL, NULL);
    if (!NT_SUCCESS(status)) {
        goto failed;
    }

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL, "[ProcWire] WFP initialized\n");
    return STATUS_SUCCESS;

failed:
    DbgPrintEx(
        DPFLTR_IHVDRIVER_ID,
        DPFLTR_ERROR_LEVEL,
        "[ProcWire] %s failed: 0x%08lX\n",
        operation,
        (ULONG)status
    );
    ProcWireWfpUninitialize();
    return status;
}

VOID ProcWireWfpUninitialize(VOID)
{
    NTSTATUS status;

    // Closing the dynamic session removes the filter, policy callout, and sublayer.
    if (g_Engine != NULL) {
        status = FwpmEngineClose0(g_Engine);
        g_Engine = NULL;
        if (!NT_SUCCESS(status)) {
            DbgPrintEx(
                DPFLTR_IHVDRIVER_ID,
                DPFLTR_ERROR_LEVEL,
                "[ProcWire] FwpmEngineClose0 failed: 0x%08lX\n",
                (ULONG)status
            );
        }
    }

    // This callout never associates a flow context.
    if (g_CalloutId != 0) {
        status = FwpsCalloutUnregisterById0(g_CalloutId);
        g_CalloutId = 0;
        if (!NT_SUCCESS(status) && status != STATUS_FWP_CALLOUT_NOT_FOUND) {
            DbgPrintEx(
                DPFLTR_IHVDRIVER_ID,
                DPFLTR_ERROR_LEVEL,
                "[ProcWire] FwpsCalloutUnregisterById0 failed: 0x%08lX\n",
                (ULONG)status
            );
        }
    }
}
