#include "wfp.h"
#include "capture.h"
#include "net/ipv4.h"
#include "net/tcp.h"
#include "net/udp.h"
#include <ntstrsafe.h>

// Enable the NDIS 6 declarations used by the WFP packet callout.
#define NDIS630 1
#include <ndis.h>
#include <fwpsk.h>
#include <initguid.h>
#include <fwpmk.h>

static const GUID g_ConnectV4CalloutKey = {
    0x33ef28da, 0x8ddc, 0x4334, {0xaf, 0xdc, 0xf1, 0x2a, 0x97, 0x35, 0xfb, 0x40}
};

static const GUID g_OutboundPacketV4CalloutKey = {
    0x1e15f1c2, 0xad62, 0x4c72, {0x9c, 0x4d, 0x2b, 0x68, 0x9a, 0xe7, 0x5d, 0x30}
};

static const GUID g_SubLayerKey = {
    0x85e88dde, 0xe9a1, 0x4c0d, {0xa5, 0x19, 0x7d, 0x93, 0xdb, 0xab, 0x5c, 0x20}
};

// Only driver initialization and unload access this state.
static HANDLE g_Engine;
static UINT32 g_ConnectV4CalloutId;
static UINT32 g_OutboundPacketV4CalloutId;

static VOID CopyProcessPath(
    _In_ const FWPS_INCOMING_METADATA_VALUES0* Metadata,
    _Inout_ PROCWIRE_CONNECTION_EVENT* Event
)
{
    if (!FWPS_IS_METADATA_FIELD_PRESENT(Metadata, FWPS_METADATA_FIELD_PROCESS_PATH)) {
        return;
    }
    const FWP_BYTE_BLOB* path = Metadata->processPath;
    if (path == NULL || path->data == NULL || path->size == 0
        || path->size % sizeof(UINT16) != 0) {
        return;
    }

    SIZE_T units = path->size / sizeof(UINT16);
    UINT16 lastUnit;
    RtlCopyMemory(&lastUnit, path->data + path->size - sizeof(lastUnit), sizeof(lastUnit));
    if (lastUnit == 0) {
        --units;
    }

    SIZE_T copied = min(units, PROCWIRE_MAX_PATH);
    RtlCopyMemory(Event->ProcessPath, path->data, copied * sizeof(UINT16));
    Event->ProcessPathTruncated = copied < units;
    if (Event->ProcessPathTruncated) {
        lastUnit = Event->ProcessPath[copied - 1];
        if (lastUnit >= 0xD800 && lastUnit <= 0xDBFF) {
            Event->ProcessPath[--copied] = 0;
        }
    }
    Event->ProcessPathLength = (UINT16)copied;
    Event->HasProcessPath = copied != 0;
}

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
    LARGE_INTEGER timestamp;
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

    KeQuerySystemTimePrecise(&timestamp);
    event.Timestamp100ns = timestamp.QuadPart;
    event.LocalAddress =
        FixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_LOCAL_ADDRESS].value.uint32;
    event.LocalPort =
        FixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_LOCAL_PORT].value.uint16;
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
    CopyProcessPath(Metadata, &event);
    ProcWireCapturePush(&event);
}

static VOID FormatTransport(
    _In_ NET_BUFFER* Buffer,
    _In_ const PROCWIRE_IPV4_HEADER* Ip,
    _Out_writes_z_(Capacity) CHAR* Text,
    _In_ SIZE_T Capacity
)
{
    Text[0] = '\0';
    if (Ip->MoreFragments || Ip->FragmentOffsetBytes != 0) {
        return;
    }

    ULONG headerBytes;
    switch (Ip->Protocol) {
    case IPV4_PROTOCOL_TCP:
        headerBytes = TCP_MIN_HEADER_BYTES;
        break;
    case IPV4_PROTOCOL_UDP:
        headerBytes = UDP_HEADER_BYTES;
        break;
    default:
        return;
    }

    ULONG payloadBytes = Ip->TotalLength - Ip->HeaderLength;
    if (payloadBytes < headerBytes) {
        return;
    }

    // Read through the fixed L4 header, leaving the NET_BUFFER offset unchanged.
    UCHAR storage[IPV4_MAX_HEADER_BYTES + TCP_MIN_HEADER_BYTES];
    const UCHAR* prefix = NdisGetDataBuffer(Buffer, Ip->HeaderLength + headerBytes, storage, 1, 0);
    if (prefix == NULL) {
        return;
    }
    const UCHAR* transport = prefix + Ip->HeaderLength;

    if (Ip->Protocol == IPV4_PROTOCOL_TCP) {
        PROCWIRE_TCP_HEADER tcp;
        if (ParseTcpHeader(transport, headerBytes, payloadBytes, &tcp)) {
            RtlStringCchPrintfA(
                Text, Capacity,
                " TCP %u->%u flags=0x%02X seq=%lu ack=%lu window=%u header=%u checksum=0x%04X urgent=%u",
                (UINT)tcp.SourcePort, (UINT)tcp.DestinationPort, (UINT)tcp.Flags,
                (ULONG)tcp.SequenceNumber, (ULONG)tcp.AcknowledgmentNumber,
                (UINT)tcp.WindowSize, (UINT)tcp.HeaderLength, (UINT)tcp.Checksum, (UINT)tcp.UrgentPointer
            );
        }
    } else {
        PROCWIRE_UDP_HEADER udp;
        if (ParseUdpHeader(transport, headerBytes, payloadBytes, &udp)) {
            RtlStringCchPrintfA(
                Text, Capacity, " UDP %u->%u length=%u checksum=0x%04X",
                (UINT)udp.SourcePort, (UINT)udp.DestinationPort, (UINT)udp.Length, (UINT)udp.Checksum
            );
        }
    }
}

static VOID LogIpv4Packet(_In_ NET_BUFFER* Buffer)
{
    UCHAR storage[IPV4_MIN_HEADER_BYTES];
    const UCHAR* prefix = NdisGetDataBuffer(Buffer, sizeof(storage), storage, 1, 0);
    PROCWIRE_IPV4_HEADER ip;
    if (!ParseIpv4Header(prefix, sizeof(storage), NET_BUFFER_DATA_LENGTH(Buffer), &ip)) {
        return;
    }

    CHAR transport[160];
    FormatTransport(Buffer, &ip, transport, RTL_NUMBER_OF(transport));
    DbgPrintEx(
        DPFLTR_IHVDRIVER_ID,
        DPFLTR_INFO_LEVEL,
        "[ProcWire] IPv4 OUT %u.%u.%u.%u -> %u.%u.%u.%u "
        "TTL=%u protocol=%u IHL=%u total=%u id=%u DF=%u MF=%u offset=%u%s\n",
        (UINT)ip.SourceAddress[0], (UINT)ip.SourceAddress[1],
        (UINT)ip.SourceAddress[2], (UINT)ip.SourceAddress[3],
        (UINT)ip.DestinationAddress[0], (UINT)ip.DestinationAddress[1],
        (UINT)ip.DestinationAddress[2], (UINT)ip.DestinationAddress[3],
        (UINT)ip.Ttl, (UINT)ip.Protocol, (UINT)ip.HeaderLength, (UINT)ip.TotalLength,
        (UINT)ip.Identification, (UINT)ip.DontFragment, (UINT)ip.MoreFragments,
        (UINT)ip.FragmentOffsetBytes, transport
    );
}

static VOID NTAPI ClassifyOutboundPacketV4(
    _In_ const FWPS_INCOMING_VALUES0* FixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* Metadata,
    _Inout_opt_ VOID* LayerData,
    _In_ const FWPS_FILTER0* Filter,
    _In_ UINT64 FlowContext,
    _Inout_ FWPS_CLASSIFY_OUT0* ClassifyOut
)
{
    UNREFERENCED_PARAMETER(FixedValues);
    UNREFERENCED_PARAMETER(Metadata);
    UNREFERENCED_PARAMETER(Filter);
    UNREFERENCED_PARAMETER(FlowContext);

    if (ClassifyOut->rights & FWPS_RIGHT_ACTION_WRITE) {
        ClassifyOut->actionType = FWP_ACTION_CONTINUE;
    }

    // At OUTBOUND_IPPACKET_V4 the current data offset is at the IPv4 header.
    for (NET_BUFFER_LIST* list = LayerData; list != NULL; list = NET_BUFFER_LIST_NEXT_NBL(list)) {
        for (NET_BUFFER* buffer = NET_BUFFER_LIST_FIRST_NB(list);
            buffer != NULL;
            buffer = NET_BUFFER_NEXT_NB(buffer)) {
            LogIpv4Packet(buffer);
        }
    }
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
    static const struct {
        const GUID* CalloutKey;
        const GUID* LayerKey;
        FWPS_CALLOUT_CLASSIFY_FN0 Classify;
        PWSTR Name;
        UINT32* RuntimeId;
    } inspections[] = {
        { &g_ConnectV4CalloutKey, &FWPM_LAYER_ALE_AUTH_CONNECT_V4,
          ClassifyConnectV4, L"ProcWire IPv4 connection inspection", &g_ConnectV4CalloutId },
        { &g_OutboundPacketV4CalloutKey, &FWPM_LAYER_OUTBOUND_IPPACKET_V4,
          ClassifyOutboundPacketV4, L"ProcWire outbound IPv4 packet inspection", &g_OutboundPacketV4CalloutId },
    };
    FWPM_SESSION0 session = {0};
    FWPM_SUBLAYER0 subLayer = {0};
    NTSTATUS status;
    const CHAR* operation;

    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    operation = "FwpmEngineOpen0";
    status = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &g_Engine);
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

    for (SIZE_T index = 0; index < RTL_NUMBER_OF(inspections); ++index) {
        FWPS_CALLOUT0 runtimeCallout = {0};
        FWPM_CALLOUT0 callout = {0};
        FWPM_FILTER0 filter = {0};
        UINT32 calloutId;

        runtimeCallout.calloutKey = *inspections[index].CalloutKey;
        runtimeCallout.classifyFn = inspections[index].Classify;
        runtimeCallout.notifyFn = NotifyFilter;
        operation = "FwpsCalloutRegister0";
        status = FwpsCalloutRegister0(DeviceObject, &runtimeCallout, &calloutId);
        if (!NT_SUCCESS(status)) {
            goto failed;
        }
        *inspections[index].RuntimeId = calloutId;

        callout.calloutKey = runtimeCallout.calloutKey;
        callout.displayData.name = inspections[index].Name;
        callout.applicableLayer = *inspections[index].LayerKey;
        operation = "FwpmCalloutAdd0";
        status = FwpmCalloutAdd0(g_Engine, &callout, NULL, NULL);
        if (!NT_SUCCESS(status)) {
            goto failed;
        }

        filter.displayData.name = inspections[index].Name;
        filter.layerKey = callout.applicableLayer;
        filter.subLayerKey = g_SubLayerKey;
        filter.action.type = FWP_ACTION_CALLOUT_INSPECTION;
        filter.action.calloutKey = runtimeCallout.calloutKey;
        filter.weight.type = FWP_EMPTY;
        operation = "FwpmFilterAdd0";
        status = FwpmFilterAdd0(g_Engine, &filter, NULL, NULL);
        if (!NT_SUCCESS(status)) {
            goto failed;
        }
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

static VOID UnregisterCallout(_Inout_ UINT32* CalloutId)
{
    NTSTATUS status;
    NTSTATUS lastUnregisterError = STATUS_SUCCESS;
    // Relative delay: one second in 100 ns units.
    LARGE_INTEGER retryDelay = { .QuadPart = -10000000LL };

    while (*CalloutId != 0) {
        status = FwpsCalloutUnregisterById0(*CalloutId);
        if (status == STATUS_SUCCESS || status == STATUS_FWP_CALLOUT_NOT_FOUND) {
            *CalloutId = 0;
            break;
        }
        if (status != lastUnregisterError) {
            DbgPrintEx(
                DPFLTR_IHVDRIVER_ID,
                DPFLTR_ERROR_LEVEL,
                "[ProcWire] Callout unregister failed, retrying before unload: 0x%08lX\n",
                (ULONG)status
            );
            lastUnregisterError = status;
        }
        KeDelayExecutionThread(KernelMode, FALSE, &retryDelay);
    }
}

VOID ProcWireWfpUninitialize(VOID)
{
    // Closing the dynamic session removes both filters, policy callouts, and the sublayer.
    if (g_Engine != NULL) {
        NTSTATUS status = FwpmEngineClose0(g_Engine);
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

    UnregisterCallout(&g_OutboundPacketV4CalloutId);
    UnregisterCallout(&g_ConnectV4CalloutId);
}
