#ifndef NDIS630
#define NDIS630 1
#endif

#include <ntddk.h>
#include <initguid.h>
#include <ntstrsafe.h>
#include <fwpsk.h>
#include <fwpmk.h>
#include "todaywfp_guids.h"
#include "todaywfp_ioctl.h"

#define TODAY_WFP_DEVICE_NAME L"\\Device\\TodayWfpControl"
#define TODAY_WFP_PROVIDER_NAME L"TodayClient WFP Provider"
#define TODAY_WFP_PROVIDER_DESCRIPTION L"Provider for TodayClient policy mode callouts"
#define TODAY_WFP_SUBLAYER_NAME L"TodayClient Policy Sublayer"
#define TODAY_WFP_SUBLAYER_DESCRIPTION L"Pre-capture policy routing for TodayClient"
#define TODAY_WFP_SESSION_NAME L"TodayClient Driver Session"
#define TODAY_WFP_SESSION_DESCRIPTION L"Dynamic WFP session owned by the TodayClient kernel driver"
#define TODAY_WFP_FILTER_DESCRIPTION L"TodayClient inspect baseline for ALE auth connect"
#define TODAY_WFP_SERVICE_NAME L"TodayWfp"
#define TODAY_WFP_LOG_PATH L"\\??\\C:\\ProgramData\\TodayClient\\todaywfp.log"
#define TODAY_WFP_POLICY_FILTER_CAPACITY 128u
#define TODAY_WFP_UDP_FLOW_CAPACITY 256u
#define TODAY_WFP_UDP_PACKET_QUEUE_CAPACITY 256u
#define TODAY_WFP_REDIRECT_CONTEXT_TAG 'cdrT'
#define TODAY_WFP_UDP_INJECT_TAG 'iduT'
#define TODAY_WFP_REDIRECT_CONTEXT_MAGIC 'CRDT'
#define TODAY_WFP_REDIRECT_CONTEXT_VERSION 2u
#define TODAY_WFP_IPPROTO_TCP 6u
#define TODAY_WFP_IPPROTO_UDP 17u
#define TODAY_WFP_UDP_TRANSPORT_HEADER_SIZE 8u
#define TODAY_WFP_UDP_IP_HEADROOM 40u
#ifndef TODAY_WFP_ENABLE_CONTROL_DEVICE
#define TODAY_WFP_ENABLE_CONTROL_DEVICE 1
#endif
#ifndef TODAY_WFP_ENABLE_RUNTIME_CALLOUTS
#define TODAY_WFP_ENABLE_RUNTIME_CALLOUTS 1
#endif
#ifndef TODAY_WFP_ENABLE_BFE_SUBSCRIPTION
#define TODAY_WFP_ENABLE_BFE_SUBSCRIPTION 1
#endif

typedef enum _TODAY_WFP_CALLOUT_KIND {
    TodayWfpCalloutKindAuthConnect = 1,
    TodayWfpCalloutKindConnectRedirect = 2,
    TodayWfpCalloutKindDatagramData = 3,
    TodayWfpCalloutKindFlowEstablished = 4
} TODAY_WFP_CALLOUT_KIND;

typedef struct _TODAY_WFP_CALLOUT_ENTRY {
    const GUID* CalloutKey;
    const GUID* FilterKey;
    const GUID* LayerKey;
    UINT32 RuntimeLayerId;
    TODAY_WFP_CALLOUT_KIND Kind;
    UINT32 RuntimeCalloutId;
    UINT32 EngineCalloutId;
    UINT64 FilterId;
    const wchar_t* Name;
} TODAY_WFP_CALLOUT_ENTRY;

typedef struct _TODAY_WFP_REDIRECT_CONTEXT_V1 {
    UINT32 Magic;
    UINT16 Version;
    UINT16 Size;
    UINT8 UpstreamMode;
    UINT8 AddressFamily;
    UINT16 LocalPortBe;
    UINT16 OriginalPortBe;
    UINT16 Reserved0;
    UINT32 RuleTag;
    UINT32 Priority;
    UINT32 ProcessId;
    UINT8 OriginalAddress[16];
} TODAY_WFP_REDIRECT_CONTEXT_V1;

typedef struct _TODAY_WFP_GLOBAL_STATE {
    HANDLE BfeSubscriptionHandle;
    HANDLE EngineHandle;
    HANDLE RedirectHandle;
    HANDLE UdpInjectionHandleV4;
    HANDLE UdpInjectionHandleV6;
    NDIS_HANDLE NetBufferListPool;
    FAST_MUTEX Lock;
    FWPM_SERVICE_STATE BfeState;
    BOOLEAN ProviderAdded;
    BOOLEAN SubLayerAdded;
    volatile LONG64 ClassifyCount;
    volatile LONG64 VpnInspectClassifyCount;
    volatile LONG64 RedirectClassifyCount;
    volatile LONG64 UdpFlowTrackCount;
    volatile LONG64 UdpFlowLookupCount;
    volatile LONG64 UdpFlowLookupHitCount;
    volatile LONG64 UdpDatagramClassifyCount;
    volatile LONG64 UdpDatagramMatchCount;
    volatile LONG64 UdpDatagramDequeueCount;
    volatile LONG64 UdpDatagramInjectRequestCount;
    volatile LONG64 UdpDatagramInjectSuccessCount;
    volatile LONG64 LastFilterId;
    volatile LONG64 LastFilterContext;
    volatile LONG LastLayerId;
    volatile LONG LastProcessId;
    volatile LONG LastRemotePort;
    volatile LONG LastDecision;
    volatile LONG LastRuleTag;
    volatile LONG LastPriority;
    UINT8 RedirectTargetConfigured;
    UINT8 RedirectAddressFamily;
    UINT8 RedirectUpstreamMode;
    UINT8 ReservedStatusFlags;
    UINT32 RedirectTargetProcessId;
    UINT16 RedirectTargetPort;
    UINT8 RedirectAddress[16];
} TODAY_WFP_GLOBAL_STATE;

typedef struct _TODAY_WFP_POLICY_FILTER_META {
    BOOLEAN InUse;
    UINT64 FilterId;
    UINT32 Decision;
    UINT32 RuleTag;
    UINT32 Priority;
} TODAY_WFP_POLICY_FILTER_META;

typedef struct _TODAY_WFP_UDP_FLOW_META {
    BOOLEAN InUse;
    UINT8 AddressFamily;
    UINT8 UpstreamMode;
    UINT16 ClientPort;
    UINT8 ClientAddress[16];
    UINT16 OriginalPort;
    UINT32 RuleTag;
    UINT32 Priority;
    UINT8 OriginalAddress[16];
    UINT64 Generation;
} TODAY_WFP_UDP_FLOW_META;

typedef struct _TODAY_WFP_UDP_PACKET_ENTRY {
    BOOLEAN InUse;
    UINT8 AddressFamily;
    UINT8 Protocol;
    UINT8 UpstreamMode;
    UINT8 ReservedFlags;
    UINT64 PacketId;
    UINT32 ProcessId;
    UINT32 RuleTag;
    UINT32 Priority;
    UINT32 CompartmentId;
    UINT32 InterfaceIndex;
    UINT32 SubInterfaceIndex;
    UINT16 LocalPort;
    UINT16 RemotePort;
    UINT32 PayloadLength;
    UINT8 LocalAddress[16];
    UINT8 RemoteAddress[16];
    UINT8 Payload[TODAY_WFP_UDP_DATAGRAM_MAX_PAYLOAD];
} TODAY_WFP_UDP_PACKET_ENTRY;

typedef struct _TODAY_WFP_UDP_INJECT_CONTEXT {
    PMDL Mdl;
    VOID* Buffer;
} TODAY_WFP_UDP_INJECT_CONTEXT;

typedef struct _TODAY_WFP_UDP_HEADER {
    UINT16 SourcePort;
    UINT16 DestinationPort;
    UINT16 Length;
    UINT16 Checksum;
} TODAY_WFP_UDP_HEADER;

DRIVER_INITIALIZE DriverEntry;
DRIVER_UNLOAD TodayWfpDriverUnload;

static NTSTATUS NTAPI TodayWfpDefaultDispatch(_In_ DEVICE_OBJECT* deviceObject, _Inout_ IRP* irp);
static NTSTATUS NTAPI TodayWfpDeviceControl(_In_ DEVICE_OBJECT* deviceObject, _Inout_ IRP* irp);
static VOID NTAPI TodayWfpClassifyAuthConnect(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    VOID* layerData,
    const VOID* classifyContext,
    const FWPS_FILTER1* filter,
    UINT64 flowContext,
    FWPS_CLASSIFY_OUT0* classifyOut);
static VOID NTAPI TodayWfpClassifyConnectRedirect(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    VOID* layerData,
    const VOID* classifyContext,
    const FWPS_FILTER1* filter,
    UINT64 flowContext,
    FWPS_CLASSIFY_OUT0* classifyOut);
static VOID NTAPI TodayWfpClassifyDatagram(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    VOID* layerData,
    const VOID* classifyContext,
    const FWPS_FILTER1* filter,
    UINT64 flowContext,
    FWPS_CLASSIFY_OUT0* classifyOut);
static VOID NTAPI TodayWfpClassifyFlowEstablished(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    VOID* layerData,
    const VOID* classifyContext,
    const FWPS_FILTER1* filter,
    UINT64 flowContext,
    FWPS_CLASSIFY_OUT0* classifyOut);
static NTSTATUS NTAPI TodayWfpNotify(
    FWPS_CALLOUT_NOTIFY_TYPE notifyType,
    const GUID* filterKey,
    FWPS_FILTER1* filter);
static VOID NTAPI TodayWfpFlowDelete(UINT16 layerId, UINT32 calloutId, UINT64 flowContext);
static VOID NTAPI TodayWfpBfeStateChangeCallback(_Inout_ VOID* context, _In_ FWPM_SERVICE_STATE newState);

static NTSTATUS TodayWfpCreateControlDevice(_In_ DRIVER_OBJECT* driverObject);
static VOID TodayWfpDeleteControlDevice(VOID);
static NTSTATUS TodayWfpRegisterRuntimeCallouts(VOID);
static VOID TodayWfpUnregisterRuntimeCallouts(VOID);
static NTSTATUS TodayWfpInitializeInjectionResources(VOID);
static VOID TodayWfpDestroyInjectionResources(VOID);
static NTSTATUS TodayWfpSubscribeBfeStateChanges(VOID);
static VOID TodayWfpUnsubscribeBfeStateChanges(VOID);
static NTSTATUS TodayWfpInstallWfpObjects(VOID);
static VOID TodayWfpUninstallWfpObjects(VOID);
static NTSTATUS TodayWfpOpenEngine(_Out_ HANDLE* engineHandle);
static NTSTATUS TodayWfpAddProvider(_In_ HANDLE engineHandle);
static NTSTATUS TodayWfpAddSubLayer(_In_ HANDLE engineHandle);
static NTSTATUS TodayWfpAddManagedCallout(_In_ HANDLE engineHandle, _Inout_ TODAY_WFP_CALLOUT_ENTRY* entry);
static NTSTATUS TodayWfpAddFilter(_In_ HANDLE engineHandle, _Inout_ TODAY_WFP_CALLOUT_ENTRY* entry);
static VOID TodayWfpLogClassifyEvent(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    const FWPS_FILTER1* filter);
static VOID TodayWfpAppendLogLine(_In_z_ PCSTR line);
static VOID TodayWfpLogStatus(_In_z_ PCSTR step, _In_ NTSTATUS status);
static VOID TodayWfpLogText(_In_z_ PCSTR text);
static VOID TodayWfpFillDriverStatus(_Out_ TODAY_WFP_DRIVER_STATUS* status);
static NTSTATUS TodayWfpApplyRedirectTargetConfig(_In_ const TODAY_WFP_REDIRECT_TARGET_CONFIG* config);
static NTSTATUS TodayWfpQueryUdpRedirectFlow(
    _In_ const TODAY_WFP_UDP_REDIRECT_FLOW_QUERY* query,
    _Out_ TODAY_WFP_UDP_REDIRECT_FLOW_RESULT* result);
static VOID TodayWfpTrackUdpRedirectFlowByValues(
    _In_ UINT8 addressFamily,
    _In_reads_(16) const UINT8* clientAddress,
    _In_ UINT16 clientPort,
    _In_reads_(16) const UINT8* originalAddress,
    _In_ UINT16 originalPort,
    _In_ UINT8 upstreamMode,
    _In_ UINT32 ruleTag,
    _In_ UINT32 priority);
static NTSTATUS TodayWfpDequeueUdpDatagram(
    _Out_ TODAY_WFP_UDP_DATAGRAM_DEQUEUE_RESULT* result);
static NTSTATUS TodayWfpInjectUdpDatagram(
    _In_ const TODAY_WFP_UDP_DATAGRAM_INJECT_REQUEST* request);
static VOID NTAPI TodayWfpUdpInjectComplete(
    _Inout_ VOID* context,
    _Inout_ NET_BUFFER_LIST* netBufferList,
    _In_ BOOLEAN dispatchLevel);
static VOID TodayWfpPopulateRedirectContext(
    _Inout_ TODAY_WFP_REDIRECT_CONTEXT_V1* context,
    _In_ const SOCKADDR_STORAGE* localAddress,
    _In_ const SOCKADDR_STORAGE* originalRemoteAddress,
    _In_ UINT8 upstreamMode,
    _In_ UINT32 processId,
    _In_ UINT32 ruleTag,
    _In_ UINT32 priority);
static NTSTATUS TodayWfpApplyConnectRedirectInline(
    _In_ const FWPS_INCOMING_VALUES0* inFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    _Inout_opt_ VOID* layerData,
    _In_opt_ const VOID* classifyContext,
    _In_ const FWPS_FILTER1* filter,
    _In_ UINT32 ruleTag,
    _In_ UINT32 priority,
    _Inout_ FWPS_CLASSIFY_OUT0* classifyOut);
static PCWSTR TodayWfpGetBfeStateName(_In_ FWPM_SERVICE_STATE state);
static UINT32 TodayWfpDecodeContextAction(_In_ UINT64 filterContext);
static UINT32 TodayWfpDecodeContextPriority(_In_ UINT64 filterContext);
static UINT32 TodayWfpDecodeContextRuleTag(_In_ UINT64 filterContext);
static VOID TodayWfpCopyIpv4AddressBytes(_Out_writes_(4) UINT8* destination, _In_ UINT32 addressV4);
static BOOLEAN TodayWfpShouldBypassUdpLocalAddress(
    _In_ UINT8 addressFamily,
    _In_reads_(16) const UINT8* address);
static BOOLEAN TodayWfpShouldBypassUdpRemoteAddress(
    _In_ UINT8 addressFamily,
    _In_reads_(16) const UINT8* address);
static BOOLEAN TodayWfpDecodePolicyFilterKey(
    _In_ const GUID* filterKey,
    _Out_ UINT32* decision,
    _Out_ UINT32* ruleTag,
    _Out_ UINT32* priority);
static VOID TodayWfpTrackPolicyFilter(
    _In_ UINT64 filterId,
    _In_ UINT32 decision,
    _In_ UINT32 ruleTag,
    _In_ UINT32 priority);
static VOID TodayWfpForgetPolicyFilter(_In_ UINT64 filterId);
static BOOLEAN TodayWfpLookupPolicyFilter(
    _In_ UINT64 filterId,
    _Out_ UINT32* decision,
    _Out_ UINT32* ruleTag,
    _Out_ UINT32* priority);
static BOOLEAN TodayWfpLookupUdpRedirectFlow(
    _In_ UINT8 addressFamily,
    _In_reads_(16) const UINT8* clientAddress,
    _In_ UINT16 clientPort,
    _In_reads_opt_(16) const UINT8* remoteAddress,
    _In_ UINT16 remotePort,
    _Out_opt_ TODAY_WFP_UDP_REDIRECT_FLOW_RESULT* result);
static BOOLEAN TodayWfpIsWildcardAddress(
    _In_ UINT8 addressFamily,
    _In_reads_(16) const UINT8* address);
static BOOLEAN TodayWfpEnqueueUdpDatagram(
    _In_ UINT8 addressFamily,
    _In_reads_(16) const UINT8* localAddress,
    _In_ UINT16 localPort,
    _In_ UINT32 processId,
    _In_ UINT32 compartmentId,
    _In_ UINT32 interfaceIndex,
    _In_ UINT32 subInterfaceIndex,
    _In_ const TODAY_WFP_UDP_REDIRECT_FLOW_RESULT* flowResult,
    _In_reads_bytes_(payloadLength) const UINT8* payload,
    _In_ UINT32 payloadLength);
static UINT32 TodayWfpCopyNetBufferBytes(
    _In_ NET_BUFFER* netBuffer,
    _In_ UINT32 startOffset,
    _Out_writes_bytes_(capacity) UINT8* buffer,
    _In_ UINT32 capacity);
static UINT16 TodayWfpReadBe16(_In_reads_(2) const UINT8* bytes);
static UINT64 TodayWfpReadUInt64(_In_ volatile LONG64* value);
static UINT32 TodayWfpReadUInt32(_In_ volatile LONG* value);

static PDEVICE_OBJECT gTodayWfpDeviceObject = NULL;
static TODAY_WFP_GLOBAL_STATE gTodayWfpState = { 0 };
static KSPIN_LOCK gTodayWfpPolicyFilterLock;
static TODAY_WFP_POLICY_FILTER_META gTodayWfpPolicyFilters[TODAY_WFP_POLICY_FILTER_CAPACITY] = { 0 };
static KSPIN_LOCK gTodayWfpUdpFlowLock;
static TODAY_WFP_UDP_FLOW_META gTodayWfpUdpFlows[TODAY_WFP_UDP_FLOW_CAPACITY] = { 0 };
static volatile LONG64 gTodayWfpUdpFlowGeneration = 0;
static KSPIN_LOCK gTodayWfpUdpPacketQueueLock;
static TODAY_WFP_UDP_PACKET_ENTRY gTodayWfpUdpPacketQueue[TODAY_WFP_UDP_PACKET_QUEUE_CAPACITY] = { 0 };
static volatile LONG64 gTodayWfpUdpPacketGeneration = 0;
static TODAY_WFP_CALLOUT_ENTRY gTodayWfpCallouts[] = {
    {
        &TODAY_WFP_AUTH_CONNECT_V4_CALLOUT_GUID,
        &TODAY_WFP_AUTH_CONNECT_V4_FILTER_GUID,
        &FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPS_LAYER_ALE_AUTH_CONNECT_V4,
        TodayWfpCalloutKindAuthConnect,
        0,
        0,
        0,
        L"ale_auth_connect_v4"
    },
    {
        &TODAY_WFP_AUTH_CONNECT_V6_CALLOUT_GUID,
        &TODAY_WFP_AUTH_CONNECT_V6_FILTER_GUID,
        &FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        FWPS_LAYER_ALE_AUTH_CONNECT_V6,
        TodayWfpCalloutKindAuthConnect,
        0,
        0,
        0,
        L"ale_auth_connect_v6"
    },
    {
        &TODAY_WFP_CONNECT_REDIRECT_V4_CALLOUT_GUID,
        &TODAY_WFP_CONNECT_REDIRECT_V4_FILTER_GUID,
        &FWPM_LAYER_ALE_CONNECT_REDIRECT_V4,
        FWPS_LAYER_ALE_CONNECT_REDIRECT_V4,
        TodayWfpCalloutKindConnectRedirect,
        0,
        0,
        0,
        L"ale_connect_redirect_v4"
    },
    {
        &TODAY_WFP_CONNECT_REDIRECT_V6_CALLOUT_GUID,
        &TODAY_WFP_CONNECT_REDIRECT_V6_FILTER_GUID,
        &FWPM_LAYER_ALE_CONNECT_REDIRECT_V6,
        FWPS_LAYER_ALE_CONNECT_REDIRECT_V6,
        TodayWfpCalloutKindConnectRedirect,
        0,
        0,
        0,
        L"ale_connect_redirect_v6"
    },
    {
        &TODAY_WFP_DATAGRAM_DATA_V4_CALLOUT_GUID,
        &TODAY_WFP_DATAGRAM_DATA_V4_FILTER_GUID,
        &FWPM_LAYER_DATAGRAM_DATA_V4,
        FWPS_LAYER_DATAGRAM_DATA_V4,
        TodayWfpCalloutKindDatagramData,
        0,
        0,
        0,
        L"datagram_data_v4"
    },
    {
        &TODAY_WFP_DATAGRAM_DATA_V6_CALLOUT_GUID,
        &TODAY_WFP_DATAGRAM_DATA_V6_FILTER_GUID,
        &FWPM_LAYER_DATAGRAM_DATA_V6,
        FWPS_LAYER_DATAGRAM_DATA_V6,
        TodayWfpCalloutKindDatagramData,
        0,
        0,
        0,
        L"datagram_data_v6"
    },
    {
        &TODAY_WFP_ALE_FLOW_ESTABLISHED_V4_CALLOUT_GUID,
        &TODAY_WFP_ALE_FLOW_ESTABLISHED_V4_FILTER_GUID,
        &FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4,
        FWPS_LAYER_ALE_FLOW_ESTABLISHED_V4,
        TodayWfpCalloutKindFlowEstablished,
        0,
        0,
        0,
        L"ale_flow_established_v4"
    },
    {
        &TODAY_WFP_ALE_FLOW_ESTABLISHED_V6_CALLOUT_GUID,
        &TODAY_WFP_ALE_FLOW_ESTABLISHED_V6_FILTER_GUID,
        &FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6,
        FWPS_LAYER_ALE_FLOW_ESTABLISHED_V6,
        TodayWfpCalloutKindFlowEstablished,
        0,
        0,
        0,
        L"ale_flow_established_v6"
    },
};

_Use_decl_annotations_
NTSTATUS DriverEntry(DRIVER_OBJECT* driverObject, UNICODE_STRING* registryPath) {
    NTSTATUS status;
    UINT32 majorFunction;

    UNREFERENCED_PARAMETER(registryPath);

    TodayWfpLogText("DriverEntry begin");
    KdPrintEx((DPFLTR_IHVNETWORK_ID, DPFLTR_INFO_LEVEL, "todaywfp: DriverEntry\n"));

    ExInitializeFastMutex(&gTodayWfpState.Lock);
    KeInitializeSpinLock(&gTodayWfpPolicyFilterLock);
    KeInitializeSpinLock(&gTodayWfpUdpFlowLock);
    KeInitializeSpinLock(&gTodayWfpUdpPacketQueueLock);
    gTodayWfpState.BfeState = FWPM_SERVICE_STOPPED;

    for (majorFunction = 0; majorFunction <= IRP_MJ_MAXIMUM_FUNCTION; majorFunction++) {
        driverObject->MajorFunction[majorFunction] = TodayWfpDefaultDispatch;
    }
    driverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = TodayWfpDeviceControl;
    driverObject->DriverUnload = TodayWfpDriverUnload;

#if TODAY_WFP_ENABLE_CONTROL_DEVICE
    status = TodayWfpCreateControlDevice(driverObject);
    TodayWfpLogStatus("TodayWfpCreateControlDevice", status);
    if (!NT_SUCCESS(status)) {
        KdPrintEx((DPFLTR_IHVNETWORK_ID, DPFLTR_ERROR_LEVEL, "todaywfp: IoCreateDevice failed: 0x%08X\n", status));
        return status;
    }
#endif

    status = TodayWfpInitializeInjectionResources();
    TodayWfpLogStatus("TodayWfpInitializeInjectionResources", status);
    if (!NT_SUCCESS(status)) {
#if TODAY_WFP_ENABLE_CONTROL_DEVICE
        TodayWfpDeleteControlDevice();
#endif
        return status;
    }

#if TODAY_WFP_ENABLE_RUNTIME_CALLOUTS
        status = TodayWfpRegisterRuntimeCallouts();
        TodayWfpLogStatus("TodayWfpRegisterRuntimeCallouts", status);
        if (!NT_SUCCESS(status)) {
            KdPrintEx((DPFLTR_IHVNETWORK_ID, DPFLTR_ERROR_LEVEL, "todaywfp: runtime callout registration failed: 0x%08X\n", status));
            TodayWfpDestroyInjectionResources();
#if TODAY_WFP_ENABLE_CONTROL_DEVICE
            TodayWfpDeleteControlDevice();
#endif
            return status;
        }
#endif

#if TODAY_WFP_ENABLE_BFE_SUBSCRIPTION
        status = TodayWfpSubscribeBfeStateChanges();
        TodayWfpLogStatus("TodayWfpSubscribeBfeStateChanges", status);
        if (!NT_SUCCESS(status)) {
            KdPrintEx((DPFLTR_IHVNETWORK_ID, DPFLTR_ERROR_LEVEL, "todaywfp: BFE subscription failed: 0x%08X\n", status));
#if TODAY_WFP_ENABLE_RUNTIME_CALLOUTS
            TodayWfpUnregisterRuntimeCallouts();
#endif
            TodayWfpDestroyInjectionResources();
#if TODAY_WFP_ENABLE_CONTROL_DEVICE
            TodayWfpDeleteControlDevice();
#endif
            return status;
        }
#endif

    KdPrintEx((DPFLTR_IHVNETWORK_ID, DPFLTR_INFO_LEVEL, "todaywfp: DriverEntry complete\n"));
    TodayWfpLogText("DriverEntry complete");
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
VOID TodayWfpDriverUnload(DRIVER_OBJECT* driverObject) {
    HANDLE redirectHandle;

    UNREFERENCED_PARAMETER(driverObject);

    KdPrintEx((DPFLTR_IHVNETWORK_ID, DPFLTR_INFO_LEVEL, "todaywfp: unload begin\n"));
    TodayWfpLogText("DriverUnload begin");

#if TODAY_WFP_ENABLE_BFE_SUBSCRIPTION
        TodayWfpUnsubscribeBfeStateChanges();
        TodayWfpUninstallWfpObjects();
#endif
#if TODAY_WFP_ENABLE_RUNTIME_CALLOUTS
        TodayWfpUnregisterRuntimeCallouts();
#endif
    TodayWfpDestroyInjectionResources();
#if TODAY_WFP_ENABLE_CONTROL_DEVICE
    TodayWfpDeleteControlDevice();
#endif

    ExAcquireFastMutex(&gTodayWfpState.Lock);
    redirectHandle = gTodayWfpState.RedirectHandle;
    gTodayWfpState.RedirectHandle = NULL;
    ExReleaseFastMutex(&gTodayWfpState.Lock);

    if (redirectHandle != NULL) {
        FwpsRedirectHandleDestroy0(redirectHandle);
    }

    KdPrintEx((DPFLTR_IHVNETWORK_ID, DPFLTR_INFO_LEVEL, "todaywfp: unload complete\n"));
    TodayWfpLogText("DriverUnload complete");
}

_Use_decl_annotations_
static NTSTATUS NTAPI TodayWfpDefaultDispatch(DEVICE_OBJECT* deviceObject, IRP* irp) {
    UNREFERENCED_PARAMETER(deviceObject);

    irp->IoStatus.Status = STATUS_SUCCESS;
    irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
static NTSTATUS NTAPI TodayWfpDeviceControl(DEVICE_OBJECT* deviceObject, IRP* irp) {
    PIO_STACK_LOCATION irpSp;
    ULONG ioControlCode;
    NTSTATUS status;
    ULONG_PTR information;

    UNREFERENCED_PARAMETER(deviceObject);

    irpSp = IoGetCurrentIrpStackLocation(irp);
    ioControlCode = irpSp->Parameters.DeviceIoControl.IoControlCode;
    status = STATUS_INVALID_DEVICE_REQUEST;
    information = 0;

    if (ioControlCode == TODAY_WFP_IOCTL_GET_STATUS) {
        if (irpSp->Parameters.DeviceIoControl.OutputBufferLength < sizeof(TODAY_WFP_DRIVER_STATUS)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            TODAY_WFP_DRIVER_STATUS* driverStatus;

            driverStatus = (TODAY_WFP_DRIVER_STATUS*)irp->AssociatedIrp.SystemBuffer;
            TodayWfpFillDriverStatus(driverStatus);
            status = STATUS_SUCCESS;
            information = sizeof(TODAY_WFP_DRIVER_STATUS);
        }
    } else if (ioControlCode == TODAY_WFP_IOCTL_SET_REDIRECT_TARGET) {
        if (irpSp->Parameters.DeviceIoControl.InputBufferLength < sizeof(TODAY_WFP_REDIRECT_TARGET_CONFIG)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            const TODAY_WFP_REDIRECT_TARGET_CONFIG* config;

            config = (const TODAY_WFP_REDIRECT_TARGET_CONFIG*)irp->AssociatedIrp.SystemBuffer;
            status = TodayWfpApplyRedirectTargetConfig(config);
        }
    } else if (ioControlCode == TODAY_WFP_IOCTL_QUERY_UDP_REDIRECT_FLOW) {
        if (irpSp->Parameters.DeviceIoControl.InputBufferLength < sizeof(TODAY_WFP_UDP_REDIRECT_FLOW_QUERY) ||
            irpSp->Parameters.DeviceIoControl.OutputBufferLength < sizeof(TODAY_WFP_UDP_REDIRECT_FLOW_RESULT)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            const TODAY_WFP_UDP_REDIRECT_FLOW_QUERY* query;
            TODAY_WFP_UDP_REDIRECT_FLOW_RESULT* result;

            query = (const TODAY_WFP_UDP_REDIRECT_FLOW_QUERY*)irp->AssociatedIrp.SystemBuffer;
            result = (TODAY_WFP_UDP_REDIRECT_FLOW_RESULT*)irp->AssociatedIrp.SystemBuffer;
            status = TodayWfpQueryUdpRedirectFlow(query, result);
            if (NT_SUCCESS(status)) {
                information = sizeof(TODAY_WFP_UDP_REDIRECT_FLOW_RESULT);
            }
        }
    } else if (ioControlCode == TODAY_WFP_IOCTL_DEQUEUE_UDP_DATAGRAM) {
        if (irpSp->Parameters.DeviceIoControl.OutputBufferLength < sizeof(TODAY_WFP_UDP_DATAGRAM_DEQUEUE_RESULT)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            TODAY_WFP_UDP_DATAGRAM_DEQUEUE_RESULT* result;

            result = (TODAY_WFP_UDP_DATAGRAM_DEQUEUE_RESULT*)irp->AssociatedIrp.SystemBuffer;
            status = TodayWfpDequeueUdpDatagram(result);
            if (NT_SUCCESS(status)) {
                information = sizeof(TODAY_WFP_UDP_DATAGRAM_DEQUEUE_RESULT);
            }
        }
    } else if (ioControlCode == TODAY_WFP_IOCTL_INJECT_UDP_DATAGRAM) {
        if (irpSp->Parameters.DeviceIoControl.InputBufferLength < sizeof(TODAY_WFP_UDP_DATAGRAM_INJECT_REQUEST)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            const TODAY_WFP_UDP_DATAGRAM_INJECT_REQUEST* request;

            request = (const TODAY_WFP_UDP_DATAGRAM_INJECT_REQUEST*)irp->AssociatedIrp.SystemBuffer;
            status = TodayWfpInjectUdpDatagram(request);
        }
    }

    irp->IoStatus.Status = status;
    irp->IoStatus.Information = information;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

_Use_decl_annotations_
static VOID NTAPI TodayWfpClassifyAuthConnect(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    VOID* layerData,
    const VOID* classifyContext,
    const FWPS_FILTER1* filter,
    UINT64 flowContext,
    FWPS_CLASSIFY_OUT0* classifyOut) {
    UINT32 layerId;
    UINT32 processId;
    UINT32 remotePort;
    UINT32 decisionCode;
    UINT32 ruleTag;
    UINT32 priority;
    UINT64 filterId;
    UINT64 filterContext;

    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(flowContext);

    layerId = inFixedValues != NULL ? inFixedValues->layerId : 0;
    processId = inMetaValues != NULL ? (UINT32)inMetaValues->processId : 0;
    filterId = filter != NULL ? filter->filterId : 0;
    filterContext = filter != NULL ? filter->context : 0;
    remotePort = 0;
    ruleTag = 0;
    priority = 0;

    if (inFixedValues != NULL) {
        if (layerId == FWPS_LAYER_ALE_AUTH_CONNECT_V4) {
            remotePort = RtlUshortByteSwap(
                inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_PORT].value.uint16);
        } else if (layerId == FWPS_LAYER_ALE_AUTH_CONNECT_V6) {
            remotePort = RtlUshortByteSwap(
                inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_PORT].value.uint16);
        }
    }

    if (!TodayWfpLookupPolicyFilter(filterId, &decisionCode, &ruleTag, &priority)) {
        decisionCode = TodayWfpDecodeContextAction(filterContext);
        ruleTag = TodayWfpDecodeContextRuleTag(filterContext);
        priority = TodayWfpDecodeContextPriority(filterContext);
    }
    InterlockedIncrement64(&gTodayWfpState.ClassifyCount);
    if (decisionCode == TODAY_WFP_CONTEXT_ACTION_VPN_INSPECT) {
        InterlockedIncrement64(&gTodayWfpState.VpnInspectClassifyCount);
    }
    InterlockedExchange64(&gTodayWfpState.LastFilterId, filterId);
    InterlockedExchange64(&gTodayWfpState.LastFilterContext, filterContext);
    InterlockedExchange(&gTodayWfpState.LastLayerId, (LONG)layerId);
    InterlockedExchange(&gTodayWfpState.LastProcessId, (LONG)processId);
    InterlockedExchange(&gTodayWfpState.LastRemotePort, (LONG)remotePort);
    InterlockedExchange(&gTodayWfpState.LastDecision, (LONG)decisionCode);
    InterlockedExchange(&gTodayWfpState.LastRuleTag, (LONG)ruleTag);
    InterlockedExchange(&gTodayWfpState.LastPriority, (LONG)priority);

    TodayWfpLogClassifyEvent(inFixedValues, inMetaValues, filter);
    if (decisionCode == TODAY_WFP_CONTEXT_ACTION_BLOCK) {
        classifyOut->actionType = FWP_ACTION_BLOCK;
        classifyOut->flags |= FWPS_CLASSIFY_OUT_FLAG_ABSORB;
        classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
        return;
    }

    if ((classifyOut->rights & FWPS_RIGHT_ACTION_WRITE) == 0) {
        return;
    } else {
        classifyOut->actionType = FWP_ACTION_CONTINUE;
    }
    classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
}

_Use_decl_annotations_
static VOID NTAPI TodayWfpClassifyConnectRedirect(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    VOID* layerData,
    const VOID* classifyContext,
    const FWPS_FILTER1* filter,
    UINT64 flowContext,
    FWPS_CLASSIFY_OUT0* classifyOut) {
    UINT32 layerId;
    UINT32 processId;
    UINT32 remotePort;
    UINT32 decisionCode;
    UINT32 ruleTag;
    UINT32 priority;
    UINT64 filterId;
    UINT64 filterContext;
    NTSTATUS status;
    UINT32 ipProtocol;
    UINT32 localPort;
    UINT8 addressFamily;
    UINT8 clientAddress[16];
    UINT8 remoteAddress[16];

    UNREFERENCED_PARAMETER(flowContext);

    layerId = inFixedValues != NULL ? inFixedValues->layerId : 0;
    processId = inMetaValues != NULL ? (UINT32)inMetaValues->processId : 0;
    filterId = filter != NULL ? filter->filterId : 0;
    filterContext = filter != NULL ? filter->context : 0;
    remotePort = 0;
    localPort = 0;
    ipProtocol = 0;
    ruleTag = 0;
    priority = 0;
    addressFamily = TODAY_WFP_REDIRECT_ADDRESS_FAMILY_NONE;
    RtlZeroMemory(clientAddress, sizeof(clientAddress));
    RtlZeroMemory(remoteAddress, sizeof(remoteAddress));

    if (inFixedValues != NULL) {
        if (layerId == FWPS_LAYER_ALE_CONNECT_REDIRECT_V4) {
            UINT32 localAddress4 =
                inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_LOCAL_ADDRESS].value.uint32;
            UINT32 remoteAddress4 =
                inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_REMOTE_ADDRESS].value.uint32;
            localPort =
                inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_LOCAL_PORT].value.uint16;
            remotePort =
                inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_REMOTE_PORT].value.uint16;
            ipProtocol =
                inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_PROTOCOL].value.uint8;
            addressFamily = TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV4;
            TodayWfpCopyIpv4AddressBytes(clientAddress, localAddress4);
            TodayWfpCopyIpv4AddressBytes(remoteAddress, remoteAddress4);
        } else if (layerId == FWPS_LAYER_ALE_CONNECT_REDIRECT_V6) {
            const FWP_BYTE_ARRAY16* localAddress6 =
                inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_LOCAL_ADDRESS].value.byteArray16;
            const FWP_BYTE_ARRAY16* remoteAddress6 =
                inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_REMOTE_ADDRESS].value.byteArray16;
            localPort =
                inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_LOCAL_PORT].value.uint16;
            remotePort =
                inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_REMOTE_PORT].value.uint16;
            ipProtocol =
                inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_PROTOCOL].value.uint8;
            addressFamily = TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV6;
            if (localAddress6 != NULL) {
                RtlCopyMemory(clientAddress, localAddress6->byteArray16, sizeof(clientAddress));
            }
            if (remoteAddress6 != NULL) {
                RtlCopyMemory(remoteAddress, remoteAddress6->byteArray16, sizeof(remoteAddress));
            }
            if (localAddress6 == NULL || remoteAddress6 == NULL) {
                addressFamily = TODAY_WFP_REDIRECT_ADDRESS_FAMILY_NONE;
            }
        }
    }

    if (!TodayWfpLookupPolicyFilter(filterId, &decisionCode, &ruleTag, &priority)) {
        decisionCode = TodayWfpDecodeContextAction(filterContext);
        ruleTag = TodayWfpDecodeContextRuleTag(filterContext);
        priority = TodayWfpDecodeContextPriority(filterContext);
    }

    InterlockedIncrement64(&gTodayWfpState.ClassifyCount);
    InterlockedExchange64(&gTodayWfpState.LastFilterId, filterId);
    InterlockedExchange64(&gTodayWfpState.LastFilterContext, filterContext);
    InterlockedExchange(&gTodayWfpState.LastLayerId, (LONG)layerId);
    InterlockedExchange(&gTodayWfpState.LastProcessId, (LONG)processId);
    InterlockedExchange(&gTodayWfpState.LastRemotePort, (LONG)remotePort);
    InterlockedExchange(&gTodayWfpState.LastDecision, (LONG)decisionCode);
    InterlockedExchange(&gTodayWfpState.LastRuleTag, (LONG)ruleTag);
    InterlockedExchange(&gTodayWfpState.LastPriority, (LONG)priority);

    TodayWfpLogClassifyEvent(inFixedValues, inMetaValues, filter);

    if (decisionCode != TODAY_WFP_CONTEXT_ACTION_VPN_INSPECT) {
        if ((classifyOut->rights & FWPS_RIGHT_ACTION_WRITE) != 0) {
            classifyOut->actionType = FWP_ACTION_PERMIT;
            classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
        }
        return;
    }

    if (ipProtocol == TODAY_WFP_IPPROTO_UDP &&
        addressFamily != TODAY_WFP_REDIRECT_ADDRESS_FAMILY_NONE &&
        localPort != 0 &&
        remotePort != 0) {
        TodayWfpTrackUdpRedirectFlowByValues(
            addressFamily,
            clientAddress,
            (UINT16)localPort,
            remoteAddress,
            (UINT16)remotePort,
            gTodayWfpState.RedirectUpstreamMode,
            ruleTag,
            priority);
        if ((classifyOut->rights & FWPS_RIGHT_ACTION_WRITE) != 0) {
            classifyOut->actionType = FWP_ACTION_PERMIT;
            classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
        }
        return;
    }

    if (ipProtocol != TODAY_WFP_IPPROTO_TCP) {
        if ((classifyOut->rights & FWPS_RIGHT_ACTION_WRITE) != 0) {
            classifyOut->actionType = FWP_ACTION_PERMIT;
            classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
        }
        return;
    }

    status = TodayWfpApplyConnectRedirectInline(
        inFixedValues,
        inMetaValues,
        layerData,
        classifyContext,
        filter,
        ruleTag,
        priority,
        classifyOut);
    if (NT_SUCCESS(status)) {
        if ((classifyOut->rights & FWPS_RIGHT_ACTION_WRITE) != 0) {
            classifyOut->actionType = FWP_ACTION_PERMIT;
            classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
        }
    } else {
        TodayWfpLogStatus("TodayWfpApplyConnectRedirectInline", status);
        if ((classifyOut->rights & FWPS_RIGHT_ACTION_WRITE) != 0) {
            classifyOut->actionType = FWP_ACTION_PERMIT;
            classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
        }
    }
}

_Use_decl_annotations_
static VOID NTAPI TodayWfpClassifyFlowEstablished(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    VOID* layerData,
    const VOID* classifyContext,
    const FWPS_FILTER1* filter,
    UINT64 flowContext,
    FWPS_CLASSIFY_OUT0* classifyOut) {
    UINT32 layerId;
    UINT32 processId;
    UINT32 localPort;
    UINT32 remotePort;
    UINT32 ipProtocol;
    UINT32 decisionCode;
    UINT32 ruleTag;
    UINT32 priority;
    UINT64 filterId;
    UINT64 filterContext;
    UINT8 addressFamily;
    UINT8 clientAddress[16];
    UINT8 remoteAddress[16];

    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(flowContext);

    layerId = inFixedValues != NULL ? inFixedValues->layerId : 0;
    processId = inMetaValues != NULL ? (UINT32)inMetaValues->processId : 0;
    filterId = filter != NULL ? filter->filterId : 0;
    filterContext = filter != NULL ? filter->context : 0;
    localPort = 0;
    remotePort = 0;
    ipProtocol = 0;
    ruleTag = 0;
    priority = 0;
    addressFamily = TODAY_WFP_REDIRECT_ADDRESS_FAMILY_NONE;
    RtlZeroMemory(clientAddress, sizeof(clientAddress));
    RtlZeroMemory(remoteAddress, sizeof(remoteAddress));

    if (inFixedValues != NULL) {
        if (layerId == FWPS_LAYER_ALE_FLOW_ESTABLISHED_V4) {
            UINT32 localAddress4 =
                inFixedValues->incomingValue[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_LOCAL_ADDRESS].value.uint32;
            UINT32 remoteAddress4 =
                inFixedValues->incomingValue[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_REMOTE_ADDRESS].value.uint32;
            localPort =
                inFixedValues->incomingValue[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_LOCAL_PORT].value.uint16;
            remotePort =
                inFixedValues->incomingValue[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_REMOTE_PORT].value.uint16;
            ipProtocol =
                inFixedValues->incomingValue[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_PROTOCOL].value.uint8;
            addressFamily = TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV4;
            TodayWfpCopyIpv4AddressBytes(clientAddress, localAddress4);
            TodayWfpCopyIpv4AddressBytes(remoteAddress, remoteAddress4);
        } else if (layerId == FWPS_LAYER_ALE_FLOW_ESTABLISHED_V6) {
            const FWP_BYTE_ARRAY16* localAddress6 =
                inFixedValues->incomingValue[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_LOCAL_ADDRESS].value.byteArray16;
            const FWP_BYTE_ARRAY16* remoteAddress6 =
                inFixedValues->incomingValue[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_REMOTE_ADDRESS].value.byteArray16;
            localPort =
                inFixedValues->incomingValue[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_LOCAL_PORT].value.uint16;
            remotePort =
                inFixedValues->incomingValue[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_REMOTE_PORT].value.uint16;
            ipProtocol =
                inFixedValues->incomingValue[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_PROTOCOL].value.uint8;
            addressFamily = TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV6;
            if (localAddress6 != NULL) {
                RtlCopyMemory(clientAddress, localAddress6->byteArray16, sizeof(clientAddress));
            }
            if (remoteAddress6 != NULL) {
                RtlCopyMemory(remoteAddress, remoteAddress6->byteArray16, sizeof(remoteAddress));
            }
            if (localAddress6 == NULL || remoteAddress6 == NULL) {
                addressFamily = TODAY_WFP_REDIRECT_ADDRESS_FAMILY_NONE;
            }
        }
    }

    if (!TodayWfpLookupPolicyFilter(filterId, &decisionCode, &ruleTag, &priority)) {
        decisionCode = TodayWfpDecodeContextAction(filterContext);
        ruleTag = TodayWfpDecodeContextRuleTag(filterContext);
        priority = TodayWfpDecodeContextPriority(filterContext);
    }

    InterlockedIncrement64(&gTodayWfpState.ClassifyCount);
    InterlockedExchange64(&gTodayWfpState.LastFilterId, filterId);
    InterlockedExchange64(&gTodayWfpState.LastFilterContext, filterContext);
    InterlockedExchange(&gTodayWfpState.LastLayerId, (LONG)layerId);
    InterlockedExchange(&gTodayWfpState.LastProcessId, (LONG)processId);
    InterlockedExchange(&gTodayWfpState.LastRemotePort, (LONG)remotePort);
    InterlockedExchange(&gTodayWfpState.LastDecision, (LONG)decisionCode);
    InterlockedExchange(&gTodayWfpState.LastRuleTag, (LONG)ruleTag);
    InterlockedExchange(&gTodayWfpState.LastPriority, (LONG)priority);

    TodayWfpLogClassifyEvent(inFixedValues, inMetaValues, filter);

    if (decisionCode == TODAY_WFP_CONTEXT_ACTION_VPN_INSPECT &&
        ipProtocol == TODAY_WFP_IPPROTO_UDP &&
        addressFamily != TODAY_WFP_REDIRECT_ADDRESS_FAMILY_NONE &&
        localPort != 0 &&
        remotePort != 0) {
        TodayWfpTrackUdpRedirectFlowByValues(
            addressFamily,
            clientAddress,
            (UINT16)localPort,
            remoteAddress,
            (UINT16)remotePort,
            gTodayWfpState.RedirectUpstreamMode,
            ruleTag,
            priority);
    }

    if ((classifyOut->rights & FWPS_RIGHT_ACTION_WRITE) != 0) {
        classifyOut->actionType = FWP_ACTION_PERMIT;
        classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
    }
}

_Use_decl_annotations_
static VOID NTAPI TodayWfpClassifyDatagram(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    VOID* layerData,
    const VOID* classifyContext,
    const FWPS_FILTER1* filter,
    UINT64 flowContext,
    FWPS_CLASSIFY_OUT0* classifyOut) {
    UINT32 layerId;
    UINT32 processId;
    UINT32 localPort;
    UINT32 remotePort;
    UINT32 decisionCode;
    UINT32 ruleTag;
    UINT32 priority;
    UINT64 filterId;
    UINT64 filterContext;
    UINT8 addressFamily;
    UINT8 clientAddress[16];
    UINT8 remoteAddress[16];
    UINT8 payloadBuffer[TODAY_WFP_UDP_DATAGRAM_MAX_PAYLOAD];
    UINT32 payloadLength;
    UINT32 compartmentId;
    UINT32 interfaceIndex;
    UINT32 subInterfaceIndex;
    UINT32 packetDirection;
    UINT32 payloadOffset;
    HANDLE injectionHandle;
    TODAY_WFP_UDP_REDIRECT_FLOW_RESULT flowResult;
    BOOLEAN matched;
    BOOLEAN enqueued;

    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(flowContext);

    layerId = inFixedValues != NULL ? inFixedValues->layerId : 0;
    processId = inMetaValues != NULL ? (UINT32)inMetaValues->processId : 0;
    filterId = filter != NULL ? filter->filterId : 0;
    filterContext = filter != NULL ? filter->context : 0;
    localPort = 0;
    remotePort = 0;
    decisionCode = TODAY_WFP_CONTEXT_ACTION_UNKNOWN;
    ruleTag = 0;
    priority = 0;
    addressFamily = TODAY_WFP_REDIRECT_ADDRESS_FAMILY_NONE;
    matched = FALSE;
    compartmentId = 0;
    interfaceIndex = 0;
    subInterfaceIndex = 0;
    packetDirection = FWP_DIRECTION_MAX;
    payloadOffset = 0;
    injectionHandle = NULL;
    RtlZeroMemory(&flowResult, sizeof(flowResult));
    RtlZeroMemory(clientAddress, sizeof(clientAddress));
    RtlZeroMemory(remoteAddress, sizeof(remoteAddress));
    payloadLength = 0;
    enqueued = FALSE;

    if (inFixedValues != NULL) {
        if (layerId == FWPS_LAYER_DATAGRAM_DATA_V4) {
            UINT32 localAddress4 =
                inFixedValues->incomingValue[FWPS_FIELD_DATAGRAM_DATA_V4_IP_LOCAL_ADDRESS].value.uint32;
            UINT32 remoteAddress4 =
                inFixedValues->incomingValue[FWPS_FIELD_DATAGRAM_DATA_V4_IP_REMOTE_ADDRESS].value.uint32;
            localPort =
                inFixedValues->incomingValue[FWPS_FIELD_DATAGRAM_DATA_V4_IP_LOCAL_PORT].value.uint16;
            remotePort =
                inFixedValues->incomingValue[FWPS_FIELD_DATAGRAM_DATA_V4_IP_REMOTE_PORT].value.uint16;
            interfaceIndex =
                inFixedValues->incomingValue[FWPS_FIELD_DATAGRAM_DATA_V4_INTERFACE_INDEX].value.uint32;
            subInterfaceIndex =
                inFixedValues->incomingValue[FWPS_FIELD_DATAGRAM_DATA_V4_SUB_INTERFACE_INDEX].value.uint32;
            compartmentId =
                inFixedValues->incomingValue[FWPS_FIELD_DATAGRAM_DATA_V4_COMPARTMENT_ID].value.uint32;
            packetDirection =
                inFixedValues->incomingValue[FWPS_FIELD_DATAGRAM_DATA_V4_DIRECTION].value.uint32;
            addressFamily = TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV4;
            TodayWfpCopyIpv4AddressBytes(clientAddress, localAddress4);
            TodayWfpCopyIpv4AddressBytes(remoteAddress, remoteAddress4);
        } else if (layerId == FWPS_LAYER_DATAGRAM_DATA_V6) {
            const FWP_BYTE_ARRAY16* localAddress6 =
                inFixedValues->incomingValue[FWPS_FIELD_DATAGRAM_DATA_V6_IP_LOCAL_ADDRESS].value.byteArray16;
            const FWP_BYTE_ARRAY16* remoteAddress6 =
                inFixedValues->incomingValue[FWPS_FIELD_DATAGRAM_DATA_V6_IP_REMOTE_ADDRESS].value.byteArray16;
            localPort =
                inFixedValues->incomingValue[FWPS_FIELD_DATAGRAM_DATA_V6_IP_LOCAL_PORT].value.uint16;
            remotePort =
                inFixedValues->incomingValue[FWPS_FIELD_DATAGRAM_DATA_V6_IP_REMOTE_PORT].value.uint16;
            interfaceIndex =
                inFixedValues->incomingValue[FWPS_FIELD_DATAGRAM_DATA_V6_INTERFACE_INDEX].value.uint32;
            subInterfaceIndex =
                inFixedValues->incomingValue[FWPS_FIELD_DATAGRAM_DATA_V6_SUB_INTERFACE_INDEX].value.uint32;
            compartmentId =
                inFixedValues->incomingValue[FWPS_FIELD_DATAGRAM_DATA_V6_COMPARTMENT_ID].value.uint32;
            packetDirection =
                inFixedValues->incomingValue[FWPS_FIELD_DATAGRAM_DATA_V6_DIRECTION].value.uint32;
            addressFamily = TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV6;
            if (localAddress6 != NULL) {
                RtlCopyMemory(clientAddress, localAddress6->byteArray16, sizeof(clientAddress));
            }
            if (remoteAddress6 != NULL) {
                RtlCopyMemory(remoteAddress, remoteAddress6->byteArray16, sizeof(remoteAddress));
            }
            if (localAddress6 == NULL || remoteAddress6 == NULL) {
                addressFamily = TODAY_WFP_REDIRECT_ADDRESS_FAMILY_NONE;
            }
        }
    }

    if (inMetaValues != NULL &&
        FWPS_IS_METADATA_FIELD_PRESENT(inMetaValues, FWPS_METADATA_FIELD_COMPARTMENT_ID) &&
        inMetaValues->compartmentId != 0) {
        compartmentId = inMetaValues->compartmentId;
    }

    if (layerData != NULL) {
        if (addressFamily == TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV4) {
            injectionHandle = gTodayWfpState.UdpInjectionHandleV4;
        } else if (addressFamily == TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV6) {
            injectionHandle = gTodayWfpState.UdpInjectionHandleV6;
        }

        if (injectionHandle != NULL) {
            FWPS_PACKET_INJECTION_STATE injectionState;

            injectionState = FwpsQueryPacketInjectionState0(injectionHandle, layerData, NULL);
            if (injectionState == FWPS_PACKET_INJECTED_BY_SELF ||
                injectionState == FWPS_PACKET_PREVIOUSLY_INJECTED_BY_SELF) {
                if ((classifyOut->rights & FWPS_RIGHT_ACTION_WRITE) != 0) {
                    classifyOut->actionType = FWP_ACTION_CONTINUE;
                    classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
                }
                return;
            }
        }
    }

    if (addressFamily != TODAY_WFP_REDIRECT_ADDRESS_FAMILY_NONE &&
        localPort != 0 &&
        remotePort != 0 &&
        !TodayWfpShouldBypassUdpLocalAddress(addressFamily, clientAddress) &&
        !TodayWfpShouldBypassUdpRemoteAddress(addressFamily, remoteAddress)) {
        matched = TodayWfpLookupUdpRedirectFlow(
            addressFamily,
            clientAddress,
            (UINT16)localPort,
            remoteAddress,
            (UINT16)remotePort,
            &flowResult);
        if (matched) {
            decisionCode = TODAY_WFP_CONTEXT_ACTION_VPN_INSPECT;
            ruleTag = flowResult.RuleTag;
            priority = flowResult.Priority;
            InterlockedIncrement64(&gTodayWfpState.UdpDatagramMatchCount);
            if (layerData != NULL) {
                NET_BUFFER_LIST* netBufferList = (NET_BUFFER_LIST*)layerData;
                NET_BUFFER* netBuffer = NET_BUFFER_LIST_FIRST_NB(netBufferList);

                if (netBuffer != NULL) {
                    payloadLength = NET_BUFFER_DATA_LENGTH(netBuffer);
                    if (packetDirection == FWP_DIRECTION_OUTBOUND) {
                        /*
                         * DATAGRAM_DATA metadata can occasionally report a larger transportHeaderSize
                         * than UDP itself for redirected traffic. Trust only UDP-sized offsets here;
                         * larger values can truncate app payload before it reaches user-mode.
                         */
                        if (inMetaValues != NULL &&
                            FWPS_IS_METADATA_FIELD_PRESENT(inMetaValues, FWPS_METADATA_FIELD_TRANSPORT_HEADER_SIZE) &&
                            inMetaValues->transportHeaderSize > 0 &&
                            inMetaValues->transportHeaderSize <= TODAY_WFP_UDP_TRANSPORT_HEADER_SIZE) {
                            payloadOffset = inMetaValues->transportHeaderSize;
                        }
                    }
                    if (payloadLength > payloadOffset) {
                        payloadLength -= payloadOffset;
                    } else {
                        payloadLength = 0;
                    }
                    if (payloadLength > TODAY_WFP_UDP_DATAGRAM_MAX_PAYLOAD) {
                        payloadLength = TODAY_WFP_UDP_DATAGRAM_MAX_PAYLOAD;
                    }
                    if (payloadLength > 0) {
                        payloadLength = TodayWfpCopyNetBufferBytes(
                            netBuffer,
                            payloadOffset,
                            payloadBuffer,
                            payloadLength);
                        if (packetDirection == FWP_DIRECTION_OUTBOUND &&
                            payloadLength >= TODAY_WFP_UDP_TRANSPORT_HEADER_SIZE) {
                            UINT16 udpSourcePort;
                            UINT16 udpDestinationPort;
                            UINT16 udpLength;

                            udpSourcePort = TodayWfpReadBe16(payloadBuffer);
                            udpDestinationPort = TodayWfpReadBe16(payloadBuffer + 2);
                            udpLength = TodayWfpReadBe16(payloadBuffer + 4);

                            if (udpSourcePort == (UINT16)localPort &&
                                udpDestinationPort == (UINT16)remotePort &&
                                udpLength >= TODAY_WFP_UDP_TRANSPORT_HEADER_SIZE &&
                                udpLength <= payloadLength) {
                                RtlMoveMemory(
                                    payloadBuffer,
                                    payloadBuffer + TODAY_WFP_UDP_TRANSPORT_HEADER_SIZE,
                                    payloadLength - TODAY_WFP_UDP_TRANSPORT_HEADER_SIZE);
                                payloadLength -= TODAY_WFP_UDP_TRANSPORT_HEADER_SIZE;
                            }
                        }
                        if (payloadLength > 0) {
                            enqueued = TodayWfpEnqueueUdpDatagram(
                                addressFamily,
                                clientAddress,
                                (UINT16)localPort,
                                processId,
                                compartmentId,
                                interfaceIndex,
                                subInterfaceIndex,
                                &flowResult,
                                payloadBuffer,
                                payloadLength);
                        }
                    }
                }
            }
        }
    }

    InterlockedIncrement64(&gTodayWfpState.UdpDatagramClassifyCount);
    InterlockedExchange64(&gTodayWfpState.LastFilterId, filterId);
    InterlockedExchange64(&gTodayWfpState.LastFilterContext, filterContext);
    InterlockedExchange(&gTodayWfpState.LastLayerId, (LONG)layerId);
    InterlockedExchange(&gTodayWfpState.LastProcessId, (LONG)processId);
    InterlockedExchange(&gTodayWfpState.LastRemotePort, (LONG)remotePort);
    InterlockedExchange(&gTodayWfpState.LastDecision, (LONG)decisionCode);
    InterlockedExchange(&gTodayWfpState.LastRuleTag, (LONG)ruleTag);
    InterlockedExchange(&gTodayWfpState.LastPriority, (LONG)priority);

    if ((classifyOut->rights & FWPS_RIGHT_ACTION_WRITE) != 0) {
        if (matched && enqueued) {
            classifyOut->actionType = FWP_ACTION_BLOCK;
            classifyOut->flags |= FWPS_CLASSIFY_OUT_FLAG_ABSORB;
        } else {
            classifyOut->actionType = FWP_ACTION_CONTINUE;
        }
        classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
    }
}

_Use_decl_annotations_
static NTSTATUS NTAPI TodayWfpNotify(
    FWPS_CALLOUT_NOTIFY_TYPE notifyType,
    const GUID* filterKey,
    FWPS_FILTER1* filter) {
    UINT32 decision;
    UINT32 ruleTag;
    UINT32 priority;

    if (notifyType == FWPS_CALLOUT_NOTIFY_ADD_FILTER &&
        filter != NULL &&
        filterKey != NULL &&
        TodayWfpDecodePolicyFilterKey(filterKey, &decision, &ruleTag, &priority)) {
        TodayWfpTrackPolicyFilter(filter->filterId, decision, ruleTag, priority);
    } else if (notifyType == FWPS_CALLOUT_NOTIFY_DELETE_FILTER && filter != NULL) {
        TodayWfpForgetPolicyFilter(filter->filterId);
    }

    KdPrintEx((
        DPFLTR_IHVNETWORK_ID,
        DPFLTR_TRACE_LEVEL,
        "todaywfp: notify type=%u\n",
        (UINT32)notifyType));
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
static VOID NTAPI TodayWfpFlowDelete(UINT16 layerId, UINT32 calloutId, UINT64 flowContext) {
    UNREFERENCED_PARAMETER(layerId);
    UNREFERENCED_PARAMETER(calloutId);
    UNREFERENCED_PARAMETER(flowContext);
}

_Use_decl_annotations_
static VOID NTAPI TodayWfpBfeStateChangeCallback(VOID* context, FWPM_SERVICE_STATE newState) {
    UNREFERENCED_PARAMETER(context);

    gTodayWfpState.BfeState = newState;

    KdPrintEx((
        DPFLTR_IHVNETWORK_ID,
        DPFLTR_INFO_LEVEL,
        "todaywfp: BFE state changed -> %ws\n",
        TodayWfpGetBfeStateName(newState)));
    TodayWfpLogText("BFE state callback");

    if (newState == FWPM_SERVICE_RUNNING) {
        (VOID)TodayWfpInstallWfpObjects();
        return;
    }

    TodayWfpUninstallWfpObjects();
}

_Use_decl_annotations_
static NTSTATUS TodayWfpCreateControlDevice(DRIVER_OBJECT* driverObject) {
    UNICODE_STRING deviceName;
    UNICODE_STRING dosDeviceName;
    NTSTATUS status;

    RtlInitUnicodeString(&deviceName, TODAY_WFP_DEVICE_NAME);
    status = IoCreateDevice(
        driverObject,
        0,
        &deviceName,
        FILE_DEVICE_NETWORK,
        FILE_DEVICE_SECURE_OPEN,
        FALSE,
        &gTodayWfpDeviceObject);
    if (NT_SUCCESS(status)) {
        gTodayWfpDeviceObject->Flags |= DO_BUFFERED_IO;
        gTodayWfpDeviceObject->Flags &= ~DO_DEVICE_INITIALIZING;
        RtlInitUnicodeString(&dosDeviceName, TODAY_WFP_DOS_DEVICE_NAME);
        status = IoCreateSymbolicLink(&dosDeviceName, &deviceName);
        if (!NT_SUCCESS(status)) {
            IoDeleteDevice(gTodayWfpDeviceObject);
            gTodayWfpDeviceObject = NULL;
        }
    }

    return status;
}

static VOID TodayWfpDeleteControlDevice(VOID) {
    UNICODE_STRING dosDeviceName;

    if (gTodayWfpDeviceObject == NULL) {
        return;
    }

    RtlInitUnicodeString(&dosDeviceName, TODAY_WFP_DOS_DEVICE_NAME);
    IoDeleteSymbolicLink(&dosDeviceName);
    IoDeleteDevice(gTodayWfpDeviceObject);
    gTodayWfpDeviceObject = NULL;
}

static NTSTATUS TodayWfpInitializeInjectionResources(VOID) {
    NTSTATUS status;
    NET_BUFFER_LIST_POOL_PARAMETERS poolParameters;

    ExAcquireFastMutex(&gTodayWfpState.Lock);
    if (gTodayWfpState.UdpInjectionHandleV4 != NULL &&
        gTodayWfpState.UdpInjectionHandleV6 != NULL &&
        gTodayWfpState.NetBufferListPool != NULL) {
        ExReleaseFastMutex(&gTodayWfpState.Lock);
        return STATUS_SUCCESS;
    }
    ExReleaseFastMutex(&gTodayWfpState.Lock);

    status = FwpsInjectionHandleCreate0(AF_INET, FWPS_INJECTION_TYPE_TRANSPORT, &gTodayWfpState.UdpInjectionHandleV4);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = FwpsInjectionHandleCreate0(AF_INET6, FWPS_INJECTION_TYPE_TRANSPORT, &gTodayWfpState.UdpInjectionHandleV6);
    if (!NT_SUCCESS(status)) {
        FwpsInjectionHandleDestroy0(gTodayWfpState.UdpInjectionHandleV4);
        gTodayWfpState.UdpInjectionHandleV4 = NULL;
        return status;
    }

    RtlZeroMemory(&poolParameters, sizeof(poolParameters));
    poolParameters.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
    poolParameters.Header.Revision = NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1;
    poolParameters.Header.Size = NDIS_SIZEOF_NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1;
    poolParameters.fAllocateNetBuffer = TRUE;
    poolParameters.ProtocolId = NDIS_PROTOCOL_ID_DEFAULT;
    poolParameters.ContextSize = 0;
    poolParameters.PoolTag = TODAY_WFP_REDIRECT_CONTEXT_TAG;

    gTodayWfpState.NetBufferListPool = NdisAllocateNetBufferListPool(NULL, &poolParameters);
    if (gTodayWfpState.NetBufferListPool == NULL) {
        FwpsInjectionHandleDestroy0(gTodayWfpState.UdpInjectionHandleV6);
        FwpsInjectionHandleDestroy0(gTodayWfpState.UdpInjectionHandleV4);
        gTodayWfpState.UdpInjectionHandleV6 = NULL;
        gTodayWfpState.UdpInjectionHandleV4 = NULL;
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    return STATUS_SUCCESS;
}

static VOID TodayWfpDestroyInjectionResources(VOID) {
    HANDLE injectionHandleV4;
    HANDLE injectionHandleV6;
    NDIS_HANDLE poolHandle;

    ExAcquireFastMutex(&gTodayWfpState.Lock);
    injectionHandleV4 = gTodayWfpState.UdpInjectionHandleV4;
    injectionHandleV6 = gTodayWfpState.UdpInjectionHandleV6;
    poolHandle = gTodayWfpState.NetBufferListPool;
    gTodayWfpState.UdpInjectionHandleV4 = NULL;
    gTodayWfpState.UdpInjectionHandleV6 = NULL;
    gTodayWfpState.NetBufferListPool = NULL;
    ExReleaseFastMutex(&gTodayWfpState.Lock);

    if (poolHandle != NULL) {
        NdisFreeNetBufferListPool(poolHandle);
    }
    if (injectionHandleV6 != NULL) {
        FwpsInjectionHandleDestroy0(injectionHandleV6);
    }
    if (injectionHandleV4 != NULL) {
        FwpsInjectionHandleDestroy0(injectionHandleV4);
    }
}

static NTSTATUS TodayWfpRegisterRuntimeCallouts(VOID) {
    NTSTATUS status = STATUS_SUCCESS;
    UINT32 index;

    for (index = 0; index < RTL_NUMBER_OF(gTodayWfpCallouts); index++) {
        FWPS_CALLOUT1 callout;

        RtlZeroMemory(&callout, sizeof(callout));
        callout.calloutKey = *gTodayWfpCallouts[index].CalloutKey;
        if (gTodayWfpCallouts[index].Kind == TodayWfpCalloutKindConnectRedirect) {
            callout.classifyFn = TodayWfpClassifyConnectRedirect;
        } else if (gTodayWfpCallouts[index].Kind == TodayWfpCalloutKindFlowEstablished) {
            callout.classifyFn = TodayWfpClassifyFlowEstablished;
        } else if (gTodayWfpCallouts[index].Kind == TodayWfpCalloutKindDatagramData) {
            callout.classifyFn = TodayWfpClassifyDatagram;
        } else {
            callout.classifyFn = TodayWfpClassifyAuthConnect;
        }
        callout.notifyFn = TodayWfpNotify;
        callout.flowDeleteFn = TodayWfpFlowDelete;

        status = FwpsCalloutRegister1(gTodayWfpDeviceObject, &callout, &gTodayWfpCallouts[index].RuntimeCalloutId);
        if (!NT_SUCCESS(status)) {
            KdPrintEx((
                DPFLTR_IHVNETWORK_ID,
                DPFLTR_ERROR_LEVEL,
                "todaywfp: FwpsCalloutRegister1 failed for %ws: 0x%08X\n",
                gTodayWfpCallouts[index].Name,
                status));
            TodayWfpUnregisterRuntimeCallouts();
            return status;
        }
    }

    return STATUS_SUCCESS;
}

static VOID TodayWfpUnregisterRuntimeCallouts(VOID) {
    LONG index;

    for (index = RTL_NUMBER_OF(gTodayWfpCallouts) - 1; index >= 0; index--) {
        if (gTodayWfpCallouts[index].RuntimeCalloutId != 0) {
            FwpsCalloutUnregisterById0(gTodayWfpCallouts[index].RuntimeCalloutId);
            gTodayWfpCallouts[index].RuntimeCalloutId = 0;
        }
    }
}

static NTSTATUS TodayWfpSubscribeBfeStateChanges(VOID) {
    NTSTATUS status;
    FWPM_SERVICE_STATE currentState;

    status = FwpmBfeStateSubscribeChanges0(
        gTodayWfpDeviceObject,
        TodayWfpBfeStateChangeCallback,
        NULL,
        &gTodayWfpState.BfeSubscriptionHandle);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    currentState = FwpmBfeStateGet0();
    gTodayWfpState.BfeState = currentState;
    KdPrintEx((
        DPFLTR_IHVNETWORK_ID,
        DPFLTR_INFO_LEVEL,
        "todaywfp: initial BFE state=%ws\n",
        TodayWfpGetBfeStateName(currentState)));

    if (currentState == FWPM_SERVICE_RUNNING) {
        status = TodayWfpInstallWfpObjects();
        if (!NT_SUCCESS(status)) {
            TodayWfpLogText("TodayWfpInstallWfpObjects deferred after startup failure");
            KdPrintEx((
                DPFLTR_IHVNETWORK_ID,
                DPFLTR_ERROR_LEVEL,
                "todaywfp: initial WFP object install failed, continuing without engine session: 0x%08X\n",
                status));
            status = STATUS_SUCCESS;
        }
    }

    return STATUS_SUCCESS;
}

static VOID TodayWfpUnsubscribeBfeStateChanges(VOID) {
    if (gTodayWfpState.BfeSubscriptionHandle != NULL) {
        FwpmBfeStateUnsubscribeChanges0(gTodayWfpState.BfeSubscriptionHandle);
        gTodayWfpState.BfeSubscriptionHandle = NULL;
    }
}

static NTSTATUS TodayWfpInstallWfpObjects(VOID) {
    NTSTATUS status = STATUS_SUCCESS;
    HANDLE engineHandle = NULL;
    UINT32 index;

    ExAcquireFastMutex(&gTodayWfpState.Lock);

    if (gTodayWfpState.EngineHandle != NULL) {
        ExReleaseFastMutex(&gTodayWfpState.Lock);
        return STATUS_SUCCESS;
    }

    status = TodayWfpOpenEngine(&engineHandle);
    TodayWfpLogStatus("TodayWfpOpenEngine", status);
    if (!NT_SUCCESS(status)) {
        KdPrintEx((DPFLTR_IHVNETWORK_ID, DPFLTR_ERROR_LEVEL, "todaywfp: FwpmEngineOpen0 failed: 0x%08X\n", status));
        ExReleaseFastMutex(&gTodayWfpState.Lock);
        return status;
    }

    status = FwpmTransactionBegin0(engineHandle, 0);
    TodayWfpLogStatus("FwpmTransactionBegin0", status);
    if (!NT_SUCCESS(status)) {
        KdPrintEx((DPFLTR_IHVNETWORK_ID, DPFLTR_ERROR_LEVEL, "todaywfp: FwpmTransactionBegin0 failed: 0x%08X\n", status));
        FwpmEngineClose0(engineHandle);
        ExReleaseFastMutex(&gTodayWfpState.Lock);
        return status;
    }

    status = TodayWfpAddProvider(engineHandle);
    TodayWfpLogStatus("TodayWfpAddProvider", status);
    if (NT_SUCCESS(status)) {
        status = TodayWfpAddSubLayer(engineHandle);
        TodayWfpLogStatus("TodayWfpAddSubLayer", status);
    }

    for (index = 0; NT_SUCCESS(status) && index < RTL_NUMBER_OF(gTodayWfpCallouts); index++) {
        status = TodayWfpAddManagedCallout(engineHandle, &gTodayWfpCallouts[index]);
        TodayWfpLogStatus("TodayWfpAddManagedCallout", status);
        if (NT_SUCCESS(status)) {
            status = TodayWfpAddFilter(engineHandle, &gTodayWfpCallouts[index]);
            TodayWfpLogStatus("TodayWfpAddFilter", status);
        }
    }

    if (NT_SUCCESS(status)) {
        status = FwpmTransactionCommit0(engineHandle);
        TodayWfpLogStatus("FwpmTransactionCommit0", status);
        if (NT_SUCCESS(status)) {
            gTodayWfpState.EngineHandle = engineHandle;
            KdPrintEx((DPFLTR_IHVNETWORK_ID, DPFLTR_INFO_LEVEL, "todaywfp: WFP objects installed\n"));
            TodayWfpLogText("WFP objects installed");
            ExReleaseFastMutex(&gTodayWfpState.Lock);
            return STATUS_SUCCESS;
        }

        KdPrintEx((DPFLTR_IHVNETWORK_ID, DPFLTR_ERROR_LEVEL, "todaywfp: FwpmTransactionCommit0 failed: 0x%08X\n", status));
    }

    FwpmTransactionAbort0(engineHandle);
    FwpmEngineClose0(engineHandle);

    gTodayWfpState.ProviderAdded = FALSE;
    gTodayWfpState.SubLayerAdded = FALSE;
    for (index = 0; index < RTL_NUMBER_OF(gTodayWfpCallouts); index++) {
        gTodayWfpCallouts[index].EngineCalloutId = 0;
        gTodayWfpCallouts[index].FilterId = 0;
    }

    ExReleaseFastMutex(&gTodayWfpState.Lock);
    return status;
}

static VOID TodayWfpUninstallWfpObjects(VOID) {
    ExAcquireFastMutex(&gTodayWfpState.Lock);

    if (gTodayWfpState.EngineHandle != NULL) {
        FwpmEngineClose0(gTodayWfpState.EngineHandle);
        gTodayWfpState.EngineHandle = NULL;
        KdPrintEx((DPFLTR_IHVNETWORK_ID, DPFLTR_INFO_LEVEL, "todaywfp: WFP engine session closed\n"));
        TodayWfpLogText("WFP engine session closed");
    }

    gTodayWfpState.ProviderAdded = FALSE;
    gTodayWfpState.SubLayerAdded = FALSE;

    for (UINT32 index = 0; index < RTL_NUMBER_OF(gTodayWfpCallouts); index++) {
        gTodayWfpCallouts[index].EngineCalloutId = 0;
        gTodayWfpCallouts[index].FilterId = 0;
    }

    ExReleaseFastMutex(&gTodayWfpState.Lock);
}

_Use_decl_annotations_
static NTSTATUS TodayWfpOpenEngine(HANDLE* engineHandle) {
    FWPM_SESSION0 session;

    RtlZeroMemory(&session, sizeof(session));
    session.displayData.name = (wchar_t*)TODAY_WFP_SESSION_NAME;
    session.displayData.description = (wchar_t*)TODAY_WFP_SESSION_DESCRIPTION;
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;

    return FwpmEngineOpen0(
        NULL,
        RPC_C_AUTHN_DEFAULT,
        NULL,
        &session,
        engineHandle);
}

static NTSTATUS TodayWfpAddProvider(_In_ HANDLE engineHandle) {
    NTSTATUS status;
    FWPM_PROVIDER0 provider;

    RtlZeroMemory(&provider, sizeof(provider));
    provider.providerKey = TODAY_WFP_PROVIDER_GUID;
    provider.displayData.name = (wchar_t*)TODAY_WFP_PROVIDER_NAME;
    provider.displayData.description = (wchar_t*)TODAY_WFP_PROVIDER_DESCRIPTION;
    provider.serviceName = (wchar_t*)TODAY_WFP_SERVICE_NAME;

    status = FwpmProviderAdd0(engineHandle, &provider, NULL);
    if (status == STATUS_FWP_ALREADY_EXISTS) {
        status = STATUS_SUCCESS;
    }

    if (NT_SUCCESS(status)) {
        gTodayWfpState.ProviderAdded = TRUE;
    }

    return status;
}

static NTSTATUS TodayWfpAddSubLayer(_In_ HANDLE engineHandle) {
    NTSTATUS status;
    FWPM_SUBLAYER0 subLayer;

    RtlZeroMemory(&subLayer, sizeof(subLayer));
    subLayer.subLayerKey = TODAY_WFP_SUBLAYER_GUID;
    subLayer.displayData.name = (wchar_t*)TODAY_WFP_SUBLAYER_NAME;
    subLayer.displayData.description = (wchar_t*)TODAY_WFP_SUBLAYER_DESCRIPTION;
    subLayer.providerKey = (GUID*)&TODAY_WFP_PROVIDER_GUID;
    subLayer.weight = 0x7000;

    status = FwpmSubLayerAdd0(engineHandle, &subLayer, NULL);
    if (status == STATUS_FWP_ALREADY_EXISTS) {
        status = STATUS_SUCCESS;
    }

    if (NT_SUCCESS(status)) {
        gTodayWfpState.SubLayerAdded = TRUE;
    }

    return status;
}

static NTSTATUS TodayWfpAddManagedCallout(_In_ HANDLE engineHandle, _Inout_ TODAY_WFP_CALLOUT_ENTRY* entry) {
    NTSTATUS status;
    FWPM_CALLOUT0 callout;

    RtlZeroMemory(&callout, sizeof(callout));
    callout.calloutKey = *entry->CalloutKey;
    callout.displayData.name = (wchar_t*)entry->Name;
    callout.displayData.description = (wchar_t*)TODAY_WFP_FILTER_DESCRIPTION;
    callout.providerKey = (GUID*)&TODAY_WFP_PROVIDER_GUID;
    callout.applicableLayer = *entry->LayerKey;

    status = FwpmCalloutAdd0(engineHandle, &callout, NULL, &entry->EngineCalloutId);
    if (status == STATUS_FWP_ALREADY_EXISTS) {
        status = STATUS_SUCCESS;
    }

    return status;
}

static NTSTATUS TodayWfpAddFilter(_In_ HANDLE engineHandle, _Inout_ TODAY_WFP_CALLOUT_ENTRY* entry) {
    FWPM_FILTER0 filter;
    UINT32 actionType;

    RtlZeroMemory(&filter, sizeof(filter));
    filter.filterKey = *entry->FilterKey;
    filter.displayData.name = (wchar_t*)entry->Name;
    filter.displayData.description = (wchar_t*)TODAY_WFP_FILTER_DESCRIPTION;
    filter.providerKey = (GUID*)&TODAY_WFP_PROVIDER_GUID;
    filter.layerKey = *entry->LayerKey;
    filter.subLayerKey = TODAY_WFP_SUBLAYER_GUID;
    filter.weight.type = FWP_EMPTY;
    actionType = entry->Kind == TodayWfpCalloutKindConnectRedirect
        ? FWP_ACTION_CALLOUT_UNKNOWN
        : FWP_ACTION_CALLOUT_INSPECTION;
    filter.action.type = actionType;
    filter.action.calloutKey = *entry->CalloutKey;

    NTSTATUS status = FwpmFilterAdd0(engineHandle, &filter, NULL, &entry->FilterId);
    if (status == STATUS_FWP_ALREADY_EXISTS) {
        status = STATUS_SUCCESS;
    }

    return status;
}

static VOID TodayWfpLogClassifyEvent(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    const FWPS_FILTER1* filter) {
    UINT16 layerId;
    UINT16 remotePort;
    UINT32 decisionCode;
    UINT32 ruleTag;
    UINT32 priority;
    const FWP_BYTE_BLOB* appId = NULL;
    PCWSTR appPath = L"<unknown>";
    UINT64 filterId = 0;
    UINT64 filterContext = 0;

    layerId = inFixedValues->layerId;
    if (filter != NULL) {
        filterId = filter->filterId;
        filterContext = filter->context;
    }

    if (layerId == FWPS_LAYER_ALE_AUTH_CONNECT_V4) {
        remotePort = RtlUshortByteSwap(
            inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_PORT].value.uint16);
        appId = inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_ALE_APP_ID].value.byteBlob;
    } else if (layerId == FWPS_LAYER_ALE_AUTH_CONNECT_V6) {
        remotePort = RtlUshortByteSwap(
            inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_PORT].value.uint16);
        appId = inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_ALE_APP_ID].value.byteBlob;
    } else if (layerId == FWPS_LAYER_ALE_CONNECT_REDIRECT_V4) {
        remotePort = RtlUshortByteSwap(
            inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_REMOTE_PORT].value.uint16);
        appId = inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_ALE_APP_ID].value.byteBlob;
    } else if (layerId == FWPS_LAYER_ALE_CONNECT_REDIRECT_V6) {
        remotePort = RtlUshortByteSwap(
            inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_REMOTE_PORT].value.uint16);
        appId = inFixedValues->incomingValue[FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_ALE_APP_ID].value.byteBlob;
    } else if (layerId == FWPS_LAYER_ALE_FLOW_ESTABLISHED_V4) {
        remotePort = RtlUshortByteSwap(
            inFixedValues->incomingValue[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_REMOTE_PORT].value.uint16);
        appId = inFixedValues->incomingValue[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_ALE_APP_ID].value.byteBlob;
    } else if (layerId == FWPS_LAYER_ALE_FLOW_ESTABLISHED_V6) {
        remotePort = RtlUshortByteSwap(
            inFixedValues->incomingValue[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_REMOTE_PORT].value.uint16);
        appId = inFixedValues->incomingValue[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_ALE_APP_ID].value.byteBlob;
    } else {
        remotePort = 0;
    }

    if (appId != NULL && appId->data != NULL && appId->size >= sizeof(WCHAR)) {
        appPath = (PCWSTR)appId->data;
    }

    if (!TodayWfpLookupPolicyFilter(filterId, &decisionCode, &ruleTag, &priority)) {
        decisionCode = TodayWfpDecodeContextAction(filterContext);
        ruleTag = TodayWfpDecodeContextRuleTag(filterContext);
        priority = TodayWfpDecodeContextPriority(filterContext);
    }

    KdPrintEx((
        DPFLTR_IHVNETWORK_ID,
        DPFLTR_TRACE_LEVEL,
        "todaywfp: classify layer=%u filterId=%I64u context=0x%I64X decision=%u tag=0x%08X priority=%u pid=%lu port=%u app=%ws\n",
        layerId,
        filterId,
        filterContext,
        decisionCode,
        ruleTag,
        priority,
        (ULONG)(inMetaValues != NULL ? inMetaValues->processId : 0),
        remotePort,
        appPath));
}

static VOID TodayWfpAppendLogLine(_In_z_ PCSTR line) {
    UNICODE_STRING logPath;
    OBJECT_ATTRIBUTES objectAttributes;
    IO_STATUS_BLOCK ioStatusBlock;
    HANDLE logHandle;
    NTSTATUS status;
    size_t length;

    if (!NT_SUCCESS(RtlStringCchLengthA(line, 512, &length))) {
        return;
    }

    RtlInitUnicodeString(&logPath, TODAY_WFP_LOG_PATH);
    InitializeObjectAttributes(
        &objectAttributes,
        &logPath,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        NULL,
        NULL);

    status = ZwCreateFile(
        &logHandle,
        FILE_APPEND_DATA | SYNCHRONIZE,
        &objectAttributes,
        &ioStatusBlock,
        NULL,
        FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ,
        FILE_OPEN_IF,
        FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE,
        NULL,
        0);
    if (!NT_SUCCESS(status)) {
        return;
    }

    (VOID)ZwWriteFile(
        logHandle,
        NULL,
        NULL,
        NULL,
        &ioStatusBlock,
        (PVOID)line,
        (ULONG)length,
        NULL,
        NULL);

    ZwClose(logHandle);
}

static VOID TodayWfpLogStatus(_In_z_ PCSTR step, _In_ NTSTATUS status) {
    CHAR buffer[192];

    if (NT_SUCCESS(RtlStringCchPrintfA(buffer, RTL_NUMBER_OF(buffer), "todaywfp: %s status=0x%08X\r\n", step, status))) {
        TodayWfpAppendLogLine(buffer);
    }
}

static VOID TodayWfpLogText(_In_z_ PCSTR text) {
    CHAR buffer[192];

    if (NT_SUCCESS(RtlStringCchPrintfA(buffer, RTL_NUMBER_OF(buffer), "todaywfp: %s\r\n", text))) {
        TodayWfpAppendLogLine(buffer);
    }
}

static VOID TodayWfpFillDriverStatus(_Out_ TODAY_WFP_DRIVER_STATUS* status) {
    UINT32 index;
    UINT32 runtimeCalloutsRegistered = 0;
    UINT32 managedCalloutsInstalled = 0;
    UINT32 filtersInstalled = 0;
    UINT32 activeUdpFlows = 0;
    UINT32 queuedUdpDatagrams = 0;

    RtlZeroMemory(status, sizeof(*status));

    ExAcquireFastMutex(&gTodayWfpState.Lock);

    for (index = 0; index < RTL_NUMBER_OF(gTodayWfpCallouts); index++) {
        if (gTodayWfpCallouts[index].RuntimeCalloutId != 0) {
            runtimeCalloutsRegistered++;
        }
        if (gTodayWfpCallouts[index].EngineCalloutId != 0) {
            managedCalloutsInstalled++;
        }
        if (gTodayWfpCallouts[index].FilterId != 0) {
            filtersInstalled++;
        }
    }

    for (index = 0; index < TODAY_WFP_UDP_FLOW_CAPACITY; index++) {
        if (gTodayWfpUdpFlows[index].InUse) {
            activeUdpFlows++;
        }
    }

    for (index = 0; index < TODAY_WFP_UDP_PACKET_QUEUE_CAPACITY; index++) {
        if (gTodayWfpUdpPacketQueue[index].InUse) {
            queuedUdpDatagrams++;
        }
    }

    status->Version = TODAY_WFP_STATUS_VERSION;
    status->Size = sizeof(*status);
    status->BfeState = (UINT32)gTodayWfpState.BfeState;
    status->RuntimeCalloutCount = RTL_NUMBER_OF(gTodayWfpCallouts);
    status->RuntimeCalloutsRegistered = runtimeCalloutsRegistered;
    status->ManagedCalloutsInstalled = managedCalloutsInstalled;
    status->FiltersInstalled = filtersInstalled;
    status->EngineOpen = gTodayWfpState.EngineHandle != NULL ? 1 : 0;
    status->ProviderAdded = gTodayWfpState.ProviderAdded ? 1 : 0;
    status->SubLayerAdded = gTodayWfpState.SubLayerAdded ? 1 : 0;
    status->LastLayerId = TodayWfpReadUInt32(&gTodayWfpState.LastLayerId);
    status->LastProcessId = TodayWfpReadUInt32(&gTodayWfpState.LastProcessId);
    status->LastRemotePort = TodayWfpReadUInt32(&gTodayWfpState.LastRemotePort);
    status->LastDecision = TodayWfpReadUInt32(&gTodayWfpState.LastDecision);
    status->LastRuleTag = TodayWfpReadUInt32(&gTodayWfpState.LastRuleTag);
    status->LastPriority = TodayWfpReadUInt32(&gTodayWfpState.LastPriority);
    status->ClassifyCount = TodayWfpReadUInt64(&gTodayWfpState.ClassifyCount);
    status->VpnInspectClassifyCount = TodayWfpReadUInt64(&gTodayWfpState.VpnInspectClassifyCount);
    status->LastFilterId = TodayWfpReadUInt64(&gTodayWfpState.LastFilterId);
    status->LastFilterContext = TodayWfpReadUInt64(&gTodayWfpState.LastFilterContext);
    status->RedirectTargetConfigured = gTodayWfpState.RedirectTargetConfigured;
    status->RedirectAddressFamily = gTodayWfpState.RedirectAddressFamily;
    status->RedirectUpstreamMode = gTodayWfpState.RedirectUpstreamMode;
    status->RedirectTargetProcessId = gTodayWfpState.RedirectTargetProcessId;
    status->RedirectTargetPort = gTodayWfpState.RedirectTargetPort;
    status->RedirectClassifyCount = TodayWfpReadUInt64(&gTodayWfpState.RedirectClassifyCount);
    status->ActiveUdpFlows = activeUdpFlows;
    status->UdpFlowTrackCount = TodayWfpReadUInt64(&gTodayWfpState.UdpFlowTrackCount);
    status->UdpFlowLookupCount = TodayWfpReadUInt64(&gTodayWfpState.UdpFlowLookupCount);
    status->UdpFlowLookupHitCount = TodayWfpReadUInt64(&gTodayWfpState.UdpFlowLookupHitCount);
    status->UdpDatagramClassifyCount = TodayWfpReadUInt64(&gTodayWfpState.UdpDatagramClassifyCount);
    status->UdpDatagramMatchCount = TodayWfpReadUInt64(&gTodayWfpState.UdpDatagramMatchCount);
    status->QueuedUdpDatagrams = queuedUdpDatagrams;
    status->UdpDatagramDequeueCount = TodayWfpReadUInt64(&gTodayWfpState.UdpDatagramDequeueCount);
    status->UdpDatagramInjectRequestCount = TodayWfpReadUInt64(&gTodayWfpState.UdpDatagramInjectRequestCount);
    status->UdpDatagramInjectSuccessCount = TodayWfpReadUInt64(&gTodayWfpState.UdpDatagramInjectSuccessCount);

    ExReleaseFastMutex(&gTodayWfpState.Lock);
}

static NTSTATUS TodayWfpApplyRedirectTargetConfig(_In_ const TODAY_WFP_REDIRECT_TARGET_CONFIG* config) {
    HANDLE redirectHandle = NULL;
    HANDLE oldRedirectHandle = NULL;
    NTSTATUS status = STATUS_SUCCESS;
    BOOLEAN createRedirectHandle = FALSE;

    if (config == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    if (config->Version == 0 || config->Size < sizeof(TODAY_WFP_REDIRECT_TARGET_CONFIG)) {
        return STATUS_INVALID_PARAMETER;
    }

    if (config->Enabled != 0) {
        if (config->ProcessId == 0 || config->Port == 0) {
            return STATUS_INVALID_PARAMETER;
        }
        if (config->UpstreamMode != TODAY_WFP_REDIRECT_UPSTREAM_DIRECT &&
            config->UpstreamMode != TODAY_WFP_REDIRECT_UPSTREAM_SOCKS5) {
            return STATUS_INVALID_PARAMETER;
        }
        if (config->AddressFamily != TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV4 &&
            config->AddressFamily != TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV6) {
            return STATUS_INVALID_PARAMETER;
        }
    }

    ExAcquireFastMutex(&gTodayWfpState.Lock);
    if (config->Enabled != 0 && gTodayWfpState.RedirectHandle == NULL) {
        createRedirectHandle = TRUE;
    }
    ExReleaseFastMutex(&gTodayWfpState.Lock);

    if (createRedirectHandle) {
        status = FwpsRedirectHandleCreate0(&TODAY_WFP_PROVIDER_GUID, 0, &redirectHandle);
        if (!NT_SUCCESS(status)) {
            return status;
        }
    }

    ExAcquireFastMutex(&gTodayWfpState.Lock);
    if (config->Enabled == 0) {
        oldRedirectHandle = gTodayWfpState.RedirectHandle;
        gTodayWfpState.RedirectHandle = NULL;
        gTodayWfpState.RedirectTargetConfigured = 0;
        gTodayWfpState.RedirectAddressFamily = TODAY_WFP_REDIRECT_ADDRESS_FAMILY_NONE;
        gTodayWfpState.RedirectUpstreamMode = TODAY_WFP_REDIRECT_UPSTREAM_NONE;
        gTodayWfpState.RedirectTargetProcessId = 0;
        gTodayWfpState.RedirectTargetPort = 0;
        RtlZeroMemory(gTodayWfpState.RedirectAddress, sizeof(gTodayWfpState.RedirectAddress));
    } else {
        if (redirectHandle != NULL && gTodayWfpState.RedirectHandle == NULL) {
            gTodayWfpState.RedirectHandle = redirectHandle;
            redirectHandle = NULL;
        }
        gTodayWfpState.RedirectTargetConfigured = 1;
        gTodayWfpState.RedirectAddressFamily = config->AddressFamily;
        gTodayWfpState.RedirectUpstreamMode = config->UpstreamMode;
        gTodayWfpState.RedirectTargetProcessId = config->ProcessId;
        gTodayWfpState.RedirectTargetPort = config->Port;
        RtlCopyMemory(
            gTodayWfpState.RedirectAddress,
            config->Address,
            sizeof(gTodayWfpState.RedirectAddress));
    }

    ExReleaseFastMutex(&gTodayWfpState.Lock);

    if (oldRedirectHandle != NULL) {
        FwpsRedirectHandleDestroy0(oldRedirectHandle);
    }
    if (redirectHandle != NULL) {
        FwpsRedirectHandleDestroy0(redirectHandle);
    }
    return STATUS_SUCCESS;
}

static NTSTATUS TodayWfpQueryUdpRedirectFlow(
    _In_ const TODAY_WFP_UDP_REDIRECT_FLOW_QUERY* query,
    _Out_ TODAY_WFP_UDP_REDIRECT_FLOW_RESULT* result) {
    if (query == NULL || result == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    if (query->Version == 0 || query->Size < sizeof(TODAY_WFP_UDP_REDIRECT_FLOW_QUERY)) {
        return STATUS_INVALID_PARAMETER;
    }

    RtlZeroMemory(result, sizeof(*result));
    result->Version = TODAY_WFP_STATUS_VERSION;
    result->Size = sizeof(*result);

    if (query->ClientPort == 0) {
        return STATUS_SUCCESS;
    }

    (VOID)TodayWfpLookupUdpRedirectFlow(
        query->AddressFamily,
        query->ClientAddress,
        query->ClientPort,
        NULL,
        0,
        result);
    return STATUS_SUCCESS;
}

static VOID TodayWfpCopyIpv4AddressBytes(_Out_writes_(4) UINT8* destination, _In_ UINT32 addressV4) {
    UINT32 networkOrderAddress;

    if (destination == NULL) {
        return;
    }

    networkOrderAddress = RtlUlongByteSwap(addressV4);
    RtlCopyMemory(destination, &networkOrderAddress, sizeof(networkOrderAddress));
}

static BOOLEAN TodayWfpShouldBypassUdpRemoteAddress(
    _In_ UINT8 addressFamily,
    _In_reads_(16) const UINT8* address) {
    if (address == NULL) {
        return TRUE;
    }

    if (addressFamily == TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV4) {
        const UINT8 first = address[0];
        const UINT8 second = address[1];

        if (first == 0 || first == 10 || first == 127 || first == 255) {
            return TRUE;
        }
        if (first == 169 && second == 254) {
            return TRUE;
        }
        if (first == 172 && second >= 16 && second <= 31) {
            return TRUE;
        }
        if (first == 192 && second == 168) {
            return TRUE;
        }
        if (first >= 224 && first <= 239) {
            return TRUE;
        }
        return FALSE;
    }

    if (addressFamily == TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV6) {
        UINT32 index;
        BOOLEAN allZero = TRUE;
        UCHAR loopback[16] = { 0 };

        for (index = 0; index < 16; index++) {
            if (address[index] != 0) {
                allZero = FALSE;
                break;
            }
        }
        if (allZero) {
            return TRUE;
        }
        if (address[0] == 0xFF) {
            return TRUE;
        }
        if ((address[0] & 0xFEu) == 0xFCu) {
            return TRUE;
        }
        if (address[0] == 0xFEu && (address[1] & 0xC0u) == 0x80u) {
            return TRUE;
        }
        loopback[15] = 1;
        if (RtlCompareMemory(address, loopback, sizeof(loopback)) == sizeof(loopback)) {
            return TRUE;
        }
        return FALSE;
    }

    return TRUE;
}

static BOOLEAN TodayWfpShouldBypassUdpLocalAddress(
    _In_ UINT8 addressFamily,
    _In_reads_(16) const UINT8* address) {
    if (address == NULL) {
        return TRUE;
    }

    if (addressFamily == TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV4) {
        const UINT8 first = address[0];

        if (first == 0 || first == 127 || first == 255) {
            return TRUE;
        }
        if (first >= 224 && first <= 239) {
            return TRUE;
        }
        return FALSE;
    }

    if (addressFamily == TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV6) {
        UINT32 index;
        BOOLEAN allZero = TRUE;
        UCHAR loopback[16] = { 0 };

        for (index = 0; index < 16; index++) {
            if (address[index] != 0) {
                allZero = FALSE;
                break;
            }
        }
        if (allZero) {
            return TRUE;
        }
        if (address[0] == 0xFF) {
            return TRUE;
        }
        if ((address[0] & 0xFEu) == 0xFCu) {
            return TRUE;
        }
        if (address[0] == 0xFEu && (address[1] & 0xC0u) == 0x80u) {
            return TRUE;
        }
        loopback[15] = 1;
        if (RtlCompareMemory(address, loopback, sizeof(loopback)) == sizeof(loopback)) {
            return TRUE;
        }
        return FALSE;
    }

    return TRUE;
}

static VOID TodayWfpTrackUdpRedirectFlowByValues(
    _In_ UINT8 addressFamily,
    _In_reads_(16) const UINT8* clientAddress,
    _In_ UINT16 clientPort,
    _In_reads_(16) const UINT8* originalAddress,
    _In_ UINT16 originalPort,
    _In_ UINT8 upstreamMode,
    _In_ UINT32 ruleTag,
    _In_ UINT32 priority) {
    KIRQL oldIrql;
    UINT32 index;
    UINT32 freeIndex = TODAY_WFP_UDP_FLOW_CAPACITY;
    UINT32 replaceIndex = 0;
    UINT64 oldestGeneration = MAXULONGLONG;
    UINT64 generation;

    if (clientAddress == NULL || originalAddress == NULL) {
        return;
    }

    if ((addressFamily != TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV4 &&
         addressFamily != TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV6) ||
        clientPort == 0 ||
        originalPort == 0) {
        return;
    }
    if (TodayWfpShouldBypassUdpLocalAddress(addressFamily, clientAddress) ||
        TodayWfpShouldBypassUdpRemoteAddress(addressFamily, originalAddress)) {
        return;
    }

    generation = (UINT64)InterlockedIncrement64(&gTodayWfpUdpFlowGeneration);
    InterlockedIncrement64(&gTodayWfpState.UdpFlowTrackCount);
    KeAcquireSpinLock(&gTodayWfpUdpFlowLock, &oldIrql);
    for (index = 0; index < TODAY_WFP_UDP_FLOW_CAPACITY; index++) {
        if (gTodayWfpUdpFlows[index].InUse) {
            if (gTodayWfpUdpFlows[index].AddressFamily == addressFamily &&
                gTodayWfpUdpFlows[index].ClientPort == clientPort &&
                gTodayWfpUdpFlows[index].OriginalPort == originalPort &&
                RtlCompareMemory(
                    gTodayWfpUdpFlows[index].ClientAddress,
                    clientAddress,
                    sizeof(gTodayWfpUdpFlows[index].ClientAddress)) == sizeof(gTodayWfpUdpFlows[index].ClientAddress) &&
                RtlCompareMemory(
                    gTodayWfpUdpFlows[index].OriginalAddress,
                    originalAddress,
                    sizeof(gTodayWfpUdpFlows[index].ClientAddress)) == sizeof(gTodayWfpUdpFlows[index].ClientAddress)) {
                freeIndex = index;
                break;
            }
            if (gTodayWfpUdpFlows[index].Generation < oldestGeneration) {
                oldestGeneration = gTodayWfpUdpFlows[index].Generation;
                replaceIndex = index;
            }
        } else if (freeIndex == TODAY_WFP_UDP_FLOW_CAPACITY) {
            freeIndex = index;
        }
    }

    if (freeIndex == TODAY_WFP_UDP_FLOW_CAPACITY) {
        freeIndex = replaceIndex;
    }

    gTodayWfpUdpFlows[freeIndex].InUse = TRUE;
    gTodayWfpUdpFlows[freeIndex].AddressFamily = addressFamily;
    gTodayWfpUdpFlows[freeIndex].UpstreamMode = upstreamMode;
    gTodayWfpUdpFlows[freeIndex].ClientPort = clientPort;
    gTodayWfpUdpFlows[freeIndex].OriginalPort = originalPort;
    gTodayWfpUdpFlows[freeIndex].RuleTag = ruleTag;
    gTodayWfpUdpFlows[freeIndex].Priority = priority;
    gTodayWfpUdpFlows[freeIndex].Generation = generation;
    RtlCopyMemory(
        gTodayWfpUdpFlows[freeIndex].ClientAddress,
        clientAddress,
        sizeof(gTodayWfpUdpFlows[freeIndex].ClientAddress));
    RtlCopyMemory(
        gTodayWfpUdpFlows[freeIndex].OriginalAddress,
        originalAddress,
        sizeof(gTodayWfpUdpFlows[freeIndex].OriginalAddress));
    KeReleaseSpinLock(&gTodayWfpUdpFlowLock, oldIrql);
}

static BOOLEAN TodayWfpLookupUdpRedirectFlow(
    _In_ UINT8 addressFamily,
    _In_reads_(16) const UINT8* clientAddress,
    _In_ UINT16 clientPort,
    _In_reads_opt_(16) const UINT8* remoteAddress,
    _In_ UINT16 remotePort,
    _Out_opt_ TODAY_WFP_UDP_REDIRECT_FLOW_RESULT* result) {
    KIRQL oldIrql;
    UINT32 index;
    const TODAY_WFP_UDP_FLOW_META* wildcardRemoteFallback = NULL;
    const TODAY_WFP_UDP_FLOW_META* clientFallback = NULL;
    const TODAY_WFP_UDP_FLOW_META* wildcardFallback = NULL;
    const TODAY_WFP_UDP_FLOW_META* selected = NULL;
    BOOLEAN requireRemoteMatch;

    if (clientAddress == NULL || clientPort == 0) {
        return FALSE;
    }

    requireRemoteMatch = remoteAddress != NULL && remotePort != 0 ? TRUE : FALSE;
    InterlockedIncrement64(&gTodayWfpState.UdpFlowLookupCount);
    KeAcquireSpinLock(&gTodayWfpUdpFlowLock, &oldIrql);
    for (index = 0; index < TODAY_WFP_UDP_FLOW_CAPACITY; index++) {
        BOOLEAN clientMatches;
        BOOLEAN remoteMatches;
        BOOLEAN wildcardClient;

        if (!gTodayWfpUdpFlows[index].InUse ||
            gTodayWfpUdpFlows[index].AddressFamily != addressFamily ||
            gTodayWfpUdpFlows[index].ClientPort != clientPort) {
            continue;
        }

        wildcardClient = TodayWfpIsWildcardAddress(
            gTodayWfpUdpFlows[index].AddressFamily,
            gTodayWfpUdpFlows[index].ClientAddress);
        clientMatches = wildcardClient ||
            (RtlCompareMemory(
                 gTodayWfpUdpFlows[index].ClientAddress,
                 clientAddress,
                 sizeof(gTodayWfpUdpFlows[index].ClientAddress)) ==
             sizeof(gTodayWfpUdpFlows[index].ClientAddress));
        remoteMatches = !requireRemoteMatch ||
            (gTodayWfpUdpFlows[index].OriginalPort == remotePort &&
             RtlCompareMemory(
                 gTodayWfpUdpFlows[index].OriginalAddress,
                 remoteAddress,
                 sizeof(gTodayWfpUdpFlows[index].OriginalAddress)) ==
                 sizeof(gTodayWfpUdpFlows[index].OriginalAddress));

        if (clientMatches && remoteMatches) {
            selected = &gTodayWfpUdpFlows[index];
            break;
        }

        if (requireRemoteMatch && wildcardRemoteFallback == NULL && wildcardClient && remoteMatches) {
            wildcardRemoteFallback = &gTodayWfpUdpFlows[index];
        }

        if (!requireRemoteMatch) {
            if (clientFallback == NULL && clientMatches) {
                clientFallback = &gTodayWfpUdpFlows[index];
            }
            if (wildcardFallback == NULL && wildcardClient) {
                wildcardFallback = &gTodayWfpUdpFlows[index];
            }
        }
    }

    if (selected == NULL) {
        if (requireRemoteMatch) {
            selected = wildcardRemoteFallback;
        } else if (clientFallback != NULL) {
            selected = clientFallback;
        } else {
            selected = wildcardFallback;
        }
    }

    if (selected != NULL && result != NULL) {
        result->Found = 1;
        result->UpstreamMode = selected->UpstreamMode;
        result->AddressFamily = selected->AddressFamily;
        result->OriginalPort = selected->OriginalPort;
        result->RuleTag = selected->RuleTag;
        result->Priority = selected->Priority;
        RtlCopyMemory(result->OriginalAddress, selected->OriginalAddress, sizeof(result->OriginalAddress));
    }
    KeReleaseSpinLock(&gTodayWfpUdpFlowLock, oldIrql);

    if (selected != NULL) {
        InterlockedIncrement64(&gTodayWfpState.UdpFlowLookupHitCount);
    }

    return selected != NULL ? TRUE : FALSE;
}

static BOOLEAN TodayWfpIsWildcardAddress(
    _In_ UINT8 addressFamily,
    _In_reads_(16) const UINT8* address) {
    static const UINT8 zeroAddress[16] = { 0 };
    SIZE_T length;

    if (address == NULL) {
        return FALSE;
    }

    if (addressFamily == TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV4) {
        length = 4;
    } else if (addressFamily == TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV6) {
        length = 16;
    } else {
        return FALSE;
    }

    return RtlCompareMemory(address, zeroAddress, length) == length ? TRUE : FALSE;
}

static BOOLEAN TodayWfpEnqueueUdpDatagram(
    _In_ UINT8 addressFamily,
    _In_reads_(16) const UINT8* localAddress,
    _In_ UINT16 localPort,
    _In_ UINT32 processId,
    _In_ UINT32 compartmentId,
    _In_ UINT32 interfaceIndex,
    _In_ UINT32 subInterfaceIndex,
    _In_ const TODAY_WFP_UDP_REDIRECT_FLOW_RESULT* flowResult,
    _In_reads_bytes_(payloadLength) const UINT8* payload,
    _In_ UINT32 payloadLength) {
    KIRQL oldIrql;
    UINT32 index;
    UINT32 freeIndex = TODAY_WFP_UDP_PACKET_QUEUE_CAPACITY;
    UINT32 replaceIndex = 0;
    UINT64 oldestPacketId = MAXULONGLONG;
    UINT64 packetId;

    if (localAddress == NULL || flowResult == NULL || payload == NULL || payloadLength == 0) {
        return FALSE;
    }

    if (payloadLength > TODAY_WFP_UDP_DATAGRAM_MAX_PAYLOAD) {
        payloadLength = TODAY_WFP_UDP_DATAGRAM_MAX_PAYLOAD;
    }

    packetId = (UINT64)InterlockedIncrement64(&gTodayWfpUdpPacketGeneration);
    KeAcquireSpinLock(&gTodayWfpUdpPacketQueueLock, &oldIrql);
    for (index = 0; index < TODAY_WFP_UDP_PACKET_QUEUE_CAPACITY; index++) {
        if (!gTodayWfpUdpPacketQueue[index].InUse) {
            freeIndex = index;
            break;
        }
        if (gTodayWfpUdpPacketQueue[index].PacketId < oldestPacketId) {
            oldestPacketId = gTodayWfpUdpPacketQueue[index].PacketId;
            replaceIndex = index;
        }
    }

    if (freeIndex == TODAY_WFP_UDP_PACKET_QUEUE_CAPACITY) {
        freeIndex = replaceIndex;
    }

    gTodayWfpUdpPacketQueue[freeIndex].InUse = TRUE;
    gTodayWfpUdpPacketQueue[freeIndex].AddressFamily = addressFamily;
    gTodayWfpUdpPacketQueue[freeIndex].Protocol = TODAY_WFP_IPPROTO_UDP;
    gTodayWfpUdpPacketQueue[freeIndex].UpstreamMode = flowResult->UpstreamMode;
    gTodayWfpUdpPacketQueue[freeIndex].PacketId = packetId;
    gTodayWfpUdpPacketQueue[freeIndex].ProcessId = processId;
    gTodayWfpUdpPacketQueue[freeIndex].RuleTag = flowResult->RuleTag;
    gTodayWfpUdpPacketQueue[freeIndex].Priority = flowResult->Priority;
    gTodayWfpUdpPacketQueue[freeIndex].CompartmentId = compartmentId;
    gTodayWfpUdpPacketQueue[freeIndex].InterfaceIndex = interfaceIndex;
    gTodayWfpUdpPacketQueue[freeIndex].SubInterfaceIndex = subInterfaceIndex;
    gTodayWfpUdpPacketQueue[freeIndex].LocalPort = localPort;
    gTodayWfpUdpPacketQueue[freeIndex].RemotePort = flowResult->OriginalPort;
    gTodayWfpUdpPacketQueue[freeIndex].PayloadLength = payloadLength;
    RtlCopyMemory(gTodayWfpUdpPacketQueue[freeIndex].LocalAddress, localAddress, sizeof(gTodayWfpUdpPacketQueue[freeIndex].LocalAddress));
    RtlCopyMemory(
        gTodayWfpUdpPacketQueue[freeIndex].RemoteAddress,
        flowResult->OriginalAddress,
        sizeof(gTodayWfpUdpPacketQueue[freeIndex].RemoteAddress));
    RtlCopyMemory(gTodayWfpUdpPacketQueue[freeIndex].Payload, payload, payloadLength);
    KeReleaseSpinLock(&gTodayWfpUdpPacketQueueLock, oldIrql);
    return TRUE;
}

static UINT16 TodayWfpReadBe16(_In_reads_(2) const UINT8* bytes) {
    return (UINT16)(((UINT16)bytes[0] << 8) | (UINT16)bytes[1]);
}

static NTSTATUS TodayWfpDequeueUdpDatagram(
    _Out_ TODAY_WFP_UDP_DATAGRAM_DEQUEUE_RESULT* result) {
    KIRQL oldIrql;
    UINT32 index;
    UINT32 selectedIndex = TODAY_WFP_UDP_PACKET_QUEUE_CAPACITY;
    UINT64 oldestPacketId = MAXULONGLONG;

    if (result == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    RtlZeroMemory(result, sizeof(*result));
    result->Version = TODAY_WFP_UDP_DATAGRAM_VERSION;
    result->Size = sizeof(*result);

    KeAcquireSpinLock(&gTodayWfpUdpPacketQueueLock, &oldIrql);
    for (index = 0; index < TODAY_WFP_UDP_PACKET_QUEUE_CAPACITY; index++) {
        if (!gTodayWfpUdpPacketQueue[index].InUse) {
            continue;
        }
        if (gTodayWfpUdpPacketQueue[index].PacketId < oldestPacketId) {
            oldestPacketId = gTodayWfpUdpPacketQueue[index].PacketId;
            selectedIndex = index;
        }
    }

    if (selectedIndex != TODAY_WFP_UDP_PACKET_QUEUE_CAPACITY) {
        const TODAY_WFP_UDP_PACKET_ENTRY* entry = &gTodayWfpUdpPacketQueue[selectedIndex];
        result->Found = 1;
        result->AddressFamily = entry->AddressFamily;
        result->Protocol = entry->Protocol;
        result->UpstreamMode = entry->UpstreamMode;
        result->PacketId = entry->PacketId;
        result->ProcessId = entry->ProcessId;
        result->RuleTag = entry->RuleTag;
        result->Priority = entry->Priority;
        result->CompartmentId = entry->CompartmentId;
        result->InterfaceIndex = entry->InterfaceIndex;
        result->SubInterfaceIndex = entry->SubInterfaceIndex;
        result->LocalPort = entry->LocalPort;
        result->RemotePort = entry->RemotePort;
        result->PayloadLength = entry->PayloadLength;
        RtlCopyMemory(result->LocalAddress, entry->LocalAddress, sizeof(result->LocalAddress));
        RtlCopyMemory(result->RemoteAddress, entry->RemoteAddress, sizeof(result->RemoteAddress));
        RtlCopyMemory(result->Payload, entry->Payload, entry->PayloadLength);
        gTodayWfpUdpPacketQueue[selectedIndex].InUse = FALSE;
    }
    KeReleaseSpinLock(&gTodayWfpUdpPacketQueueLock, oldIrql);

    if (result->Found != 0) {
        InterlockedIncrement64(&gTodayWfpState.UdpDatagramDequeueCount);
    }

    return STATUS_SUCCESS;
}

static NTSTATUS TodayWfpInjectUdpDatagram(
    _In_ const TODAY_WFP_UDP_DATAGRAM_INJECT_REQUEST* request) {
    NTSTATUS status;
    HANDLE injectionHandle;
    TODAY_WFP_UDP_INJECT_CONTEXT* injectContext;
    TODAY_WFP_UDP_HEADER* udpHeader;
    NET_BUFFER_LIST* netBufferList;
    PMDL mdl;
    UINT8* buffer;
    UINT32 transportLength;
    UINT32 totalLength;
    USHORT addressFamily;

    if (request == NULL ||
        request->Version != TODAY_WFP_UDP_DATAGRAM_VERSION ||
        request->Size < sizeof(*request) ||
        request->Protocol != TODAY_WFP_IPPROTO_UDP ||
        request->PayloadLength == 0 ||
        request->PayloadLength > TODAY_WFP_UDP_DATAGRAM_MAX_PAYLOAD) {
        return STATUS_INVALID_PARAMETER;
    }

    if (request->AddressFamily == TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV4) {
        injectionHandle = gTodayWfpState.UdpInjectionHandleV4;
        addressFamily = AF_INET;
    } else if (request->AddressFamily == TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV6) {
        injectionHandle = gTodayWfpState.UdpInjectionHandleV6;
        addressFamily = AF_INET6;
    } else {
        return STATUS_INVALID_ADDRESS_COMPONENT;
    }

    if (injectionHandle == NULL || gTodayWfpState.NetBufferListPool == NULL) {
        return STATUS_DEVICE_NOT_READY;
    }

    transportLength = TODAY_WFP_UDP_TRANSPORT_HEADER_SIZE + request->PayloadLength;
    totalLength = TODAY_WFP_UDP_IP_HEADROOM + transportLength;

    InterlockedIncrement64(&gTodayWfpState.UdpDatagramInjectRequestCount);

    buffer = (UINT8*)ExAllocatePoolWithTag(NonPagedPoolNx, totalLength, TODAY_WFP_UDP_INJECT_TAG);
    if (buffer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(buffer, totalLength);

    udpHeader = (TODAY_WFP_UDP_HEADER*)(buffer + TODAY_WFP_UDP_IP_HEADROOM);
    udpHeader->SourcePort = RtlUshortByteSwap(request->RemotePort);
    udpHeader->DestinationPort = RtlUshortByteSwap(request->LocalPort);
    udpHeader->Length = RtlUshortByteSwap((UINT16)transportLength);
    udpHeader->Checksum = 0;
    RtlCopyMemory(
        buffer + TODAY_WFP_UDP_IP_HEADROOM + TODAY_WFP_UDP_TRANSPORT_HEADER_SIZE,
        request->Payload,
        request->PayloadLength);

    mdl = IoAllocateMdl(buffer, totalLength, FALSE, FALSE, NULL);
    if (mdl == NULL) {
        ExFreePoolWithTag(buffer, TODAY_WFP_UDP_INJECT_TAG);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    MmBuildMdlForNonPagedPool(mdl);

    netBufferList = NULL;
    status = FwpsAllocateNetBufferAndNetBufferList0(
        gTodayWfpState.NetBufferListPool,
        0,
        0,
        mdl,
        TODAY_WFP_UDP_IP_HEADROOM,
        transportLength,
        &netBufferList);
    if (!NT_SUCCESS(status)) {
        IoFreeMdl(mdl);
        ExFreePoolWithTag(buffer, TODAY_WFP_UDP_INJECT_TAG);
        return status;
    }

    status = FwpsConstructIpHeaderForTransportPacket0(
        netBufferList,
        0,
        addressFamily,
        request->RemoteAddress,
        request->LocalAddress,
        IPPROTO_UDP,
        0,
        NULL,
        0,
        0,
        NULL,
        request->InterfaceIndex,
        request->SubInterfaceIndex);
    if (!NT_SUCCESS(status)) {
        FwpsFreeNetBufferList0(netBufferList);
        IoFreeMdl(mdl);
        ExFreePoolWithTag(buffer, TODAY_WFP_UDP_INJECT_TAG);
        return status;
    }

    injectContext = (TODAY_WFP_UDP_INJECT_CONTEXT*)ExAllocatePoolWithTag(
        NonPagedPoolNx,
        sizeof(*injectContext),
        TODAY_WFP_UDP_INJECT_TAG);
    if (injectContext == NULL) {
        FwpsFreeNetBufferList0(netBufferList);
        IoFreeMdl(mdl);
        ExFreePoolWithTag(buffer, TODAY_WFP_UDP_INJECT_TAG);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    injectContext->Mdl = mdl;
    injectContext->Buffer = buffer;

    status = FwpsInjectTransportReceiveAsync0(
        injectionHandle,
        NULL,
        NULL,
        0,
        (ADDRESS_FAMILY)addressFamily,
        request->CompartmentId,
        request->InterfaceIndex,
        request->SubInterfaceIndex,
        netBufferList,
        TodayWfpUdpInjectComplete,
        injectContext);
    if (!NT_SUCCESS(status)) {
        FwpsFreeNetBufferList0(netBufferList);
        IoFreeMdl(mdl);
        ExFreePoolWithTag(buffer, TODAY_WFP_UDP_INJECT_TAG);
        ExFreePoolWithTag(injectContext, TODAY_WFP_UDP_INJECT_TAG);
        return status;
    }

    InterlockedIncrement64(&gTodayWfpState.UdpDatagramInjectSuccessCount);
    return STATUS_SUCCESS;
}

static VOID NTAPI TodayWfpUdpInjectComplete(
    _Inout_ VOID* context,
    _Inout_ NET_BUFFER_LIST* netBufferList,
    _In_ BOOLEAN dispatchLevel) {
    TODAY_WFP_UDP_INJECT_CONTEXT* injectContext;

    UNREFERENCED_PARAMETER(dispatchLevel);

    injectContext = (TODAY_WFP_UDP_INJECT_CONTEXT*)context;
    if (netBufferList != NULL) {
        FwpsFreeNetBufferList0(netBufferList);
    }
    if (injectContext != NULL) {
        if (injectContext->Mdl != NULL) {
            IoFreeMdl(injectContext->Mdl);
        }
        if (injectContext->Buffer != NULL) {
            ExFreePoolWithTag(injectContext->Buffer, TODAY_WFP_UDP_INJECT_TAG);
        }
        ExFreePoolWithTag(injectContext, TODAY_WFP_UDP_INJECT_TAG);
    }
}

static VOID TodayWfpPopulateRedirectContext(
    _Inout_ TODAY_WFP_REDIRECT_CONTEXT_V1* context,
    _In_ const SOCKADDR_STORAGE* localAddress,
    _In_ const SOCKADDR_STORAGE* originalRemoteAddress,
    _In_ UINT8 upstreamMode,
    _In_ UINT32 processId,
    _In_ UINT32 ruleTag,
    _In_ UINT32 priority) {
    RtlZeroMemory(context, sizeof(*context));
    context->Magic = TODAY_WFP_REDIRECT_CONTEXT_MAGIC;
    context->Version = TODAY_WFP_REDIRECT_CONTEXT_VERSION;
    context->Size = (UINT16)sizeof(*context);
    context->UpstreamMode = upstreamMode;
    context->RuleTag = ruleTag;
    context->Priority = priority;
    context->ProcessId = processId;

    if (localAddress != NULL) {
        if (localAddress->ss_family == AF_INET) {
            const SOCKADDR_IN* localAddress4 = (const SOCKADDR_IN*)localAddress;
            context->LocalPortBe = localAddress4->sin_port;
        } else if (localAddress->ss_family == AF_INET6) {
            const SOCKADDR_IN6* localAddress6 = (const SOCKADDR_IN6*)localAddress;
            context->LocalPortBe = localAddress6->sin6_port;
        }
    }

    if (originalRemoteAddress->ss_family == AF_INET) {
        const SOCKADDR_IN* address4 = (const SOCKADDR_IN*)originalRemoteAddress;
        context->AddressFamily = TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV4;
        context->OriginalPortBe = address4->sin_port;
        RtlCopyMemory(context->OriginalAddress, &address4->sin_addr, sizeof(address4->sin_addr));
    } else if (originalRemoteAddress->ss_family == AF_INET6) {
        const SOCKADDR_IN6* address6 = (const SOCKADDR_IN6*)originalRemoteAddress;
        context->AddressFamily = TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV6;
        context->OriginalPortBe = address6->sin6_port;
        RtlCopyMemory(context->OriginalAddress, &address6->sin6_addr, sizeof(address6->sin6_addr));
    }
}

static NTSTATUS TodayWfpApplyConnectRedirectInline(
    _In_ const FWPS_INCOMING_VALUES0* inFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    _Inout_opt_ VOID* layerData,
    _In_opt_ const VOID* classifyContext,
    _In_ const FWPS_FILTER1* filter,
    _In_ UINT32 ruleTag,
    _In_ UINT32 priority,
    _Inout_ FWPS_CLASSIFY_OUT0* classifyOut) {
    NTSTATUS status;
    UINT64 classifyHandle;
    FWPS_CONNECT_REQUEST0* writableRequest;
    TODAY_WFP_REDIRECT_CONTEXT_V1* redirectContext;
    HANDLE redirectHandle;
    UINT8 addressFamily;
    UINT8 upstreamMode;
    UINT8 redirectAddress[16];
    UINT32 targetProcessId;
    UINT16 targetPort;
    UINT32 remotePort;
    FWPS_CONNECTION_REDIRECT_STATE redirectState;
    PVOID priorRedirectContext;

    UNREFERENCED_PARAMETER(inFixedValues);

    if (layerData == NULL || classifyContext == NULL || filter == NULL || classifyOut == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    redirectHandle = NULL;
    addressFamily = TODAY_WFP_REDIRECT_ADDRESS_FAMILY_NONE;
    upstreamMode = TODAY_WFP_REDIRECT_UPSTREAM_NONE;
    targetProcessId = 0;
    targetPort = 0;
    remotePort = 0;
    redirectState = FWPS_CONNECTION_NOT_REDIRECTED;
    priorRedirectContext = NULL;
    classifyHandle = 0;
    writableRequest = NULL;
    redirectContext = NULL;

    ExAcquireFastMutex(&gTodayWfpState.Lock);
    if (gTodayWfpState.RedirectTargetConfigured != 0) {
        redirectHandle = gTodayWfpState.RedirectHandle;
        addressFamily = gTodayWfpState.RedirectAddressFamily;
        upstreamMode = gTodayWfpState.RedirectUpstreamMode;
        targetProcessId = gTodayWfpState.RedirectTargetProcessId;
        targetPort = gTodayWfpState.RedirectTargetPort;
        RtlCopyMemory(redirectAddress, gTodayWfpState.RedirectAddress, sizeof(redirectAddress));
    }
    ExReleaseFastMutex(&gTodayWfpState.Lock);

    if (redirectHandle == NULL || targetProcessId == 0 || targetPort == 0) {
        return STATUS_SUCCESS;
    }

    if (inMetaValues != NULL &&
        FWPS_IS_METADATA_FIELD_PRESENT(inMetaValues, FWPS_METADATA_FIELD_REDIRECT_RECORD_HANDLE) &&
        inMetaValues->redirectRecords != NULL) {
        redirectState = FwpsQueryConnectionRedirectState0(
            inMetaValues->redirectRecords,
            redirectHandle,
            &priorRedirectContext);
        UNREFERENCED_PARAMETER(priorRedirectContext);
        if (redirectState == FWPS_CONNECTION_REDIRECTED_BY_SELF ||
            redirectState == FWPS_CONNECTION_PREVIOUSLY_REDIRECTED_BY_SELF) {
            return STATUS_SUCCESS;
        }
    }

    status = FwpsAcquireClassifyHandle0((VOID*)classifyContext, 0, &classifyHandle);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = FwpsAcquireWritableLayerDataPointer0(
        classifyHandle,
        filter->filterId,
        0,
        (PVOID*)&writableRequest,
        classifyOut);
    if (!NT_SUCCESS(status)) {
        FwpsReleaseClassifyHandle0(classifyHandle);
        return status;
    }

    if (writableRequest == NULL) {
        FwpsApplyModifiedLayerData0(classifyHandle, writableRequest, 0);
        FwpsReleaseClassifyHandle0(classifyHandle);
        return STATUS_INVALID_PARAMETER;
    }

    if (writableRequest->remoteAddressAndPort.ss_family == AF_INET) {
        const SOCKADDR_IN* originalAddress4 = (const SOCKADDR_IN*)&writableRequest->remoteAddressAndPort;
        remotePort = RtlUshortByteSwap(originalAddress4->sin_port);
    } else if (writableRequest->remoteAddressAndPort.ss_family == AF_INET6) {
        const SOCKADDR_IN6* originalAddress6 = (const SOCKADDR_IN6*)&writableRequest->remoteAddressAndPort;
        remotePort = RtlUshortByteSwap(originalAddress6->sin6_port);
    }

    redirectContext = ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(*redirectContext), TODAY_WFP_REDIRECT_CONTEXT_TAG);
    if (redirectContext == NULL) {
        FwpsApplyModifiedLayerData0(classifyHandle, writableRequest, 0);
        FwpsReleaseClassifyHandle0(classifyHandle);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    TodayWfpPopulateRedirectContext(
        redirectContext,
        &writableRequest->localAddressAndPort,
        &writableRequest->remoteAddressAndPort,
        upstreamMode,
        inMetaValues != NULL ? (UINT32)inMetaValues->processId : 0,
        ruleTag,
        priority);

    RtlZeroMemory(&writableRequest->remoteAddressAndPort, sizeof(writableRequest->remoteAddressAndPort));
    if (addressFamily == TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV4) {
        SOCKADDR_IN* targetAddress4 = (SOCKADDR_IN*)&writableRequest->remoteAddressAndPort;

        targetAddress4->sin_family = AF_INET;
        targetAddress4->sin_port = RtlUshortByteSwap(targetPort);
        RtlCopyMemory(&targetAddress4->sin_addr, redirectAddress, sizeof(targetAddress4->sin_addr));
    } else if (addressFamily == TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV6) {
        SOCKADDR_IN6* targetAddress6 = (SOCKADDR_IN6*)&writableRequest->remoteAddressAndPort;

        targetAddress6->sin6_family = AF_INET6;
        targetAddress6->sin6_port = RtlUshortByteSwap(targetPort);
        RtlCopyMemory(&targetAddress6->sin6_addr, redirectAddress, sizeof(targetAddress6->sin6_addr));
    } else {
        ExFreePoolWithTag(redirectContext, TODAY_WFP_REDIRECT_CONTEXT_TAG);
        FwpsApplyModifiedLayerData0(classifyHandle, writableRequest, 0);
        FwpsReleaseClassifyHandle0(classifyHandle);
        return STATUS_INVALID_ADDRESS_COMPONENT;
    }

    writableRequest->localRedirectTargetPID = targetProcessId;
    writableRequest->localRedirectHandle = redirectHandle;
    writableRequest->localRedirectContext = redirectContext;
    writableRequest->localRedirectContextSize = sizeof(*redirectContext);

    FwpsApplyModifiedLayerData0(classifyHandle, writableRequest, 0);
    FwpsReleaseClassifyHandle0(classifyHandle);

    redirectContext = NULL;
    InterlockedIncrement64(&gTodayWfpState.RedirectClassifyCount);
    InterlockedExchange(&gTodayWfpState.LastRemotePort, (LONG)remotePort);
    if ((classifyOut->rights & FWPS_RIGHT_ACTION_WRITE) != 0) {
        classifyOut->actionType = FWP_ACTION_PERMIT;
        classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
    }
    return STATUS_SUCCESS;
}

static UINT32 TodayWfpDecodeContextAction(_In_ UINT64 filterContext) {
    return (UINT32)(filterContext & 0xFFui64);
}

static UINT32 TodayWfpDecodeContextPriority(_In_ UINT64 filterContext) {
    return (UINT32)((filterContext >> 8) & 0x00FFFFFFui64);
}

static UINT32 TodayWfpDecodeContextRuleTag(_In_ UINT64 filterContext) {
    return (UINT32)((filterContext >> 32) & 0xFFFFFFFFui64);
}

static BOOLEAN TodayWfpDecodePolicyFilterKey(
    _In_ const GUID* filterKey,
    _Out_ UINT32* decision,
    _Out_ UINT32* ruleTag,
    _Out_ UINT32* priority) {
    if (filterKey == NULL || decision == NULL || ruleTag == NULL || priority == NULL) {
        return FALSE;
    }

    if (filterKey->Data4[4] != 'T' ||
        filterKey->Data4[5] != 'W' ||
        filterKey->Data4[6] != 'F' ||
        filterKey->Data4[7] != 'P') {
        return FALSE;
    }

    *decision = (UINT32)((filterKey->Data3 >> 8) & 0x000F);
    *ruleTag = filterKey->Data1;
    *priority = (UINT32)filterKey->Data2 | (((UINT32)filterKey->Data3 & 0x00FFu) << 16);
    return TRUE;
}

static VOID TodayWfpTrackPolicyFilter(
    _In_ UINT64 filterId,
    _In_ UINT32 decision,
    _In_ UINT32 ruleTag,
    _In_ UINT32 priority) {
    KIRQL oldIrql;
    UINT32 index;
    UINT32 freeIndex = TODAY_WFP_POLICY_FILTER_CAPACITY;

    KeAcquireSpinLock(&gTodayWfpPolicyFilterLock, &oldIrql);
    for (index = 0; index < TODAY_WFP_POLICY_FILTER_CAPACITY; index++) {
        if (gTodayWfpPolicyFilters[index].InUse &&
            gTodayWfpPolicyFilters[index].FilterId == filterId) {
            gTodayWfpPolicyFilters[index].Decision = decision;
            gTodayWfpPolicyFilters[index].RuleTag = ruleTag;
            gTodayWfpPolicyFilters[index].Priority = priority;
            KeReleaseSpinLock(&gTodayWfpPolicyFilterLock, oldIrql);
            return;
        }
        if (!gTodayWfpPolicyFilters[index].InUse && freeIndex == TODAY_WFP_POLICY_FILTER_CAPACITY) {
            freeIndex = index;
        }
    }

    if (freeIndex < TODAY_WFP_POLICY_FILTER_CAPACITY) {
        gTodayWfpPolicyFilters[freeIndex].InUse = TRUE;
        gTodayWfpPolicyFilters[freeIndex].FilterId = filterId;
        gTodayWfpPolicyFilters[freeIndex].Decision = decision;
        gTodayWfpPolicyFilters[freeIndex].RuleTag = ruleTag;
        gTodayWfpPolicyFilters[freeIndex].Priority = priority;
    }
    KeReleaseSpinLock(&gTodayWfpPolicyFilterLock, oldIrql);
}

static VOID TodayWfpForgetPolicyFilter(_In_ UINT64 filterId) {
    KIRQL oldIrql;
    UINT32 index;

    KeAcquireSpinLock(&gTodayWfpPolicyFilterLock, &oldIrql);
    for (index = 0; index < TODAY_WFP_POLICY_FILTER_CAPACITY; index++) {
        if (gTodayWfpPolicyFilters[index].InUse &&
            gTodayWfpPolicyFilters[index].FilterId == filterId) {
            RtlZeroMemory(&gTodayWfpPolicyFilters[index], sizeof(gTodayWfpPolicyFilters[index]));
            break;
        }
    }
    KeReleaseSpinLock(&gTodayWfpPolicyFilterLock, oldIrql);
}

static BOOLEAN TodayWfpLookupPolicyFilter(
    _In_ UINT64 filterId,
    _Out_ UINT32* decision,
    _Out_ UINT32* ruleTag,
    _Out_ UINT32* priority) {
    KIRQL oldIrql;
    UINT32 index;
    BOOLEAN found = FALSE;

    if (decision == NULL || ruleTag == NULL || priority == NULL) {
        return FALSE;
    }

    KeAcquireSpinLock(&gTodayWfpPolicyFilterLock, &oldIrql);
    for (index = 0; index < TODAY_WFP_POLICY_FILTER_CAPACITY; index++) {
        if (gTodayWfpPolicyFilters[index].InUse &&
            gTodayWfpPolicyFilters[index].FilterId == filterId) {
            *decision = gTodayWfpPolicyFilters[index].Decision;
            *ruleTag = gTodayWfpPolicyFilters[index].RuleTag;
            *priority = gTodayWfpPolicyFilters[index].Priority;
            found = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&gTodayWfpPolicyFilterLock, oldIrql);

    return found;
}

static UINT32 TodayWfpCopyNetBufferBytes(
    _In_ NET_BUFFER* netBuffer,
    _In_ UINT32 startOffset,
    _Out_writes_bytes_(capacity) UINT8* buffer,
    _In_ UINT32 capacity) {
    PMDL mdl;
    ULONG mdlOffset;
    UINT32 remaining;
    UINT32 copied = 0;

    if (netBuffer == NULL || buffer == NULL || capacity == 0) {
        return 0;
    }

    mdl = NET_BUFFER_CURRENT_MDL(netBuffer);
    mdlOffset = NET_BUFFER_CURRENT_MDL_OFFSET(netBuffer) + startOffset;
    remaining = NET_BUFFER_DATA_LENGTH(netBuffer);
    if (remaining <= startOffset) {
        return 0;
    }
    remaining -= startOffset;
    if (remaining > capacity) {
        remaining = capacity;
    }

    while (mdl != NULL && copied < remaining) {
        PUCHAR mdlBytes = (PUCHAR)MmGetSystemAddressForMdlSafe(mdl, NormalPagePriority | MdlMappingNoExecute);
        ULONG mdlByteCount;
        ULONG available;
        UINT32 chunkSize;

        if (mdlBytes == NULL) {
            break;
        }

        mdlByteCount = MmGetMdlByteCount(mdl);
        if (mdlOffset >= mdlByteCount) {
            mdlOffset -= mdlByteCount;
            mdl = NDIS_MDL_LINKAGE(mdl);
            continue;
        }

        available = mdlByteCount - mdlOffset;
        chunkSize = remaining - copied;
        if (chunkSize > available) {
            chunkSize = (UINT32)available;
        }

        RtlCopyMemory(buffer + copied, mdlBytes + mdlOffset, chunkSize);
        copied += chunkSize;
        mdlOffset = 0;
        mdl = NDIS_MDL_LINKAGE(mdl);
    }

    return copied;
}

static UINT64 TodayWfpReadUInt64(_In_ volatile LONG64* value) {
    return (UINT64)InterlockedCompareExchange64(value, 0, 0);
}

static UINT32 TodayWfpReadUInt32(_In_ volatile LONG* value) {
    return (UINT32)InterlockedCompareExchange(value, 0, 0);
}

static PCWSTR TodayWfpGetBfeStateName(_In_ FWPM_SERVICE_STATE state) {
    switch (state) {
    case FWPM_SERVICE_STOPPED:
        return L"stopped";
    case FWPM_SERVICE_START_PENDING:
        return L"start_pending";
    case FWPM_SERVICE_STOP_PENDING:
        return L"stop_pending";
    case FWPM_SERVICE_RUNNING:
        return L"running";
    default:
        return L"unknown";
    }
}
