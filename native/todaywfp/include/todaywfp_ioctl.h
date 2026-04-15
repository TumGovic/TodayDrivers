#pragma once

#include <ntddk.h>

#define TODAY_WFP_DOS_DEVICE_NAME L"\\DosDevices\\TodayWfpControl"
#define TODAY_WFP_WIN32_DEVICE_NAME L"\\\\.\\TodayWfpControl"

#define TODAY_WFP_DEVICE_TYPE 0x8012

#define TODAY_WFP_IOCTL_GET_STATUS \
    CTL_CODE(TODAY_WFP_DEVICE_TYPE, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define TODAY_WFP_IOCTL_SET_REDIRECT_TARGET \
    CTL_CODE(TODAY_WFP_DEVICE_TYPE, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define TODAY_WFP_IOCTL_QUERY_UDP_REDIRECT_FLOW \
    CTL_CODE(TODAY_WFP_DEVICE_TYPE, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define TODAY_WFP_IOCTL_DEQUEUE_UDP_DATAGRAM \
    CTL_CODE(TODAY_WFP_DEVICE_TYPE, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define TODAY_WFP_IOCTL_INJECT_UDP_DATAGRAM \
    CTL_CODE(TODAY_WFP_DEVICE_TYPE, 0x805, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define TODAY_WFP_STATUS_VERSION 7u
#define TODAY_WFP_UDP_DATAGRAM_VERSION 1u
#define TODAY_WFP_UDP_DATAGRAM_MAX_PAYLOAD 2048u

#define TODAY_WFP_CONTEXT_ACTION_UNKNOWN 0u
#define TODAY_WFP_CONTEXT_ACTION_VPN_INSPECT 1u
#define TODAY_WFP_CONTEXT_ACTION_BLOCK 2u

#define TODAY_WFP_REDIRECT_UPSTREAM_NONE 0u
#define TODAY_WFP_REDIRECT_UPSTREAM_DIRECT 1u
#define TODAY_WFP_REDIRECT_UPSTREAM_SOCKS5 2u

#define TODAY_WFP_REDIRECT_ADDRESS_FAMILY_NONE 0u
#define TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV4 4u
#define TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV6 6u

typedef struct _TODAY_WFP_REDIRECT_TARGET_CONFIG {
    UINT32 Version;
    UINT32 Size;
    UINT8 Enabled;
    UINT8 UpstreamMode;
    UINT8 AddressFamily;
    UINT8 ReservedFlags;
    UINT32 ProcessId;
    UINT16 Port;
    UINT16 Reserved0;
    UINT8 Address[16];
} TODAY_WFP_REDIRECT_TARGET_CONFIG;

typedef struct _TODAY_WFP_UDP_REDIRECT_FLOW_QUERY {
    UINT32 Version;
    UINT32 Size;
    UINT8 AddressFamily;
    UINT8 ReservedFlags[3];
    UINT16 ClientPort;
    UINT16 Reserved0;
    UINT8 ClientAddress[16];
} TODAY_WFP_UDP_REDIRECT_FLOW_QUERY;

typedef struct _TODAY_WFP_UDP_REDIRECT_FLOW_RESULT {
    UINT32 Version;
    UINT32 Size;
    UINT8 Found;
    UINT8 UpstreamMode;
    UINT8 AddressFamily;
    UINT8 ReservedFlags;
    UINT16 OriginalPort;
    UINT16 Reserved0;
    UINT32 RuleTag;
    UINT32 Priority;
    UINT8 OriginalAddress[16];
} TODAY_WFP_UDP_REDIRECT_FLOW_RESULT;

typedef struct _TODAY_WFP_UDP_DATAGRAM_DEQUEUE_RESULT {
    UINT32 Version;
    UINT32 Size;
    UINT8 Found;
    UINT8 AddressFamily;
    UINT8 Protocol;
    UINT8 UpstreamMode;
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
} TODAY_WFP_UDP_DATAGRAM_DEQUEUE_RESULT;

typedef struct _TODAY_WFP_UDP_DATAGRAM_INJECT_REQUEST {
    UINT32 Version;
    UINT32 Size;
    UINT8 AddressFamily;
    UINT8 Protocol;
    UINT8 ReservedFlags[2];
    UINT32 CompartmentId;
    UINT32 InterfaceIndex;
    UINT32 SubInterfaceIndex;
    UINT16 LocalPort;
    UINT16 RemotePort;
    UINT32 PayloadLength;
    UINT8 LocalAddress[16];
    UINT8 RemoteAddress[16];
    UINT8 Payload[TODAY_WFP_UDP_DATAGRAM_MAX_PAYLOAD];
} TODAY_WFP_UDP_DATAGRAM_INJECT_REQUEST;

typedef struct _TODAY_WFP_DRIVER_STATUS {
    UINT32 Version;
    UINT32 Size;
    UINT32 BfeState;
    UINT32 RuntimeCalloutCount;
    UINT32 RuntimeCalloutsRegistered;
    UINT32 ManagedCalloutsInstalled;
    UINT32 FiltersInstalled;
    UINT32 Reserved;
    UINT8 EngineOpen;
    UINT8 ProviderAdded;
    UINT8 SubLayerAdded;
    UINT8 ReservedFlags;
    UINT32 LastLayerId;
    UINT32 LastProcessId;
    UINT32 LastRemotePort;
    UINT32 LastDecision;
    UINT32 LastRuleTag;
    UINT32 LastPriority;
    UINT64 ClassifyCount;
    UINT64 VpnInspectClassifyCount;
    UINT64 LastFilterId;
    UINT64 LastFilterContext;
    UINT8 RedirectTargetConfigured;
    UINT8 RedirectAddressFamily;
    UINT8 RedirectUpstreamMode;
    UINT8 ReservedStatusFlags;
    UINT32 RedirectTargetProcessId;
    UINT16 RedirectTargetPort;
    UINT16 ReservedStatus0;
    UINT64 RedirectClassifyCount;
    UINT32 ActiveUdpFlows;
    UINT32 ReservedStatus1;
    UINT64 UdpFlowTrackCount;
    UINT64 UdpFlowLookupCount;
    UINT64 UdpFlowLookupHitCount;
    UINT64 UdpDatagramClassifyCount;
    UINT64 UdpDatagramMatchCount;
    UINT32 QueuedUdpDatagrams;
    UINT32 ReservedStatus2;
    UINT64 UdpDatagramDequeueCount;
    UINT64 UdpDatagramInjectRequestCount;
    UINT64 UdpDatagramInjectSuccessCount;
} TODAY_WFP_DRIVER_STATUS;
