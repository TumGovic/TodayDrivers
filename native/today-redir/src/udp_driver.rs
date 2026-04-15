use std::mem::{size_of, MaybeUninit};
use std::net::SocketAddr;

use crate::protocol::UpstreamMode;
use crate::transport::AddressSpec;

pub const DRIVER_CONTROL_DEVICE_PATH: &str = r"\\.\TodayWfpControl";

const TODAY_WFP_DEVICE_TYPE: u32 = 0x8012;
const TODAY_WFP_IOCTL_QUERY_UDP_REDIRECT_FLOW: u32 =
    (TODAY_WFP_DEVICE_TYPE << 16) | (0 << 14) | (0x803 << 2) | 0;
#[allow(dead_code)]
const TODAY_WFP_IOCTL_DEQUEUE_UDP_DATAGRAM: u32 =
    (TODAY_WFP_DEVICE_TYPE << 16) | (0 << 14) | (0x804 << 2) | 0;
const TODAY_WFP_IOCTL_INJECT_UDP_DATAGRAM: u32 =
    (TODAY_WFP_DEVICE_TYPE << 16) | (0 << 14) | (0x805 << 2) | 0;
const TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV4: u8 = 4;
const TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV6: u8 = 6;
const UDP_REDIRECT_QUERY_VERSION: u32 = 1;
#[allow(dead_code)]
const UDP_DATAGRAM_VERSION: u32 = 1;
#[allow(dead_code)]
const UDP_DATAGRAM_MAX_PAYLOAD: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpRedirectFlow {
    pub destination: AddressSpec,
    pub upstream: UpstreamMode,
    pub rule_tag: u32,
    pub priority: u32,
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedUdpDatagram {
    pub packet_id: u64,
    pub process_id: u32,
    pub upstream: UpstreamMode,
    pub rule_tag: u32,
    pub priority: u32,
    pub compartment_id: u32,
    pub interface_index: u32,
    pub sub_interface_index: u32,
    pub local_addr: SocketAddr,
    pub remote_addr: SocketAddr,
    pub payload: Vec<u8>,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct TodayWfpUdpRedirectFlowQueryRaw {
    version: u32,
    size: u32,
    address_family: u8,
    reserved_flags: [u8; 3],
    client_port: u16,
    reserved0: u16,
    client_address: [u8; 16],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct TodayWfpUdpRedirectFlowResultRaw {
    version: u32,
    size: u32,
    found: u8,
    upstream_mode: u8,
    address_family: u8,
    reserved_flags: u8,
    original_port: u16,
    reserved0: u16,
    rule_tag: u32,
    priority: u32,
    original_address: [u8; 16],
}

#[allow(dead_code)]
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct TodayWfpUdpDatagramDequeueResultRaw {
    version: u32,
    size: u32,
    found: u8,
    address_family: u8,
    protocol: u8,
    upstream_mode: u8,
    packet_id: u64,
    process_id: u32,
    rule_tag: u32,
    priority: u32,
    compartment_id: u32,
    interface_index: u32,
    sub_interface_index: u32,
    local_port: u16,
    remote_port: u16,
    payload_length: u32,
    local_address: [u8; 16],
    remote_address: [u8; 16],
    payload: [u8; UDP_DATAGRAM_MAX_PAYLOAD],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct TodayWfpUdpDatagramInjectRequestRaw {
    version: u32,
    size: u32,
    address_family: u8,
    protocol: u8,
    reserved_flags: [u8; 2],
    compartment_id: u32,
    interface_index: u32,
    sub_interface_index: u32,
    local_port: u16,
    remote_port: u16,
    payload_length: u32,
    local_address: [u8; 16],
    remote_address: [u8; 16],
    payload: [u8; UDP_DATAGRAM_MAX_PAYLOAD],
}

pub fn query_udp_redirect_flow(client_addr: SocketAddr) -> Result<Option<UdpRedirectFlow>, String> {
    let (address_family, client_address, client_port) = match client_addr {
        SocketAddr::V4(addr) => {
            let mut address = [0u8; 16];
            address[..4].copy_from_slice(&addr.ip().octets());
            (TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV4, address, addr.port())
        }
        SocketAddr::V6(addr) => {
            let address = addr.ip().octets();
            (TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV6, address, addr.port())
        }
    };

    let query = TodayWfpUdpRedirectFlowQueryRaw {
        version: UDP_REDIRECT_QUERY_VERSION,
        size: size_of::<TodayWfpUdpRedirectFlowQueryRaw>() as u32,
        address_family,
        reserved_flags: [0; 3],
        client_port,
        reserved0: 0,
        client_address,
    };
    let mut result = MaybeUninit::<TodayWfpUdpRedirectFlowResultRaw>::zeroed();
    let bytes_returned = send_driver_ioctl(
        TODAY_WFP_IOCTL_QUERY_UDP_REDIRECT_FLOW,
        (&query as *const TodayWfpUdpRedirectFlowQueryRaw)
            .cast_mut()
            .cast(),
        size_of::<TodayWfpUdpRedirectFlowQueryRaw>() as u32,
        result.as_mut_ptr() as *mut _,
        size_of::<TodayWfpUdpRedirectFlowResultRaw>() as u32,
    )?;

    if bytes_returned < size_of::<TodayWfpUdpRedirectFlowResultRaw>() as u32 {
        return Err(format!(
            "DeviceIoControl(TODAY_WFP_IOCTL_QUERY_UDP_REDIRECT_FLOW) returned {} bytes, expected at least {}",
            bytes_returned,
            size_of::<TodayWfpUdpRedirectFlowResultRaw>()
        ));
    }

    let result = unsafe { result.assume_init() };
    if result.found == 0 {
        return Ok(None);
    }

    let destination = match result.address_family {
        TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV4 => {
            let addr = std::net::SocketAddr::from((
                [
                    result.original_address[0],
                    result.original_address[1],
                    result.original_address[2],
                    result.original_address[3],
                ],
                result.original_port,
            ));
            AddressSpec::Ip(addr)
        }
        TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV6 => {
            let addr = SocketAddr::new(
                std::net::IpAddr::V6(std::net::Ipv6Addr::from(result.original_address)),
                result.original_port,
            );
            AddressSpec::Ip(addr)
        }
        family => return Err(format!("unsupported UDP redirect address family: {family}")),
    };

    let upstream = match result.upstream_mode {
        1 => UpstreamMode::Direct,
        2 => UpstreamMode::Socks5,
        value => return Err(format!("unsupported UDP redirect upstream mode: {value}")),
    };

    Ok(Some(UdpRedirectFlow {
        destination,
        upstream,
        rule_tag: result.rule_tag,
        priority: result.priority,
    }))
}

#[allow(dead_code)]
pub fn dequeue_udp_datagram() -> Result<Option<CapturedUdpDatagram>, String> {
    let mut result = MaybeUninit::<TodayWfpUdpDatagramDequeueResultRaw>::zeroed();
    let bytes_returned = send_driver_ioctl(
        TODAY_WFP_IOCTL_DEQUEUE_UDP_DATAGRAM,
        std::ptr::null_mut(),
        0,
        result.as_mut_ptr() as *mut _,
        size_of::<TodayWfpUdpDatagramDequeueResultRaw>() as u32,
    )?;

    if bytes_returned < size_of::<TodayWfpUdpDatagramDequeueResultRaw>() as u32 {
        return Err(format!(
            "DeviceIoControl(TODAY_WFP_IOCTL_DEQUEUE_UDP_DATAGRAM) returned {} bytes, expected at least {}",
            bytes_returned,
            size_of::<TodayWfpUdpDatagramDequeueResultRaw>()
        ));
    }

    let result = unsafe { result.assume_init() };
    if result.version != UDP_DATAGRAM_VERSION {
        return Err(format!(
            "unsupported UDP datagram version from driver: {}",
            result.version
        ));
    }
    if result.found == 0 {
        return Ok(None);
    }
    if result.protocol != 17 {
        return Err(format!(
            "unsupported UDP datagram protocol: {}",
            result.protocol
        ));
    }
    let payload_length = usize::try_from(result.payload_length).map_err(|_| {
        format!(
            "invalid UDP datagram payload length {}",
            result.payload_length
        )
    })?;
    if payload_length > UDP_DATAGRAM_MAX_PAYLOAD {
        return Err(format!(
            "UDP datagram payload length {} exceeds max {}",
            payload_length, UDP_DATAGRAM_MAX_PAYLOAD
        ));
    }

    let local_addr = decode_socket_addr(
        result.address_family,
        result.local_address,
        result.local_port,
    )?;
    let remote_addr = decode_socket_addr(
        result.address_family,
        result.remote_address,
        result.remote_port,
    )?;

    Ok(Some(CapturedUdpDatagram {
        packet_id: result.packet_id,
        process_id: result.process_id,
        upstream: match result.upstream_mode {
            1 => UpstreamMode::Direct,
            2 => UpstreamMode::Socks5,
            value => return Err(format!("unsupported UDP datagram upstream mode: {value}")),
        },
        rule_tag: result.rule_tag,
        priority: result.priority,
        compartment_id: result.compartment_id,
        interface_index: result.interface_index,
        sub_interface_index: result.sub_interface_index,
        local_addr,
        remote_addr,
        payload: result.payload[..payload_length].to_vec(),
    }))
}

pub fn inject_udp_datagram(
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
    compartment_id: u32,
    interface_index: u32,
    sub_interface_index: u32,
    payload: &[u8],
) -> Result<(), String> {
    if payload.is_empty() {
        return Err("cannot inject empty UDP payload".to_string());
    }
    if payload.len() > UDP_DATAGRAM_MAX_PAYLOAD {
        return Err(format!(
            "UDP payload length {} exceeds max {}",
            payload.len(),
            UDP_DATAGRAM_MAX_PAYLOAD
        ));
    }

    let (address_family, local_address, local_port, remote_address, remote_port) =
        match (local_addr, remote_addr) {
            (SocketAddr::V4(local_v4), SocketAddr::V4(remote_v4)) => {
                let mut local = [0u8; 16];
                let mut remote = [0u8; 16];
                local[..4].copy_from_slice(&local_v4.ip().octets());
                remote[..4].copy_from_slice(&remote_v4.ip().octets());
                (
                    TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV4,
                    local,
                    local_v4.port(),
                    remote,
                    remote_v4.port(),
                )
            }
            (SocketAddr::V6(local_v6), SocketAddr::V6(remote_v6)) => (
                TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV6,
                local_v6.ip().octets(),
                local_v6.port(),
                remote_v6.ip().octets(),
                remote_v6.port(),
            ),
            _ => {
                return Err(format!(
                    "address family mismatch for UDP injection: local={} remote={}",
                    local_addr, remote_addr
                ));
            }
        };

    let mut request = TodayWfpUdpDatagramInjectRequestRaw {
        version: UDP_DATAGRAM_VERSION,
        size: size_of::<TodayWfpUdpDatagramInjectRequestRaw>() as u32,
        address_family,
        protocol: 17,
        reserved_flags: [0; 2],
        compartment_id,
        interface_index,
        sub_interface_index,
        local_port,
        remote_port,
        payload_length: payload.len() as u32,
        local_address,
        remote_address,
        payload: [0u8; UDP_DATAGRAM_MAX_PAYLOAD],
    };
    request.payload[..payload.len()].copy_from_slice(payload);

    send_driver_ioctl(
        TODAY_WFP_IOCTL_INJECT_UDP_DATAGRAM,
        (&mut request as *mut TodayWfpUdpDatagramInjectRequestRaw).cast(),
        size_of::<TodayWfpUdpDatagramInjectRequestRaw>() as u32,
        std::ptr::null_mut(),
        0,
    )
    .map(|_| ())
}

#[allow(dead_code)]
fn decode_socket_addr(
    address_family: u8,
    address: [u8; 16],
    port: u16,
) -> Result<SocketAddr, String> {
    match address_family {
        TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV4 => Ok(SocketAddr::from((
            [address[0], address[1], address[2], address[3]],
            port,
        ))),
        TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV6 => Ok(SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv6Addr::from(address)),
            port,
        )),
        family => Err(format!("unsupported UDP datagram address family: {family}")),
    }
}

#[cfg(windows)]
fn send_driver_ioctl(
    io_control_code: u32,
    in_buffer: *mut core::ffi::c_void,
    in_buffer_size: u32,
    out_buffer: *mut core::ffi::c_void,
    out_buffer_size: u32,
) -> Result<u32, String> {
    use std::os::windows::io::AsRawHandle;

    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::System::IO::DeviceIoControl;

    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(DRIVER_CONTROL_DEVICE_PATH)
        .map_err(|e| format!("open({DRIVER_CONTROL_DEVICE_PATH}) failed: {e}"))?;
    let handle = file.as_raw_handle() as *mut core::ffi::c_void;

    let mut bytes_returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            io_control_code,
            in_buffer,
            in_buffer_size,
            out_buffer,
            out_buffer_size,
            &mut bytes_returned,
            std::ptr::null_mut(),
        )
    };
    let result = if ok == 0 {
        let error = unsafe { GetLastError() };
        Err(format!(
            "DeviceIoControl(0x{io_control_code:08X}) failed with error {error}"
        ))
    } else {
        Ok(bytes_returned)
    };

    result
}

#[cfg(not(windows))]
fn send_driver_ioctl(
    _io_control_code: u32,
    _in_buffer: *mut core::ffi::c_void,
    _in_buffer_size: u32,
    _out_buffer: *mut core::ffi::c_void,
    _out_buffer_size: u32,
) -> Result<u32, String> {
    Err("driver ioctl is only supported on Windows".to_string())
}
