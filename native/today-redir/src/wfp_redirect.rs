use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::protocol::UpstreamMode;
use crate::transport::AddressSpec;

pub const TODAY_WFP_REDIRECT_CONTEXT_MAGIC: [u8; 4] = *b"TDRC";
pub const TODAY_WFP_REDIRECT_CONTEXT_VERSION_V1: u16 = 1;
pub const TODAY_WFP_REDIRECT_CONTEXT_VERSION_V2: u16 = 2;
pub const TODAY_WFP_REDIRECT_UPSTREAM_DIRECT: u8 = 1;
pub const TODAY_WFP_REDIRECT_UPSTREAM_SOCKS5: u8 = 2;
pub const TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV4: u8 = 4;
pub const TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV6: u8 = 6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WfpRedirectRequest {
    pub destination: AddressSpec,
    pub upstream: UpstreamMode,
    pub rule_tag: u32,
    pub priority: u32,
    pub redirect_records_len: usize,
    pub process_id: u32,
    pub local_port: u16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TodayWfpRedirectContextV1 {
    pub magic: [u8; 4],
    pub version: u16,
    pub size: u16,
    pub upstream: u8,
    pub address_family: u8,
    pub reserved0: u16,
    pub original_port_be: u16,
    pub reserved1: u16,
    pub rule_tag: u32,
    pub priority: u32,
    pub original_address: [u8; 16],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TodayWfpRedirectContextV2 {
    pub magic: [u8; 4],
    pub version: u16,
    pub size: u16,
    pub upstream: u8,
    pub address_family: u8,
    pub local_port_be: u16,
    pub original_port_be: u16,
    pub reserved0: u16,
    pub rule_tag: u32,
    pub priority: u32,
    pub process_id: u32,
    pub original_address: [u8; 16],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedRedirectContext {
    pub upstream: u8,
    pub address_family: u8,
    pub local_port_be: u16,
    pub original_port_be: u16,
    pub rule_tag: u32,
    pub priority: u32,
    pub process_id: u32,
    pub original_address: [u8; 16],
}

impl TodayWfpRedirectContextV1 {
    #[cfg(test)]
    pub fn new_ipv4(
        address: Ipv4Addr,
        port: u16,
        upstream: UpstreamMode,
        rule_tag: u32,
        priority: u32,
    ) -> Self {
        let mut original_address = [0u8; 16];
        original_address[..4].copy_from_slice(&address.octets());
        Self {
            magic: TODAY_WFP_REDIRECT_CONTEXT_MAGIC,
            version: TODAY_WFP_REDIRECT_CONTEXT_VERSION_V1,
            size: std::mem::size_of::<Self>() as u16,
            upstream: encode_upstream_mode(upstream),
            address_family: TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV4,
            reserved0: 0,
            original_port_be: port.to_be(),
            reserved1: 0,
            rule_tag,
            priority,
            original_address,
        }
    }

    #[cfg(test)]
    pub fn new_ipv6(
        address: Ipv6Addr,
        port: u16,
        upstream: UpstreamMode,
        rule_tag: u32,
        priority: u32,
    ) -> Self {
        Self {
            magic: TODAY_WFP_REDIRECT_CONTEXT_MAGIC,
            version: TODAY_WFP_REDIRECT_CONTEXT_VERSION_V1,
            size: std::mem::size_of::<Self>() as u16,
            upstream: encode_upstream_mode(upstream),
            address_family: TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV6,
            reserved0: 0,
            original_port_be: port.to_be(),
            reserved1: 0,
            rule_tag,
            priority,
            original_address: address.octets(),
        }
    }
}

impl TodayWfpRedirectContextV2 {
    #[cfg(test)]
    pub fn new_ipv4(
        address: Ipv4Addr,
        port: u16,
        local_port: u16,
        upstream: UpstreamMode,
        rule_tag: u32,
        priority: u32,
        process_id: u32,
    ) -> Self {
        let mut original_address = [0u8; 16];
        original_address[..4].copy_from_slice(&address.octets());
        Self {
            magic: TODAY_WFP_REDIRECT_CONTEXT_MAGIC,
            version: TODAY_WFP_REDIRECT_CONTEXT_VERSION_V2,
            size: std::mem::size_of::<Self>() as u16,
            upstream: encode_upstream_mode(upstream),
            address_family: TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV4,
            local_port_be: local_port.to_be(),
            original_port_be: port.to_be(),
            reserved0: 0,
            rule_tag,
            priority,
            process_id,
            original_address,
        }
    }
}

pub fn parse_context_bytes(bytes: &[u8]) -> Result<ParsedRedirectContext, String> {
    if bytes.len() < 8 {
        return Err(format!(
            "redirect context is too small: {} bytes",
            bytes.len()
        ));
    }

    let magic = [bytes[0], bytes[1], bytes[2], bytes[3]];
    let version = u16::from_ne_bytes([bytes[4], bytes[5]]);
    let size = u16::from_ne_bytes([bytes[6], bytes[7]]) as usize;

    if magic != TODAY_WFP_REDIRECT_CONTEXT_MAGIC {
        return Err("redirect context magic mismatch".to_string());
    }
    if bytes.len() < size {
        return Err(format!(
            "redirect context buffer is truncated: expected {size} bytes, got {}",
            bytes.len()
        ));
    }

    let context = match version {
        TODAY_WFP_REDIRECT_CONTEXT_VERSION_V1 => {
            if size != std::mem::size_of::<TodayWfpRedirectContextV1>() {
                return Err(format!("redirect context size mismatch: {size}"));
            }
            ParsedRedirectContext {
                upstream: bytes[8],
                address_family: bytes[9],
                local_port_be: 0,
                original_port_be: u16::from_ne_bytes([bytes[12], bytes[13]]),
                rule_tag: u32::from_ne_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
                priority: u32::from_ne_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]),
                process_id: 0,
                original_address: [
                    bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30],
                    bytes[31], bytes[32], bytes[33], bytes[34], bytes[35], bytes[36], bytes[37],
                    bytes[38], bytes[39],
                ],
            }
        }
        TODAY_WFP_REDIRECT_CONTEXT_VERSION_V2 => {
            if size != std::mem::size_of::<TodayWfpRedirectContextV2>() {
                return Err(format!("redirect context size mismatch: {size}"));
            }
            ParsedRedirectContext {
                upstream: bytes[8],
                address_family: bytes[9],
                local_port_be: u16::from_ne_bytes([bytes[10], bytes[11]]),
                original_port_be: u16::from_ne_bytes([bytes[12], bytes[13]]),
                rule_tag: u32::from_ne_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
                priority: u32::from_ne_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]),
                process_id: u32::from_ne_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]),
                original_address: [
                    bytes[28], bytes[29], bytes[30], bytes[31], bytes[32], bytes[33], bytes[34],
                    bytes[35], bytes[36], bytes[37], bytes[38], bytes[39], bytes[40], bytes[41],
                    bytes[42], bytes[43],
                ],
            }
        }
        _ => return Err(format!("unsupported redirect context version: {version}")),
    };

    validate_context(&context)?;
    Ok(context)
}

pub fn build_request_from_context(
    context: ParsedRedirectContext,
    redirect_records_len: usize,
) -> Result<WfpRedirectRequest, String> {
    validate_context(&context)?;

    let port = u16::from_be(context.original_port_be);
    let destination = match context.address_family {
        TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV4 => {
            let ip = Ipv4Addr::new(
                context.original_address[0],
                context.original_address[1],
                context.original_address[2],
                context.original_address[3],
            );
            AddressSpec::Ip(SocketAddr::new(IpAddr::V4(ip), port))
        }
        TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV6 => {
            let ip = Ipv6Addr::from(context.original_address);
            AddressSpec::Ip(SocketAddr::new(IpAddr::V6(ip), port))
        }
        family => return Err(format!("unsupported redirect address family: {family}")),
    };

    Ok(WfpRedirectRequest {
        destination,
        upstream: decode_upstream_mode(context.upstream)?,
        rule_tag: context.rule_tag,
        priority: context.priority,
        redirect_records_len,
        process_id: context.process_id,
        local_port: u16::from_be(context.local_port_be),
    })
}

fn validate_context(context: &ParsedRedirectContext) -> Result<(), String> {
    decode_upstream_mode(context.upstream)?;
    match context.address_family {
        TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV4 | TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV6 => {}
        family => return Err(format!("unsupported redirect address family: {family}")),
    }
    if u16::from_be(context.original_port_be) == 0 {
        return Err("redirect context port must be non-zero".to_string());
    }
    Ok(())
}

#[cfg(test)]
fn encode_upstream_mode(mode: UpstreamMode) -> u8 {
    match mode {
        UpstreamMode::Direct => TODAY_WFP_REDIRECT_UPSTREAM_DIRECT,
        UpstreamMode::Socks5 => TODAY_WFP_REDIRECT_UPSTREAM_SOCKS5,
    }
}

fn decode_upstream_mode(raw: u8) -> Result<UpstreamMode, String> {
    match raw {
        TODAY_WFP_REDIRECT_UPSTREAM_DIRECT => Ok(UpstreamMode::Direct),
        TODAY_WFP_REDIRECT_UPSTREAM_SOCKS5 => Ok(UpstreamMode::Socks5),
        value => Err(format!("unsupported redirect upstream mode: {value}")),
    }
}

#[cfg(windows)]
mod windows_impl {
    use super::{build_request_from_context, parse_context_bytes, WfpRedirectRequest};
    use std::mem::size_of;
    use std::net::TcpStream;
    use std::os::windows::io::AsRawSocket;

    use windows_sys::Win32::Networking::WinSock::{
        WSAGetLastError, WSAIoctl, SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT,
        SIO_QUERY_WFP_CONNECTION_REDIRECT_RECORDS, SOCKET, SOCKET_ERROR, WSAEINVAL, WSAENOPROTOOPT,
        WSAEOPNOTSUPP,
    };

    const INITIAL_REDIRECT_RECORDS_CAPACITY: usize = 1024;
    const MAX_REDIRECT_RECORDS_CAPACITY: usize = 64 * 1024;

    pub fn try_query_request(stream: &TcpStream) -> Result<Option<WfpRedirectRequest>, String> {
        let socket = stream.as_raw_socket() as SOCKET;
        let Some(context_bytes) = query_redirect_context(socket)? else {
            return Ok(None);
        };
        let redirect_records_len = query_redirect_records_len(socket)?.unwrap_or(0);
        let context = parse_context_bytes(&context_bytes)?;
        build_request_from_context(context, redirect_records_len).map(Some)
    }

    fn query_redirect_context(socket: SOCKET) -> Result<Option<Vec<u8>>, String> {
        let mut bytes_returned = 0u32;
        let mut buffer = vec![
            0u8;
            size_of::<super::TodayWfpRedirectContextV1>()
                .max(size_of::<super::TodayWfpRedirectContextV2>())
        ];
        let status = unsafe {
            WSAIoctl(
                socket,
                SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT,
                std::ptr::null(),
                0,
                buffer.as_mut_ptr() as *mut _,
                buffer.len() as u32,
                &mut bytes_returned,
                std::ptr::null_mut(),
                None,
            )
        };
        if status == SOCKET_ERROR {
            return match unsafe { WSAGetLastError() } {
                WSAEINVAL | WSAENOPROTOOPT | WSAEOPNOTSUPP => Ok(None),
                error => Err(format!(
                    "SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT failed with {error}"
                )),
            };
        }
        buffer.truncate(bytes_returned as usize);
        Ok(Some(buffer))
    }

    fn query_redirect_records_len(socket: SOCKET) -> Result<Option<usize>, String> {
        let mut capacity = INITIAL_REDIRECT_RECORDS_CAPACITY;
        while capacity <= MAX_REDIRECT_RECORDS_CAPACITY {
            let mut bytes_returned = 0u32;
            let mut buffer = vec![0u8; capacity];
            let status = unsafe {
                WSAIoctl(
                    socket,
                    SIO_QUERY_WFP_CONNECTION_REDIRECT_RECORDS,
                    std::ptr::null(),
                    0,
                    buffer.as_mut_ptr() as *mut _,
                    buffer.len() as u32,
                    &mut bytes_returned,
                    std::ptr::null_mut(),
                    None,
                )
            };
            if status != SOCKET_ERROR {
                return Ok(Some(bytes_returned as usize));
            }

            match unsafe { WSAGetLastError() } {
                WSAEINVAL => {
                    capacity *= 2;
                }
                WSAENOPROTOOPT | WSAEOPNOTSUPP => return Ok(None),
                error => {
                    return Err(format!(
                        "SIO_QUERY_WFP_CONNECTION_REDIRECT_RECORDS failed with {error}"
                    ))
                }
            }
        }

        Err(format!(
            "redirect records exceed {} bytes",
            MAX_REDIRECT_RECORDS_CAPACITY
        ))
    }
}

#[cfg(windows)]
pub use windows_impl::try_query_request;

#[cfg(not(windows))]
pub fn try_query_request(
    _stream: &std::net::TcpStream,
) -> Result<Option<WfpRedirectRequest>, String> {
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_redirect_context() {
        let context = TodayWfpRedirectContextV1::new_ipv4(
            Ipv4Addr::new(1, 2, 3, 4),
            443,
            UpstreamMode::Socks5,
            0x11223344,
            77,
        );
        let bytes = unsafe {
            std::slice::from_raw_parts(
                (&context as *const TodayWfpRedirectContextV1).cast::<u8>(),
                std::mem::size_of::<TodayWfpRedirectContextV1>(),
            )
        };

        let parsed = parse_context_bytes(bytes).unwrap();
        let request = build_request_from_context(parsed, 96).unwrap();
        assert_eq!(
            request.destination,
            AddressSpec::Ip(SocketAddr::from(([1, 2, 3, 4], 443)))
        );
        assert_eq!(request.upstream, UpstreamMode::Socks5);
        assert_eq!(request.rule_tag, 0x11223344);
        assert_eq!(request.priority, 77);
        assert_eq!(request.redirect_records_len, 96);
        assert_eq!(request.process_id, 0);
        assert_eq!(request.local_port, 0);
    }

    #[test]
    fn parses_ipv6_redirect_context() {
        let context = TodayWfpRedirectContextV1::new_ipv6(
            Ipv6Addr::LOCALHOST,
            8443,
            UpstreamMode::Direct,
            0x55667788,
            101,
        );
        let bytes = unsafe {
            std::slice::from_raw_parts(
                (&context as *const TodayWfpRedirectContextV1).cast::<u8>(),
                std::mem::size_of::<TodayWfpRedirectContextV1>(),
            )
        };

        let parsed = parse_context_bytes(bytes).unwrap();
        let request = build_request_from_context(parsed, 0).unwrap();
        assert_eq!(
            request.destination,
            AddressSpec::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8443))
        );
        assert_eq!(request.upstream, UpstreamMode::Direct);
        assert_eq!(request.rule_tag, 0x55667788);
        assert_eq!(request.priority, 101);
    }

    #[test]
    fn parses_ipv4_redirect_context_v2_with_process_metadata() {
        let context = TodayWfpRedirectContextV2::new_ipv4(
            Ipv4Addr::new(162, 159, 128, 233),
            443,
            11581,
            UpstreamMode::Socks5,
            0xAABBCCDD,
            220,
            16740,
        );
        let bytes = unsafe {
            std::slice::from_raw_parts(
                (&context as *const TodayWfpRedirectContextV2).cast::<u8>(),
                std::mem::size_of::<TodayWfpRedirectContextV2>(),
            )
        };

        let parsed = parse_context_bytes(bytes).unwrap();
        let request = build_request_from_context(parsed, 810).unwrap();
        assert_eq!(
            request.destination,
            AddressSpec::Ip(SocketAddr::from(([162, 159, 128, 233], 443)))
        );
        assert_eq!(request.local_port, 11581);
        assert_eq!(request.process_id, 16740);
        assert_eq!(request.rule_tag, 0xAABBCCDD);
        assert_eq!(request.priority, 220);
        assert_eq!(request.redirect_records_len, 810);
    }

    #[test]
    fn rejects_invalid_magic() {
        let mut context = TodayWfpRedirectContextV1::new_ipv4(
            Ipv4Addr::new(127, 0, 0, 1),
            19090,
            UpstreamMode::Socks5,
            1,
            1,
        );
        context.magic = *b"BAD!";
        let bytes = unsafe {
            std::slice::from_raw_parts(
                (&context as *const TodayWfpRedirectContextV1).cast::<u8>(),
                std::mem::size_of::<TodayWfpRedirectContextV1>(),
            )
        };

        assert!(parse_context_bytes(bytes).is_err());
    }
}
