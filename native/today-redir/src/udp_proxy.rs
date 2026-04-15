use std::collections::HashMap;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::protocol::UpstreamMode;
use crate::server::ServerConfig;
use crate::socks5::{associate_udp_via_socks5, decode_udp_response, encode_udp_request};
use crate::transport::AddressSpec;
use crate::udp_driver::{
    dequeue_udp_datagram, inject_udp_datagram, query_udp_redirect_flow, CapturedUdpDatagram,
    UdpRedirectFlow,
};

const UDP_FLOW_IDLE_TIMEOUT: Duration = Duration::from_secs(45);
const UDP_BUFFER_SIZE: usize = 64 * 1024;
const UDP_DRIVER_POLL_IDLE: Duration = Duration::from_millis(20);

pub fn serve_udp(config: ServerConfig) -> Result<(), String> {
    let listener = UdpSocket::bind(&config.listen).map_err(|e| e.to_string())?;
    configure_udp_socket(&listener)?;
    listener.set_read_timeout(None).map_err(|e| e.to_string())?;
    eprintln!(
        "today-redir UDP listening on {} (default_socks5={})",
        config.listen,
        config.default_socks5.as_deref().unwrap_or("none")
    );

    let flows = Arc::new(Mutex::new(HashMap::<SocketAddr, Arc<UdpFlow>>::new()));
    let mut buffer = vec![0u8; UDP_BUFFER_SIZE];
    loop {
        let (count, client_addr) = listener.recv_from(&mut buffer).map_err(|e| e.to_string())?;
        let payload = &buffer[..count];
        let flow = {
            let mut guard = flows
                .lock()
                .map_err(|_| "udp flow map mutex is poisoned".to_string())?;
            if let Some(flow) = guard.get(&client_addr) {
                flow.clone()
            } else {
                let flow = Arc::new(create_udp_flow(
                    client_addr,
                    &config,
                    &listener,
                    flows.clone(),
                )?);
                guard.insert(client_addr, flow.clone());
                flow
            }
        };
        flow.send_payload(payload)?;
    }
}

pub fn serve_driver_udp(config: ServerConfig) -> Result<(), String> {
    let flows = Arc::new(Mutex::new(HashMap::<String, Arc<DriverUdpFlow>>::new()));
    loop {
        match dequeue_udp_datagram() {
            Ok(Some(packet)) => {
                let flow_key = driver_flow_key(&packet);
                let destination = AddressSpec::Ip(packet.remote_addr);
                let flow = {
                    let mut guard = flows
                        .lock()
                        .map_err(|_| "driver udp flow map mutex is poisoned".to_string())?;
                    if let Some(flow) = guard.get(&flow_key) {
                        flow.clone()
                    } else {
                        let flow =
                            Arc::new(create_driver_udp_flow(&packet, &config, flows.clone())?);
                        guard.insert(flow_key, flow.clone());
                        flow
                    }
                };
                if let Err(err) = flow.send_payload(&destination, &packet.payload) {
                    eprintln!(
                        "today-redir UDP driver flow send failed packet_id={} destination={} upstream={} error={}",
                        packet.packet_id,
                        destination.to_display_string(),
                        flow.upstream.as_str(),
                        err
                    );
                } else {
                    eprintln!(
                        "today-redir dequeued UDP packet packet_id={} pid={} destination={} upstream={} rule_tag=0x{:08X} priority={} bytes={}",
                        packet.packet_id,
                        packet.process_id,
                        destination.to_display_string(),
                        flow.upstream.as_str(),
                        packet.rule_tag,
                        packet.priority,
                        packet.payload.len()
                    );
                    if packet.payload.len() <= 96 {
                        eprintln!(
                            "today-redir dequeued UDP packet sample packet_id={} destination={} bytes={} prefix={} stun_magic={}",
                            packet.packet_id,
                            destination.to_display_string(),
                            packet.payload.len(),
                            payload_hex_prefix(&packet.payload, 24),
                            payload_has_stun_magic(&packet.payload)
                        );
                    }
                }
            }
            Ok(None) => thread::sleep(UDP_DRIVER_POLL_IDLE),
            Err(err) => {
                eprintln!("today-redir UDP driver dequeue failed: {}", err);
                thread::sleep(Duration::from_secs(1));
            }
        }
    }
}

struct UdpFlow {
    destination: AddressSpec,
    upstream: UpstreamMode,
    inner: Mutex<UdpFlowInner>,
}

enum UdpFlowInner {
    Direct {
        upstream_socket: UdpSocket,
    },
    Socks5 {
        _control_stream: std::net::TcpStream,
        udp_socket: UdpSocket,
        relay_addr: SocketAddr,
    },
}

struct DriverUdpFlow {
    flow_key: String,
    local_addr: SocketAddr,
    upstream: UpstreamMode,
    inner: Mutex<DriverUdpFlowInner>,
}

enum DriverUdpFlowInner {
    Direct {
        upstream_socket: UdpSocket,
    },
    Socks5 {
        _control_stream: std::net::TcpStream,
        udp_socket: UdpSocket,
        relay_addr: SocketAddr,
        send_count: u64,
    },
}

fn create_udp_flow(
    client_addr: SocketAddr,
    config: &ServerConfig,
    listener: &UdpSocket,
    flows: Arc<Mutex<HashMap<SocketAddr, Arc<UdpFlow>>>>,
) -> Result<UdpFlow, String> {
    let Some(metadata) = query_udp_redirect_flow(client_addr)? else {
        return Err(format!(
            "no UDP redirect metadata found for client {}",
            client_addr
        ));
    };
    let rule_tag = metadata.rule_tag;
    let priority = metadata.priority;
    let upstream = metadata.upstream;

    let flow = match upstream {
        UpstreamMode::Direct => create_direct_flow(client_addr, metadata, listener, flows)?,
        UpstreamMode::Socks5 => create_socks5_flow(client_addr, metadata, config, listener, flows)?,
    };

    eprintln!(
        "today-redir accepted UDP redirect client={} destination={} upstream={} rule_tag=0x{:08X} priority={}",
        client_addr,
        flow.destination.to_display_string(),
        flow.upstream.as_str(),
        rule_tag,
        priority
    );

    Ok(flow)
}

fn create_direct_flow(
    client_addr: SocketAddr,
    metadata: UdpRedirectFlow,
    listener: &UdpSocket,
    flows: Arc<Mutex<HashMap<SocketAddr, Arc<UdpFlow>>>>,
) -> Result<UdpFlow, String> {
    let bind_addr = bind_addr_for_destination(&metadata.destination);
    let upstream_socket = UdpSocket::bind(bind_addr).map_err(|e| e.to_string())?;
    configure_udp_socket(&upstream_socket)?;
    upstream_socket
        .connect(resolve_udp_destination(&metadata.destination)?)
        .map_err(|e| e.to_string())?;
    upstream_socket
        .set_read_timeout(Some(UDP_FLOW_IDLE_TIMEOUT))
        .map_err(|e| e.to_string())?;

    let recv_socket = upstream_socket.try_clone().map_err(|e| e.to_string())?;
    let listener_socket = listener.try_clone().map_err(|e| e.to_string())?;
    spawn_direct_response_loop(client_addr, recv_socket, listener_socket, flows);

    Ok(UdpFlow {
        destination: metadata.destination,
        upstream: UpstreamMode::Direct,
        inner: Mutex::new(UdpFlowInner::Direct { upstream_socket }),
    })
}

fn create_socks5_flow(
    client_addr: SocketAddr,
    metadata: UdpRedirectFlow,
    config: &ServerConfig,
    listener: &UdpSocket,
    flows: Arc<Mutex<HashMap<SocketAddr, Arc<UdpFlow>>>>,
) -> Result<UdpFlow, String> {
    let socks5_server = config.default_socks5.clone().ok_or_else(|| {
        "UDP VPN flow requested SOCKS5 upstream but today-redir default_socks5 is not configured"
            .to_string()
    })?;
    let association = associate_udp_via_socks5(
        &socks5_server,
        Duration::from_millis(config.connect_timeout_ms.max(1)),
    )?;
    configure_udp_socket(&association.udp_socket)?;
    association
        .udp_socket
        .set_read_timeout(Some(UDP_FLOW_IDLE_TIMEOUT))
        .map_err(|e| e.to_string())?;

    let recv_socket = association
        .udp_socket
        .try_clone()
        .map_err(|e| e.to_string())?;
    let listener_socket = listener.try_clone().map_err(|e| e.to_string())?;
    spawn_socks5_response_loop(
        client_addr,
        association.relay_addr,
        recv_socket,
        listener_socket,
        flows,
    );

    Ok(UdpFlow {
        destination: metadata.destination,
        upstream: UpstreamMode::Socks5,
        inner: Mutex::new(UdpFlowInner::Socks5 {
            _control_stream: association.control_stream,
            udp_socket: association.udp_socket,
            relay_addr: association.relay_addr,
        }),
    })
}

impl UdpFlow {
    fn send_payload(&self, payload: &[u8]) -> Result<(), String> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| "udp flow mutex is poisoned".to_string())?;
        match &mut *guard {
            UdpFlowInner::Direct { upstream_socket } => upstream_socket
                .send(payload)
                .map(|_| ())
                .map_err(|e| e.to_string()),
            UdpFlowInner::Socks5 {
                udp_socket,
                relay_addr,
                ..
            } => {
                let packet = encode_udp_request(&self.destination, payload)?;
                udp_socket
                    .send_to(&packet, *relay_addr)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            }
        }
    }
}

impl DriverUdpFlow {
    fn send_payload(&self, destination: &AddressSpec, payload: &[u8]) -> Result<(), String> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| "driver udp flow mutex is poisoned".to_string())?;
        match &mut *guard {
            DriverUdpFlowInner::Direct { upstream_socket } => upstream_socket
                .send(payload)
                .map(|_| ())
                .map_err(|e| e.to_string()),
            DriverUdpFlowInner::Socks5 {
                udp_socket,
                relay_addr,
                send_count,
                ..
            } => {
                let packet = encode_udp_request(destination, payload)?;
                udp_socket
                    .send_to(&packet, *relay_addr)
                    .map(|_| ())
                    .map_err(|e| e.to_string())?;
                *send_count = send_count.saturating_add(1);
                if *send_count <= 3 {
                    eprintln!(
                        "today-redir UDP SOCKS5 send flow={} local={} relay={} destination={} payload_bytes={} packet_bytes={} send_count={}",
                        self.flow_key,
                        self.local_addr,
                        relay_addr,
                        destination.to_display_string(),
                        payload.len(),
                        packet.len(),
                        *send_count
                    );
                }
                Ok(())
            }
        }
    }
}

fn spawn_direct_response_loop(
    client_addr: SocketAddr,
    upstream_socket: UdpSocket,
    listener_socket: UdpSocket,
    flows: Arc<Mutex<HashMap<SocketAddr, Arc<UdpFlow>>>>,
) {
    thread::spawn(move || {
        let mut buffer = vec![0u8; UDP_BUFFER_SIZE];
        loop {
            match upstream_socket.recv(&mut buffer) {
                Ok(count) => {
                    if listener_socket
                        .send_to(&buffer[..count], client_addr)
                        .is_err()
                    {
                        break;
                    }
                }
                Err(err) => {
                    if err.kind() != std::io::ErrorKind::WouldBlock
                        && err.kind() != std::io::ErrorKind::TimedOut
                    {
                        eprintln!(
                            "today-redir UDP direct receive failed for {}: {}",
                            client_addr, err
                        );
                    }
                    break;
                }
            }
        }
        forget_udp_flow(client_addr, flows);
    });
}

fn spawn_socks5_response_loop(
    client_addr: SocketAddr,
    relay_addr: SocketAddr,
    udp_socket: UdpSocket,
    listener_socket: UdpSocket,
    flows: Arc<Mutex<HashMap<SocketAddr, Arc<UdpFlow>>>>,
) {
    thread::spawn(move || {
        let mut buffer = vec![0u8; UDP_BUFFER_SIZE];
        loop {
            match udp_socket.recv_from(&mut buffer) {
                Ok((count, source_addr)) => match decode_udp_response(&buffer[..count]) {
                    Ok((_destination, payload)) => {
                        if source_addr != relay_addr {
                            eprintln!(
                                "today-redir UDP SOCKS5 response for {} came from unexpected relay {} (expected {})",
                                client_addr, source_addr, relay_addr
                            );
                        }
                        if listener_socket.send_to(payload, client_addr).is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        eprintln!(
                            "today-redir UDP SOCKS5 decode failed for {} via {}: {}",
                            client_addr, source_addr, err
                        );
                        break;
                    }
                },
                Err(err) => {
                    if err.kind() != std::io::ErrorKind::WouldBlock
                        && err.kind() != std::io::ErrorKind::TimedOut
                    {
                        eprintln!(
                            "today-redir UDP SOCKS5 receive failed for {}: {}",
                            client_addr, err
                        );
                    }
                    break;
                }
            }
        }
        forget_udp_flow(client_addr, flows);
    });
}

fn spawn_driver_direct_response_loop(
    flow_key: String,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
    compartment_id: u32,
    interface_index: u32,
    sub_interface_index: u32,
    upstream_socket: UdpSocket,
    flows: Arc<Mutex<HashMap<String, Arc<DriverUdpFlow>>>>,
) {
    thread::spawn(move || {
        let mut buffer = vec![0u8; UDP_BUFFER_SIZE];
        loop {
            match upstream_socket.recv(&mut buffer) {
                Ok(count) => {
                    if let Err(err) = inject_udp_datagram(
                        local_addr,
                        remote_addr,
                        compartment_id,
                        interface_index,
                        sub_interface_index,
                        &buffer[..count],
                    ) {
                        eprintln!(
                            "today-redir UDP direct inject failed flow={} local={} remote={} error={}",
                            flow_key, local_addr, remote_addr, err
                        );
                        break;
                    }
                }
                Err(err) => {
                    match err.kind() {
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {
                            eprintln!(
                                "today-redir UDP direct flow expired flow={} local={} remote={} idle_timeout_ms={}",
                                flow_key,
                                local_addr,
                                remote_addr,
                                UDP_FLOW_IDLE_TIMEOUT.as_millis()
                            );
                        }
                        _ => {
                            eprintln!(
                                "today-redir UDP direct receive failed flow={} local={} remote={} error={}",
                                flow_key, local_addr, remote_addr, err
                            );
                        }
                    }
                    break;
                }
            }
        }
        forget_driver_udp_flow(flow_key, flows);
    });
}

fn spawn_driver_socks5_response_loop(
    flow_key: String,
    local_addr: SocketAddr,
    udp_local_addr: SocketAddr,
    compartment_id: u32,
    interface_index: u32,
    sub_interface_index: u32,
    relay_addr: SocketAddr,
    udp_socket: UdpSocket,
    flows: Arc<Mutex<HashMap<String, Arc<DriverUdpFlow>>>>,
) {
    thread::spawn(move || {
        eprintln!(
            "today-redir UDP SOCKS5 response loop started flow={} local={} udp_local={} relay={}",
            flow_key, local_addr, udp_local_addr, relay_addr
        );
        let mut buffer = vec![0u8; UDP_BUFFER_SIZE];
        loop {
            match udp_socket.recv_from(&mut buffer) {
                Ok((count, source_addr)) => match decode_udp_response(&buffer[..count]) {
                    Ok((destination, payload)) => {
                        if source_addr != relay_addr {
                            eprintln!(
                                "today-redir UDP SOCKS5 response flow={} local={} came from unexpected relay {} (expected {})",
                                flow_key, local_addr, source_addr, relay_addr
                            );
                        }
                        let source_addr = match destination {
                            AddressSpec::Ip(addr) => addr,
                            AddressSpec::Domain(host, port) => {
                                eprintln!(
                                    "today-redir UDP SOCKS5 response flow={} local={} returned domain source {}:{}; inject requires IP endpoint",
                                    flow_key, local_addr, host, port
                                );
                                break;
                            }
                        };
                        eprintln!(
                            "today-redir UDP SOCKS5 response flow={} local={} relay={} source={} payload_bytes={} packet_bytes={}",
                            flow_key,
                            local_addr,
                            relay_addr,
                            source_addr,
                            payload.len(),
                            count
                        );
                        if let Err(err) = inject_udp_datagram(
                            local_addr,
                            source_addr,
                            compartment_id,
                            interface_index,
                            sub_interface_index,
                            payload,
                        ) {
                            eprintln!(
                                "today-redir UDP SOCKS5 inject failed flow={} local={} source={} error={}",
                                flow_key, local_addr, source_addr, err
                            );
                            break;
                        }
                        eprintln!(
                            "today-redir UDP SOCKS5 response injected flow={} local={} source={} payload_bytes={}",
                            flow_key,
                            local_addr,
                            source_addr,
                            payload.len()
                        );
                    }
                    Err(err) => {
                        eprintln!(
                            "today-redir UDP SOCKS5 decode failed flow={} local={} relay={} error={}",
                            flow_key, local_addr, source_addr, err
                        );
                        break;
                    }
                },
                Err(err) => {
                    match err.kind() {
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {
                            eprintln!(
                                "today-redir UDP SOCKS5 flow expired flow={} local={} udp_local={} relay={} idle_timeout_ms={}",
                                flow_key,
                                local_addr,
                                udp_local_addr,
                                relay_addr,
                                UDP_FLOW_IDLE_TIMEOUT.as_millis()
                            );
                        }
                        _ => {
                            eprintln!(
                                "today-redir UDP SOCKS5 receive failed flow={} local={} udp_local={} relay={} error={}",
                                flow_key, local_addr, udp_local_addr, relay_addr, err
                            );
                        }
                    }
                    break;
                }
            }
        }
        forget_driver_udp_flow(flow_key, flows);
    });
}

fn forget_udp_flow(client_addr: SocketAddr, flows: Arc<Mutex<HashMap<SocketAddr, Arc<UdpFlow>>>>) {
    if let Ok(mut guard) = flows.lock() {
        guard.remove(&client_addr);
    }
}

fn forget_driver_udp_flow(
    flow_key: String,
    flows: Arc<Mutex<HashMap<String, Arc<DriverUdpFlow>>>>,
) {
    if let Ok(mut guard) = flows.lock() {
        guard.remove(&flow_key);
    }
}

fn driver_flow_key(packet: &CapturedUdpDatagram) -> String {
    match packet.upstream {
        UpstreamMode::Direct => format!(
            "direct|{}|{}|{}|{}",
            packet.process_id, packet.local_addr, packet.remote_addr, packet.rule_tag
        ),
        UpstreamMode::Socks5 => format!(
            "socks5|{}|{}|{}|{}|{}|{}",
            packet.process_id,
            packet.local_addr,
            packet.compartment_id,
            packet.interface_index,
            packet.sub_interface_index,
            packet.rule_tag
        ),
    }
}

fn create_driver_udp_flow(
    packet: &CapturedUdpDatagram,
    config: &ServerConfig,
    flows: Arc<Mutex<HashMap<String, Arc<DriverUdpFlow>>>>,
) -> Result<DriverUdpFlow, String> {
    let destination = AddressSpec::Ip(packet.remote_addr);
    let flow_key = driver_flow_key(packet);
    match packet.upstream {
        UpstreamMode::Direct => {
            let bind_addr = bind_addr_for_destination(&destination);
            let upstream_socket = UdpSocket::bind(bind_addr).map_err(|e| e.to_string())?;
            configure_udp_socket(&upstream_socket)?;
            upstream_socket
                .connect(packet.remote_addr)
                .map_err(|e| e.to_string())?;
            upstream_socket
                .set_read_timeout(Some(UDP_FLOW_IDLE_TIMEOUT))
                .map_err(|e| e.to_string())?;
            let recv_socket = upstream_socket.try_clone().map_err(|e| e.to_string())?;
            spawn_driver_direct_response_loop(
                flow_key.clone(),
                packet.local_addr,
                packet.remote_addr,
                packet.compartment_id,
                packet.interface_index,
                packet.sub_interface_index,
                recv_socket,
                flows,
            );
            Ok(DriverUdpFlow {
                flow_key,
                local_addr: packet.local_addr,
                upstream: UpstreamMode::Direct,
                inner: Mutex::new(DriverUdpFlowInner::Direct { upstream_socket }),
            })
        }
        UpstreamMode::Socks5 => {
            let socks5_server = config.default_socks5.clone().ok_or_else(|| {
                "UDP engine requested SOCKS5 upstream but today-redir default_socks5 is not configured"
                    .to_string()
            })?;
            let association = associate_udp_via_socks5(
                &socks5_server,
                Duration::from_millis(config.connect_timeout_ms.max(1)),
            )?;
            configure_udp_socket(&association.udp_socket)?;
            association
                .udp_socket
                .set_read_timeout(Some(UDP_FLOW_IDLE_TIMEOUT))
                .map_err(|e| e.to_string())?;
            let udp_local_addr = association
                .udp_socket
                .local_addr()
                .map_err(|e| e.to_string())?;
            let control_local_addr = association
                .control_stream
                .local_addr()
                .map_err(|e| e.to_string())?;
            let control_peer_addr = association
                .control_stream
                .peer_addr()
                .map_err(|e| e.to_string())?;
            eprintln!(
                "today-redir created UDP SOCKS5 flow flow={} local={} remote={} relay={} udp_local={} control_local={} control_peer={}",
                flow_key,
                packet.local_addr,
                packet.remote_addr,
                association.relay_addr,
                udp_local_addr,
                control_local_addr,
                control_peer_addr
            );
            let recv_socket = association
                .udp_socket
                .try_clone()
                .map_err(|e| e.to_string())?;
            spawn_driver_socks5_response_loop(
                flow_key.clone(),
                packet.local_addr,
                udp_local_addr,
                packet.compartment_id,
                packet.interface_index,
                packet.sub_interface_index,
                association.relay_addr,
                recv_socket,
                flows,
            );
            Ok(DriverUdpFlow {
                flow_key,
                local_addr: packet.local_addr,
                upstream: UpstreamMode::Socks5,
                inner: Mutex::new(DriverUdpFlowInner::Socks5 {
                    _control_stream: association.control_stream,
                    udp_socket: association.udp_socket,
                    relay_addr: association.relay_addr,
                    send_count: 0,
                }),
            })
        }
    }
}

fn bind_addr_for_destination(destination: &AddressSpec) -> &'static str {
    match destination {
        AddressSpec::Ip(SocketAddr::V4(_)) | AddressSpec::Domain(_, _) => "0.0.0.0:0",
        AddressSpec::Ip(SocketAddr::V6(_)) => "[::]:0",
    }
}

fn resolve_udp_destination(destination: &AddressSpec) -> Result<SocketAddr, String> {
    match destination {
        AddressSpec::Ip(addr) => Ok(*addr),
        AddressSpec::Domain(host, port) => (host.as_str(), *port)
            .to_socket_addrs()
            .map_err(|e| format!("failed to resolve UDP destination {host}:{port}: {e}"))?
            .next()
            .ok_or_else(|| {
                format!("no socket addresses resolved for UDP destination {host}:{port}")
            }),
    }
}

fn configure_udp_socket(socket: &UdpSocket) -> Result<(), String> {
    disable_udp_connreset(socket)?;
    Ok(())
}

fn payload_hex_prefix(payload: &[u8], max_bytes: usize) -> String {
    let mut out = String::new();
    let take = payload.len().min(max_bytes);
    for (index, byte) in payload.iter().take(take).enumerate() {
        if index > 0 {
            out.push(' ');
        }
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{:02X}", byte);
    }
    out
}

fn payload_has_stun_magic(payload: &[u8]) -> bool {
    payload.len() >= 8 && payload[4..8] == [0x21, 0x12, 0xA4, 0x42]
}

#[cfg(windows)]
fn disable_udp_connreset(socket: &UdpSocket) -> Result<(), String> {
    use std::mem::size_of;
    use std::os::windows::io::AsRawSocket;

    use windows_sys::Win32::Networking::WinSock::WSAIoctl;

    const IOC_IN: u32 = 0x8000_0000;
    const IOC_VENDOR: u32 = 0x1800_0000;
    const SIO_UDP_CONNRESET: u32 = IOC_IN | IOC_VENDOR | 12;

    let mut disabled: u32 = 0;
    let mut bytes_returned = 0u32;
    let result = unsafe {
        WSAIoctl(
            socket.as_raw_socket() as usize,
            SIO_UDP_CONNRESET,
            (&mut disabled as *mut u32).cast(),
            size_of::<u32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
            None,
        )
    };
    if result != 0 {
        return Err(format!(
            "WSAIoctl(SIO_UDP_CONNRESET=false) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
fn disable_udp_connreset(_socket: &UdpSocket) -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::driver_flow_key;
    use crate::protocol::UpstreamMode;
    use crate::udp_driver::CapturedUdpDatagram;
    use std::net::SocketAddr;

    fn sample_packet(
        upstream: UpstreamMode,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
    ) -> CapturedUdpDatagram {
        CapturedUdpDatagram {
            packet_id: 1,
            process_id: 4242,
            upstream,
            rule_tag: 0xC0D0_2DE8,
            priority: 220,
            compartment_id: 11,
            interface_index: 22,
            sub_interface_index: 33,
            local_addr,
            remote_addr,
            payload: vec![1, 2, 3],
        }
    }

    #[test]
    fn socks5_driver_flow_key_reuses_same_local_socket_across_remotes() {
        let packet_a = sample_packet(
            UpstreamMode::Socks5,
            "192.168.1.2:15310".parse().unwrap(),
            "35.217.19.177:21443".parse().unwrap(),
        );
        let packet_b = sample_packet(
            UpstreamMode::Socks5,
            "192.168.1.2:15310".parse().unwrap(),
            "104.29.147.96:21443".parse().unwrap(),
        );

        assert_eq!(driver_flow_key(&packet_a), driver_flow_key(&packet_b));
    }

    #[test]
    fn direct_driver_flow_key_stays_remote_specific() {
        let packet_a = sample_packet(
            UpstreamMode::Direct,
            "192.168.1.2:15310".parse().unwrap(),
            "35.217.19.177:21443".parse().unwrap(),
        );
        let packet_b = sample_packet(
            UpstreamMode::Direct,
            "192.168.1.2:15310".parse().unwrap(),
            "104.29.147.96:21443".parse().unwrap(),
        );

        assert_ne!(driver_flow_key(&packet_a), driver_flow_key(&packet_b));
    }
}
