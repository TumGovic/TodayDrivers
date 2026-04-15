use std::io::{Read, Write};
use std::net::{SocketAddr, SocketAddrV4, SocketAddrV6, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::Duration;

use crate::transport::AddressSpec;

pub fn connect_via_socks5(
    socks5_server: &str,
    destination: &AddressSpec,
    timeout: Duration,
) -> Result<TcpStream, String> {
    let server = AddressSpec::parse(socks5_server)?;
    let mut stream = server.connect_direct(timeout)?;
    stream
        .set_read_timeout(Some(timeout))
        .and_then(|_| stream.set_write_timeout(Some(timeout)))
        .map_err(|e| e.to_string())?;

    negotiate_method(&mut stream)?;
    send_connect_request(&mut stream, destination)?;
    consume_connect_reply(&mut stream)?;

    stream
        .set_read_timeout(None)
        .and_then(|_| stream.set_write_timeout(None))
        .map_err(|e| e.to_string())?;
    Ok(stream)
}

pub struct Socks5UdpAssociation {
    pub control_stream: TcpStream,
    pub udp_socket: UdpSocket,
    pub relay_addr: SocketAddr,
}

pub fn associate_udp_via_socks5(
    socks5_server: &str,
    timeout: Duration,
) -> Result<Socks5UdpAssociation, String> {
    let server = AddressSpec::parse(socks5_server)?;
    let mut control_stream = server.connect_direct(timeout)?;
    control_stream
        .set_read_timeout(Some(timeout))
        .and_then(|_| control_stream.set_write_timeout(Some(timeout)))
        .map_err(|e| e.to_string())?;

    negotiate_method(&mut control_stream)?;
    let bind_addr = match control_stream
        .local_addr()
        .map_err(|e| format!("failed to query SOCKS5 local address: {e}"))?
    {
        SocketAddr::V4(addr) => SocketAddr::V4(SocketAddrV4::new(*addr.ip(), 0)),
        SocketAddr::V6(addr) => {
            SocketAddr::V6(SocketAddrV6::new(*addr.ip(), 0, 0, addr.scope_id()))
        }
    };
    let udp_socket = UdpSocket::bind(bind_addr).map_err(|e| e.to_string())?;
    let client_udp_addr = udp_socket
        .local_addr()
        .map_err(|e| format!("failed to query local UDP socket addr: {e}"))?;
    let relay_addr = send_udp_associate_request(&mut control_stream, client_udp_addr)?;
    udp_socket
        .set_read_timeout(Some(Duration::from_secs(30)))
        .map_err(|e| e.to_string())?;

    control_stream
        .set_read_timeout(None)
        .and_then(|_| control_stream.set_write_timeout(None))
        .map_err(|e| e.to_string())?;

    Ok(Socks5UdpAssociation {
        control_stream,
        udp_socket,
        relay_addr,
    })
}

pub fn encode_udp_request(destination: &AddressSpec, payload: &[u8]) -> Result<Vec<u8>, String> {
    let mut packet = vec![0x00, 0x00, 0x00];
    append_address_spec(&mut packet, destination)?;
    packet.extend_from_slice(payload);
    Ok(packet)
}

pub fn decode_udp_response(packet: &[u8]) -> Result<(AddressSpec, &[u8]), String> {
    if packet.len() < 4 {
        return Err("SOCKS5 UDP packet is too small".to_string());
    }
    if packet[0] != 0 || packet[1] != 0 {
        return Err("SOCKS5 UDP packet has non-zero RSV".to_string());
    }
    if packet[2] != 0 {
        return Err(format!(
            "SOCKS5 UDP fragmentation is not supported: {}",
            packet[2]
        ));
    }

    let atyp = packet[3];
    let mut offset = 4usize;
    let destination = match atyp {
        0x01 => {
            if packet.len() < offset + 4 + 2 {
                return Err("SOCKS5 UDP IPv4 packet is truncated".to_string());
            }
            let ip = std::net::Ipv4Addr::new(
                packet[offset],
                packet[offset + 1],
                packet[offset + 2],
                packet[offset + 3],
            );
            offset += 4;
            let port = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
            offset += 2;
            AddressSpec::Ip(SocketAddr::new(std::net::IpAddr::V4(ip), port))
        }
        0x04 => {
            if packet.len() < offset + 16 + 2 {
                return Err("SOCKS5 UDP IPv6 packet is truncated".to_string());
            }
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&packet[offset..offset + 16]);
            offset += 16;
            let port = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
            offset += 2;
            AddressSpec::Ip(SocketAddr::new(
                std::net::IpAddr::V6(std::net::Ipv6Addr::from(ip)),
                port,
            ))
        }
        0x03 => {
            if packet.len() < offset + 1 {
                return Err("SOCKS5 UDP domain packet is truncated".to_string());
            }
            let len = packet[offset] as usize;
            offset += 1;
            if packet.len() < offset + len + 2 {
                return Err("SOCKS5 UDP domain packet is truncated".to_string());
            }
            let host = String::from_utf8(packet[offset..offset + len].to_vec())
                .map_err(|e| e.to_string())?;
            offset += len;
            let port = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
            offset += 2;
            AddressSpec::Domain(host, port)
        }
        value => return Err(format!("unsupported SOCKS5 UDP ATYP: 0x{value:02x}")),
    };

    Ok((destination, &packet[offset..]))
}

fn negotiate_method(stream: &mut TcpStream) -> Result<(), String> {
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .map_err(|e| e.to_string())?;
    let mut response = [0_u8; 2];
    stream
        .read_exact(&mut response)
        .map_err(|e| e.to_string())?;
    if response != [0x05, 0x00] {
        return Err(format!(
            "SOCKS5 server rejected NO AUTH method: {:02x?}",
            response
        ));
    }
    Ok(())
}

fn send_connect_request(stream: &mut TcpStream, destination: &AddressSpec) -> Result<(), String> {
    let mut request = vec![0x05, 0x01, 0x00];
    append_address_spec(&mut request, destination)?;
    stream.write_all(&request).map_err(|e| e.to_string())
}

fn send_udp_associate_request(
    stream: &mut TcpStream,
    client_udp_addr: SocketAddr,
) -> Result<SocketAddr, String> {
    let destination = AddressSpec::Ip(client_udp_addr);
    let mut request = vec![0x05, 0x03, 0x00];
    append_address_spec(&mut request, &destination)?;
    stream.write_all(&request).map_err(|e| e.to_string())?;
    consume_bind_like_reply(stream)
}

fn consume_bind_like_reply(stream: &mut TcpStream) -> Result<SocketAddr, String> {
    let mut header = [0_u8; 4];
    stream.read_exact(&mut header).map_err(|e| e.to_string())?;
    if header[0] != 0x05 {
        return Err(format!("unexpected SOCKS version in reply: {}", header[0]));
    }
    if header[1] != 0x00 {
        return Err(format!(
            "SOCKS5 request failed with reply code 0x{:02x}",
            header[1]
        ));
    }
    if header[2] != 0x00 {
        return Err(format!("unexpected SOCKS5 reserved byte: {}", header[2]));
    }

    parse_reply_address(stream, header[3])
}

fn consume_connect_reply(stream: &mut TcpStream) -> Result<(), String> {
    let _ = consume_bind_like_reply(stream)?;
    Ok(())
}

fn parse_reply_address(stream: &mut TcpStream, atyp: u8) -> Result<SocketAddr, String> {
    match atyp {
        0x01 => {
            let mut ip = [0_u8; 4];
            stream.read_exact(&mut ip).map_err(|e| e.to_string())?;
            let mut port = [0_u8; 2];
            stream.read_exact(&mut port).map_err(|e| e.to_string())?;
            Ok(SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::from(ip)),
                u16::from_be_bytes(port),
            ))
        }
        0x04 => {
            let mut ip = [0_u8; 16];
            stream.read_exact(&mut ip).map_err(|e| e.to_string())?;
            let mut port = [0_u8; 2];
            stream.read_exact(&mut port).map_err(|e| e.to_string())?;
            Ok(SocketAddr::new(
                std::net::IpAddr::V6(std::net::Ipv6Addr::from(ip)),
                u16::from_be_bytes(port),
            ))
        }
        0x03 => {
            let mut len = [0_u8; 1];
            stream.read_exact(&mut len).map_err(|e| e.to_string())?;
            let mut host = vec![0_u8; len[0] as usize];
            stream.read_exact(&mut host).map_err(|e| e.to_string())?;
            let mut port = [0_u8; 2];
            stream.read_exact(&mut port).map_err(|e| e.to_string())?;
            let host = String::from_utf8(host).map_err(|e| e.to_string())?;
            let port = u16::from_be_bytes(port);
            (host.as_str(), port)
                .to_socket_addrs()
                .map_err(|e| format!("failed to resolve SOCKS5 relay {host}:{port}: {e}"))?
                .next()
                .ok_or_else(|| {
                    format!("no socket addresses resolved for SOCKS5 relay {host}:{port}")
                })
        }
        value => Err(format!(
            "unsupported SOCKS5 reply address type: 0x{value:02x}"
        )),
    }
}

fn append_address_spec(buffer: &mut Vec<u8>, destination: &AddressSpec) -> Result<(), String> {
    match destination {
        AddressSpec::Ip(addr) => match addr.ip() {
            std::net::IpAddr::V4(ip) => {
                buffer.push(0x01);
                buffer.extend_from_slice(&ip.octets());
            }
            std::net::IpAddr::V6(ip) => {
                buffer.push(0x04);
                buffer.extend_from_slice(&ip.octets());
            }
        },
        AddressSpec::Domain(host, _) => {
            if host.len() > u8::MAX as usize {
                return Err(format!("SOCKS5 domain is too long: {}", host.len()));
            }
            buffer.push(0x03);
            buffer.push(host.len() as u8);
            buffer.extend_from_slice(host.as_bytes());
        }
    }
    buffer.extend_from_slice(&destination.port().to_be_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::connect_via_socks5;
    use crate::transport::AddressSpec;
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener};
    use std::thread;
    use std::time::Duration;

    #[test]
    fn socks5_connect_supports_domain_targets() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();

        let server_thread = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();

            let mut method = [0_u8; 3];
            stream.read_exact(&mut method).unwrap();
            assert_eq!(method, [0x05, 0x01, 0x00]);
            stream.write_all(&[0x05, 0x00]).unwrap();

            let mut request_header = [0_u8; 4];
            stream.read_exact(&mut request_header).unwrap();
            assert_eq!(request_header, [0x05, 0x01, 0x00, 0x03]);

            let mut host_len = [0_u8; 1];
            stream.read_exact(&mut host_len).unwrap();
            let mut host = vec![0_u8; host_len[0] as usize];
            stream.read_exact(&mut host).unwrap();
            let mut port = [0_u8; 2];
            stream.read_exact(&mut port).unwrap();

            assert_eq!(String::from_utf8(host).unwrap(), "example.com");
            assert_eq!(u16::from_be_bytes(port), 443);

            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .unwrap();

            let mut payload = [0_u8; 4];
            stream.read_exact(&mut payload).unwrap();
            assert_eq!(&payload, b"ping");
            let _ = stream.shutdown(Shutdown::Both);
        });

        let mut stream = connect_via_socks5(
            &address.to_string(),
            &AddressSpec::Domain("example.com".to_string(), 443),
            Duration::from_secs(2),
        )
        .unwrap();
        stream.write_all(b"ping").unwrap();

        server_thread.join().unwrap();
    }
}
