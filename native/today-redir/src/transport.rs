use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddressSpec {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl AddressSpec {
    pub fn parse(value: &str) -> Result<Self, String> {
        if let Ok(socket_addr) = value.parse::<SocketAddr>() {
            return Ok(Self::Ip(socket_addr));
        }

        let (host, port_text) = value
            .rsplit_once(':')
            .ok_or_else(|| format!("destination must be in host:port form: {value}"))?;
        let port = port_text
            .parse::<u16>()
            .map_err(|e| format!("invalid destination port in {value}: {e}"))?;
        if host.is_empty() {
            return Err("destination host must not be empty".to_string());
        }
        if host.contains(':') {
            return Err(format!(
                "IPv6 destinations must use bracketed form like [::1]:443: {value}"
            ));
        }

        if let Ok(ip) = host.parse::<IpAddr>() {
            Ok(Self::Ip(SocketAddr::new(ip, port)))
        } else {
            Ok(Self::Domain(host.to_string(), port))
        }
    }

    pub fn connect_direct(&self, timeout: Duration) -> Result<TcpStream, String> {
        match self {
            Self::Ip(addr) => TcpStream::connect_timeout(addr, timeout).map_err(|e| e.to_string()),
            Self::Domain(host, port) => {
                let addrs = (host.as_str(), *port)
                    .to_socket_addrs()
                    .map_err(|e| format!("failed to resolve {host}:{port}: {e}"))?;

                let mut last_error = None;
                for addr in addrs {
                    match TcpStream::connect_timeout(&addr, timeout) {
                        Ok(stream) => return Ok(stream),
                        Err(err) => last_error = Some(err),
                    }
                }

                Err(last_error
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| format!("no socket addresses resolved for {host}:{port}")))
            }
        }
    }

    pub fn to_display_string(&self) -> String {
        match self {
            Self::Ip(addr) => addr.to_string(),
            Self::Domain(host, port) => format!("{host}:{port}"),
        }
    }

    pub fn host_for_http(&self) -> String {
        match self {
            Self::Ip(addr) => addr.ip().to_string(),
            Self::Domain(host, _) => host.clone(),
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            Self::Ip(addr) => addr.port(),
            Self::Domain(_, port) => *port,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::AddressSpec;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
    use std::thread;
    use std::time::Duration;

    #[test]
    fn parses_domain_and_ip_targets() {
        assert_eq!(
            AddressSpec::parse("example.com:443").unwrap(),
            AddressSpec::Domain("example.com".to_string(), 443)
        );
        assert_eq!(
            AddressSpec::parse("127.0.0.1:8080").unwrap(),
            AddressSpec::Ip(SocketAddr::from(([127, 0, 0, 1], 8080)))
        );
        assert_eq!(
            AddressSpec::parse("[::1]:9000").unwrap(),
            AddressSpec::Ip(SocketAddr::new(
                IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
                9000
            ))
        );
    }

    #[test]
    fn direct_connect_reaches_local_listener() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let server_thread = thread::spawn(move || {
            let _ = listener.accept().unwrap();
        });

        let spec = AddressSpec::Ip(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            address.port(),
        ));
        let stream = spec.connect_direct(Duration::from_secs(2)).unwrap();
        assert_eq!(stream.peer_addr().unwrap(), address);

        server_thread.join().unwrap();
    }
}
