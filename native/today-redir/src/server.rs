use std::fs;
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::protocol::{
    read_json_line, write_json_line, SyntheticConnectRequest, SyntheticConnectResponse,
    UpstreamMode, MAX_SYNTHETIC_LINE_BYTES,
};
use crate::relay::relay_bidirectional;
use crate::socks5::connect_via_socks5;
use crate::transport::AddressSpec;
use crate::udp_proxy::{serve_driver_udp, serve_udp};
use crate::wfp_redirect::{try_query_request, WfpRedirectRequest};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServerConfig {
    pub listen: String,
    #[serde(default)]
    pub default_socks5: Option<String>,
    pub connect_timeout_ms: u64,
    pub header_timeout_ms: u64,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:19090".to_string(),
            default_socks5: None,
            connect_timeout_ms: 5_000,
            header_timeout_ms: 3_000,
        }
    }
}

impl ServerConfig {
    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read today-redir config {:?}: {e}", path))?;
        serde_json::from_str::<Self>(&raw)
            .map_err(|e| format!("failed to parse today-redir config {:?}: {e}", path))
    }
}

pub fn serve(config: ServerConfig) -> Result<(), String> {
    let listener = TcpListener::bind(&config.listen).map_err(|e| e.to_string())?;
    let udp_config = config.clone();
    let driver_udp_config = config.clone();
    println!(
        "today-redir listening on {} (default_socks5={})",
        config.listen,
        config.default_socks5.as_deref().unwrap_or("none")
    );

    thread::spawn(move || {
        if let Err(err) = serve_udp(udp_config) {
            eprintln!("today-redir UDP server failed: {err}");
        }
    });

    thread::spawn(move || {
        if let Err(err) = serve_driver_udp(driver_udp_config) {
            eprintln!("today-redir UDP driver engine failed: {err}");
        }
    });

    for inbound in listener.incoming() {
        match inbound {
            Ok(stream) => {
                let config = config.clone();
                thread::spawn(move || {
                    if let Err(err) = handle_connection(stream, &config) {
                        eprintln!("today-redir connection failed: {err}");
                    }
                });
            }
            Err(err) => eprintln!("today-redir accept error: {err}"),
        }
    }

    Ok(())
}

fn handle_connection(mut downstream: TcpStream, config: &ServerConfig) -> Result<(), String> {
    downstream.set_nodelay(true).map_err(|e| e.to_string())?;

    if let Some(request) = try_query_request(&downstream)? {
        let request_label = format_wfp_request_label(&request);
        let connect_timeout = Duration::from_millis(config.connect_timeout_ms.max(1));
        let upstream = connect_wfp_upstream(&request, config, connect_timeout)
            .map_err(|err| format!("WFP connect failed {request_label} error={err}"))?;
        eprintln!("today-redir accepted WFP redirect {}", request_label);
        return relay_bidirectional(downstream, upstream)
            .map_err(|err| format!("WFP relay failed {request_label} error={err}"));
    }

    let request = match read_json_line::<SyntheticConnectRequest>(
        &mut downstream,
        Some(Duration::from_millis(config.header_timeout_ms)),
        MAX_SYNTHETIC_LINE_BYTES,
    ) {
        Ok(request) => request,
        Err(err) => {
            let _ = write_json_line(&mut downstream, &SyntheticConnectResponse::error(&err));
            return Err(err);
        }
    };

    let destination = match AddressSpec::parse(&request.destination) {
        Ok(destination) => destination,
        Err(err) => {
            let _ = write_json_line(&mut downstream, &SyntheticConnectResponse::error(&err));
            return Err(err);
        }
    };

    let connect_timeout_ms = request
        .connect_timeout_ms
        .unwrap_or(config.connect_timeout_ms)
        .max(1);
    let connect_timeout = Duration::from_millis(connect_timeout_ms);

    let upstream = match connect_upstream(&request, &destination, config, connect_timeout) {
        Ok(upstream) => upstream,
        Err(err) => {
            let _ = write_json_line(&mut downstream, &SyntheticConnectResponse::error(&err));
            return Err(err);
        }
    };

    write_json_line(
        &mut downstream,
        &SyntheticConnectResponse::ok(request.upstream.as_str(), &destination.to_display_string()),
    )?;

    relay_bidirectional(downstream, upstream)
}

fn format_wfp_request_label(request: &WfpRedirectRequest) -> String {
    format!(
        "pid={} local_port={} destination={} upstream={} rule_tag=0x{:08X} priority={} redirect_records_len={}",
        request.process_id,
        request.local_port,
        request.destination.to_display_string(),
        request.upstream.as_str(),
        request.rule_tag,
        request.priority,
        request.redirect_records_len
    )
}

fn connect_upstream(
    request: &SyntheticConnectRequest,
    destination: &AddressSpec,
    config: &ServerConfig,
    connect_timeout: Duration,
) -> Result<TcpStream, String> {
    match request.upstream {
        UpstreamMode::Direct => destination.connect_direct(connect_timeout),
        UpstreamMode::Socks5 => {
            let socks5_server = request
                .socks5_server
                .clone()
                .or_else(|| config.default_socks5.clone())
                .ok_or_else(|| {
                    "SOCKS5 upstream requested but no SOCKS5 server configured".to_string()
                })?;
            connect_via_socks5(&socks5_server, destination, connect_timeout)
        }
    }
}

fn connect_wfp_upstream(
    request: &WfpRedirectRequest,
    config: &ServerConfig,
    connect_timeout: Duration,
) -> Result<TcpStream, String> {
    match request.upstream {
        UpstreamMode::Direct => request.destination.connect_direct(connect_timeout),
        UpstreamMode::Socks5 => {
            let socks5_server = config.default_socks5.clone().ok_or_else(|| {
                "WFP redirect requested SOCKS5 upstream but today-redir default_socks5 is not configured"
                    .to_string()
            })?;
            connect_via_socks5(&socks5_server, &request.destination, connect_timeout)
        }
    }
}
