use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::time::Duration;

use crate::protocol::{
    read_json_line, write_json_line, SyntheticConnectRequest, SyntheticConnectResponse,
    MAX_SYNTHETIC_LINE_BYTES,
};
use crate::transport::AddressSpec;

pub fn run_demo_http_server(listen: &str, body: &str) -> Result<(), String> {
    let listener = TcpListener::bind(listen).map_err(|e| e.to_string())?;
    println!("today-redir demo-http listening on {listen}");
    for inbound in listener.incoming() {
        match inbound {
            Ok(stream) => {
                if let Err(err) = handle_demo_http_connection(stream, body) {
                    eprintln!("today-redir demo-http connection failed: {err}");
                }
            }
            Err(err) => eprintln!("today-redir demo-http accept error: {err}"),
        }
    }
    Ok(())
}

pub fn run_http_get(
    proxy: &str,
    request: SyntheticConnectRequest,
    path: &str,
    host_header_override: Option<&str>,
    header_timeout_ms: u64,
) -> Result<(), String> {
    let proxy_address = AddressSpec::parse(proxy)?;
    let timeout = Duration::from_millis(header_timeout_ms.max(1));
    let mut stream = proxy_address.connect_direct(timeout)?;

    write_json_line(&mut stream, &request)?;
    let response = read_json_line::<SyntheticConnectResponse>(
        &mut stream,
        Some(timeout),
        MAX_SYNTHETIC_LINE_BYTES,
    )?;
    if response.status != "ok" {
        return Err(response
            .message
            .unwrap_or_else(|| "today-redir returned an unspecified error".to_string()));
    }

    let target = AddressSpec::parse(&request.destination)?;
    let host_header = host_header_override
        .map(|value| value.to_string())
        .unwrap_or_else(|| target.host_for_http());
    let request_text =
        format!("GET {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(request_text.as_bytes())
        .and_then(|_| stream.flush())
        .map_err(|e| e.to_string())?;

    let mut response_text = String::new();
    stream
        .read_to_string(&mut response_text)
        .map_err(|e| e.to_string())?;
    print!("{response_text}");
    Ok(())
}

fn handle_demo_http_connection(mut stream: TcpStream, body: &str) -> Result<(), String> {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .and_then(|_| stream.set_write_timeout(Some(Duration::from_secs(5))))
        .map_err(|e| e.to_string())?;

    let mut buffer = Vec::with_capacity(512);
    let mut chunk = [0_u8; 256];
    while !buffer.windows(4).any(|window| window == b"\r\n\r\n") {
        let read = stream.read(&mut chunk).map_err(|e| e.to_string())?;
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.len() > MAX_SYNTHETIC_LINE_BYTES {
            return Err("demo-http request headers are too large".to_string());
        }
    }

    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\n{}",
        body.len(),
        body
    );
    stream
        .write_all(response.as_bytes())
        .and_then(|_| stream.flush())
        .map_err(|e| e.to_string())?;
    let _ = stream.shutdown(Shutdown::Both);
    Ok(())
}
