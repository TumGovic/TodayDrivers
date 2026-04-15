use std::net::TcpStream;
use std::time::Duration;
use std::{io::Read, io::Write};

use serde::{de::DeserializeOwned, Deserialize, Serialize};

pub const MAX_SYNTHETIC_LINE_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamMode {
    Direct,
    Socks5,
}

impl UpstreamMode {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "direct" => Ok(Self::Direct),
            "socks5" => Ok(Self::Socks5),
            _ => Err(format!("unsupported upstream mode: {value}")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Socks5 => "socks5",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyntheticConnectRequest {
    pub destination: String,
    #[serde(default)]
    pub upstream: UpstreamMode,
    #[serde(default)]
    pub socks5_server: Option<String>,
    #[serde(default)]
    pub connect_timeout_ms: Option<u64>,
    #[serde(default)]
    pub trace_id: Option<String>,
}

impl Default for UpstreamMode {
    fn default() -> Self {
        Self::Direct
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyntheticConnectResponse {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connected_via: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination: Option<String>,
}

impl SyntheticConnectResponse {
    pub fn ok(connected_via: &str, destination: &str) -> Self {
        Self {
            status: "ok".to_string(),
            message: None,
            connected_via: Some(connected_via.to_string()),
            destination: Some(destination.to_string()),
        }
    }

    pub fn error(message: impl Into<String>) -> Self {
        Self {
            status: "error".to_string(),
            message: Some(message.into()),
            connected_via: None,
            destination: None,
        }
    }
}

pub fn read_json_line<T: DeserializeOwned>(
    stream: &mut TcpStream,
    timeout: Option<Duration>,
    max_bytes: usize,
) -> Result<T, String> {
    if let Some(timeout) = timeout {
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|e| e.to_string())?;
    }

    let mut bytes = Vec::with_capacity(256);
    loop {
        let mut byte = [0_u8; 1];
        let count = stream.read(&mut byte).map_err(|e| e.to_string())?;
        if count == 0 {
            return Err("peer closed connection before newline-delimited JSON".to_string());
        }

        if byte[0] == b'\n' {
            break;
        }

        if bytes.len() >= max_bytes {
            return Err(format!("synthetic metadata exceeds {} bytes", max_bytes));
        }

        bytes.push(byte[0]);
    }

    if timeout.is_some() {
        stream.set_read_timeout(None).map_err(|e| e.to_string())?;
    }

    let line = String::from_utf8(bytes).map_err(|e| e.to_string())?;
    let line = line.trim_end_matches('\r');
    serde_json::from_str(line).map_err(|e| e.to_string())
}

pub fn write_json_line<T: Serialize>(stream: &mut TcpStream, value: &T) -> Result<(), String> {
    let text = serde_json::to_string(value).map_err(|e| e.to_string())?;
    stream
        .write_all(text.as_bytes())
        .and_then(|_| stream.write_all(b"\n"))
        .and_then(|_| stream.flush())
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::{SyntheticConnectResponse, UpstreamMode};

    #[test]
    fn upstream_mode_parse_supports_expected_values() {
        assert_eq!(UpstreamMode::parse("direct").unwrap(), UpstreamMode::Direct);
        assert_eq!(UpstreamMode::parse("socks5").unwrap(), UpstreamMode::Socks5);
        assert!(UpstreamMode::parse("invalid").is_err());
    }

    #[test]
    fn response_error_is_serializable() {
        let response = SyntheticConnectResponse::error("boom");
        let text = serde_json::to_string(&response).unwrap();
        assert!(text.contains("\"status\":\"error\""));
        assert!(text.contains("\"boom\""));
    }
}
