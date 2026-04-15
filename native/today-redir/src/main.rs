mod demo;
mod protocol;
mod relay;
mod server;
mod socks5;
mod transport;
mod udp_driver;
mod udp_proxy;
mod wfp_redirect;

use std::path::{Path, PathBuf};

use demo::{run_demo_http_server, run_http_get};
use protocol::{SyntheticConnectRequest, UpstreamMode};
use server::{serve, ServerConfig};

enum Command {
    Serve,
    DemoHttp,
    HttpGet,
    PrintExampleHeader,
}

struct CliArgs {
    command: Command,
    config_path: Option<PathBuf>,
    listen: String,
    default_socks5: Option<String>,
    connect_timeout_ms: u64,
    header_timeout_ms: u64,
    demo_body: String,
    proxy: Option<String>,
    target: String,
    upstream: UpstreamMode,
    socks5_server: Option<String>,
    path: String,
    host_header: Option<String>,
}

fn main() {
    if let Err(err) = run() {
        eprintln!("{err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args = parse_args(std::env::args().skip(1))?;
    match args.command {
        Command::Serve => {
            let config = if let Some(config_path) = args.config_path {
                ServerConfig::load_from_path(&config_path)?
            } else {
                ServerConfig {
                    listen: args.listen,
                    default_socks5: args.default_socks5,
                    connect_timeout_ms: args.connect_timeout_ms,
                    header_timeout_ms: args.header_timeout_ms,
                }
            };
            serve(config)
        }
        Command::DemoHttp => run_demo_http_server(&args.listen, &args.demo_body),
        Command::HttpGet => {
            let proxy = args
                .proxy
                .ok_or_else(|| "missing required flag: --proxy".to_string())?;
            run_http_get(
                &proxy,
                SyntheticConnectRequest {
                    destination: args.target.clone(),
                    upstream: args.upstream,
                    socks5_server: args.socks5_server,
                    connect_timeout_ms: Some(args.connect_timeout_ms),
                    trace_id: Some("http_get_smoke".to_string()),
                },
                &args.path,
                args.host_header.as_deref(),
                args.header_timeout_ms,
            )
        }
        Command::PrintExampleHeader => {
            let request = SyntheticConnectRequest {
                destination: args.target,
                upstream: args.upstream,
                socks5_server: args.socks5_server.or(args.default_socks5),
                connect_timeout_ms: Some(args.connect_timeout_ms),
                trace_id: Some("example".to_string()),
            };
            let text = serde_json::to_string_pretty(&request).map_err(|e| e.to_string())?;
            println!("{text}");
            Ok(())
        }
    }
}

fn parse_args(args: impl Iterator<Item = String>) -> Result<CliArgs, String> {
    let mut cli = CliArgs {
        command: Command::Serve,
        config_path: None,
        listen: "127.0.0.1:19090".to_string(),
        default_socks5: None,
        connect_timeout_ms: 5_000,
        header_timeout_ms: 3_000,
        demo_body: "today-redir-ok".to_string(),
        proxy: None,
        target: "example.com:443".to_string(),
        upstream: UpstreamMode::Direct,
        socks5_server: None,
        path: "/".to_string(),
        host_header: None,
    };

    let mut pending_flag: Option<String> = None;

    for arg in args {
        if let Some(flag) = pending_flag.take() {
            match flag.as_str() {
                "--config-path" => {
                    cli.config_path = Some(PathBuf::from(arg));
                    continue;
                }
                "--listen" => {
                    cli.listen = arg;
                    continue;
                }
                "--default-socks5" => {
                    cli.default_socks5 = Some(arg);
                    continue;
                }
                "--connect-timeout-ms" => {
                    cli.connect_timeout_ms = parse_u64_flag(&flag, &arg)?;
                    continue;
                }
                "--header-timeout-ms" => {
                    cli.header_timeout_ms = parse_u64_flag(&flag, &arg)?;
                    continue;
                }
                "--body" => {
                    cli.demo_body = arg;
                    continue;
                }
                "--proxy" => {
                    cli.proxy = Some(arg);
                    continue;
                }
                "--target" => {
                    cli.target = arg;
                    continue;
                }
                "--upstream" => {
                    cli.upstream = UpstreamMode::parse(&arg)?;
                    continue;
                }
                "--socks5" => {
                    cli.socks5_server = Some(arg);
                    continue;
                }
                "--path" => {
                    cli.path = normalize_http_path(&arg);
                    continue;
                }
                "--host" => {
                    cli.host_header = Some(arg);
                    continue;
                }
                _ => return Err(format!("unsupported flag: {flag}")),
            }
        }

        match arg.as_str() {
            "serve" => cli.command = Command::Serve,
            "demo-http" => cli.command = Command::DemoHttp,
            "http-get" => cli.command = Command::HttpGet,
            "print-example-header" => cli.command = Command::PrintExampleHeader,
            "--config-path"
            | "--listen"
            | "--default-socks5"
            | "--connect-timeout-ms"
            | "--header-timeout-ms"
            | "--body"
            | "--proxy"
            | "--target"
            | "--upstream"
            | "--socks5"
            | "--path"
            | "--host" => pending_flag = Some(arg),
            "--help" | "-h" => return Err(help_text()),
            _ => return Err(format!("unknown argument: {arg}\n\n{}", help_text())),
        }
    }

    if let Some(flag) = pending_flag {
        return Err(format!("missing value for flag: {flag}"));
    }

    Ok(cli)
}

fn parse_u64_flag(flag: &str, value: &str) -> Result<u64, String> {
    let parsed = value
        .parse::<u64>()
        .map_err(|e| format!("invalid value for {flag}: {e}"))?;
    if parsed == 0 {
        return Err(format!("{flag} must be greater than zero"));
    }
    Ok(parsed)
}

fn normalize_http_path(path: &str) -> String {
    if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    }
}

fn help_text() -> String {
    [
        "today-redir commands:",
        "  serve [--config-path <path>] [--listen <addr>] [--default-socks5 <addr>] [--connect-timeout-ms <ms>] [--header-timeout-ms <ms>]",
        "  demo-http [--listen <addr>] [--body <text>]",
        "  http-get --proxy <addr> --target <addr> [--upstream direct|socks5] [--socks5 <addr>] [--path <http-path>] [--host <host>] [--connect-timeout-ms <ms>]",
        "  print-example-header [--target <addr>] [--upstream direct|socks5] [--socks5 <addr>] [--connect-timeout-ms <ms>]",
        "",
        "Examples:",
        "  cargo run --manifest-path native/today-redir/Cargo.toml -- serve --listen 127.0.0.1:19090",
        "  cargo run --manifest-path native/today-redir/Cargo.toml -- serve --config-path C:\\ProgramData\\TodayClient\\today-redir.json",
        "  cargo run --manifest-path native/today-redir/Cargo.toml -- demo-http --listen 127.0.0.1:19091",
        "  cargo run --manifest-path native/today-redir/Cargo.toml -- http-get --proxy 127.0.0.1:19090 --target 127.0.0.1:19091",
        "",
        "Synthetic header protocol:",
        "  the client sends a single JSON line, then switches to raw TCP payload",
        "  response is a single JSON line with status=ok or status=error",
    ]
    .join("\n")
}

#[allow(dead_code)]
fn executable_name() -> &'static str {
    if cfg!(windows) {
        "today-redir.exe"
    } else {
        "today-redir"
    }
}

#[allow(dead_code)]
fn is_executable_path(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .map(|name| name.eq_ignore_ascii_case(executable_name()))
        .unwrap_or(false)
}
