mod driver;
mod ipc;
mod legacy_bridge;
mod paths;
mod policy;
mod redir;
mod runtime;
mod service;
mod singbox;
mod watchdog;
mod wfp;
mod wfp_policy;

use std::path::PathBuf;

use ipc::{
    handle_request, request_named_pipe, serve_named_pipe, serve_stdio, IpcRequest, IpcResponse,
};
use paths::DEFAULT_PIPE_NAME;
use redir::global_supervisor;
use redir::ManagedRedirConfig;
use runtime::RuntimeState;
use wfp::{apply_wfp_baseline, query_wfp_baseline_status, remove_wfp_baseline};

enum Command {
    Status,
    PrintPaths,
    ServeStdio,
    ServePipe,
    PipeStatus,
    PipeWfpStatus,
    PipeApplyWfpBaseline,
    PipeRemoveWfpBaseline,
    PipeGetRedirConfig,
    PipeApplyRedirConfig,
    PipeStartRedir,
    PipeStopRedir,
    PipeRestartRedir,
    PipeReloadRedirConfig,
    PipeStartSingbox,
    PipeStopSingbox,
    PipeRestartSingbox,
    WfpStatus,
    ApplyWfpBaseline,
    RemoveWfpBaseline,
    WriteDefaultPolicy,
    ServiceRun,
}

struct CliArgs {
    command: Command,
    policy_path: Option<PathBuf>,
    pipe_name: Option<String>,
    singbox_exe_path: Option<PathBuf>,
    redir_exe_path: Option<PathBuf>,
    redir_listen: Option<String>,
    config_listen: Option<String>,
    config_default_socks5: Option<String>,
    clear_config_default_socks5: bool,
    config_connect_timeout_ms: Option<u64>,
    config_header_timeout_ms: Option<u64>,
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
        Command::Status => {
            let runtime = RuntimeState::load(
                args.policy_path,
                args.pipe_name,
                args.singbox_exe_path,
                args.redir_exe_path,
                args.redir_listen,
            )?;
            print_json(&runtime.status_snapshot_with_mode("console_scaffold"))
        }
        Command::PrintPaths => {
            let runtime = RuntimeState::load(
                args.policy_path,
                args.pipe_name,
                args.singbox_exe_path,
                args.redir_exe_path,
                args.redir_listen,
            )?;
            print_json(&runtime.status_snapshot_with_mode("console_scaffold"))
        }
        Command::ServeStdio => {
            let runtime = RuntimeState::load(
                args.policy_path,
                args.pipe_name,
                args.singbox_exe_path,
                args.redir_exe_path,
                args.redir_listen,
            )?;
            let _ = global_supervisor(runtime.redir_launch_plan());
            serve_stdio(move |request| handle_request(request, &runtime, "stdio_scaffold"))
        }
        Command::ServePipe => {
            let runtime = RuntimeState::load(
                args.policy_path,
                args.pipe_name,
                args.singbox_exe_path,
                args.redir_exe_path,
                args.redir_listen,
            )?;
            let _ = global_supervisor(runtime.redir_launch_plan());
            serve_named_pipe(runtime, "pipe_server")
        }
        Command::PipeStatus => {
            send_pipe_request(args.pipe_name, IpcRequest::GetStatus)
        }
        Command::PipeWfpStatus => send_pipe_request(args.pipe_name, IpcRequest::GetWfpStatus),
        Command::PipeApplyWfpBaseline => {
            send_pipe_request(args.pipe_name, IpcRequest::ApplyWfpBaseline)
        }
        Command::PipeRemoveWfpBaseline => {
            send_pipe_request(args.pipe_name, IpcRequest::RemoveWfpBaseline)
        }
        Command::PipeGetRedirConfig => send_pipe_request(args.pipe_name, IpcRequest::GetRedirConfig),
        Command::PipeApplyRedirConfig => {
            let pipe_name = resolve_pipe_name(args.pipe_name.clone());
            let base_config = read_redir_config_from_pipe(&pipe_name)?;
            let request = IpcRequest::ApplyRedirConfig {
                config: build_redir_config_from_args(&args, base_config)?,
            };
            let response = request_named_pipe(&pipe_name, &request, 3000)?;
            print_json(&response)
        }
        Command::PipeStartRedir => send_pipe_request(args.pipe_name, IpcRequest::StartRedir),
        Command::PipeStopRedir => send_pipe_request(args.pipe_name, IpcRequest::StopRedir),
        Command::PipeRestartRedir => send_pipe_request(args.pipe_name, IpcRequest::RestartRedir),
        Command::PipeReloadRedirConfig => {
            send_pipe_request(args.pipe_name, IpcRequest::ReloadRedirConfig)
        }
        Command::PipeStartSingbox => send_pipe_request(args.pipe_name, IpcRequest::StartSingbox),
        Command::PipeStopSingbox => send_pipe_request(args.pipe_name, IpcRequest::StopSingbox),
        Command::PipeRestartSingbox => send_pipe_request(args.pipe_name, IpcRequest::RestartSingbox),
        Command::WfpStatus => print_json(&query_wfp_baseline_status()?),
        Command::ApplyWfpBaseline => {
            let runtime = RuntimeState::load(
                args.policy_path,
                args.pipe_name,
                args.singbox_exe_path,
                args.redir_exe_path,
                args.redir_listen,
            )?;
            print_json(&apply_wfp_baseline(runtime.policy_document())?)
        }
        Command::RemoveWfpBaseline => print_json(&remove_wfp_baseline()?),
        Command::WriteDefaultPolicy => {
            let mut runtime = RuntimeState::load(
                args.policy_path,
                args.pipe_name,
                args.singbox_exe_path,
                args.redir_exe_path,
                args.redir_listen,
            )?;
            runtime.write_bootstrap_policy()?;
            print_json(&runtime.status_snapshot_with_mode("console_scaffold"))
        }
        Command::ServiceRun => {
            service::run_service_dispatcher(
                args.policy_path,
                args.pipe_name,
                args.singbox_exe_path,
                args.redir_exe_path,
                args.redir_listen,
            )?;
            Ok(())
        }
    }
}

fn send_pipe_request(pipe_name_override: Option<String>, request: IpcRequest) -> Result<(), String> {
    let pipe_name = resolve_pipe_name(pipe_name_override);
    let response = request_named_pipe(&pipe_name, &request, 3000)?;
    print_json(&response)
}

fn resolve_pipe_name(pipe_name_override: Option<String>) -> String {
    pipe_name_override.unwrap_or_else(|| DEFAULT_PIPE_NAME.to_string())
}

fn read_redir_config_from_pipe(pipe_name: &str) -> Result<ManagedRedirConfig, String> {
    match request_named_pipe(pipe_name, &IpcRequest::GetRedirConfig, 3000)? {
        IpcResponse::RedirConfig { config } => Ok(config),
        IpcResponse::Error { message } => Err(message),
        other => Err(format!(
            "unexpected response while loading redir config: {}",
            describe_response(&other)
        )),
    }
}

fn build_redir_config_from_args(
    args: &CliArgs,
    mut config: ManagedRedirConfig,
) -> Result<ManagedRedirConfig, String> {
    if let Some(listen) = args.config_listen.clone() {
        config.listen = listen;
    }
    if let Some(default_socks5) = args.config_default_socks5.clone() {
        config.default_socks5 = Some(default_socks5);
    }
    if args.clear_config_default_socks5 {
        config.default_socks5 = None;
    }
    if let Some(connect_timeout_ms) = args.config_connect_timeout_ms {
        config.connect_timeout_ms = connect_timeout_ms;
    }
    if let Some(header_timeout_ms) = args.config_header_timeout_ms {
        config.header_timeout_ms = header_timeout_ms;
    }

    if args.config_listen.is_none()
        && args.config_default_socks5.is_none()
        && !args.clear_config_default_socks5
        && args.config_connect_timeout_ms.is_none()
        && args.config_header_timeout_ms.is_none()
    {
        return Err(
            "pipe-apply-redir-config requires at least one --config-* override".to_string(),
        );
    }

    config.validate()?;
    Ok(config)
}

fn describe_response(response: &IpcResponse) -> &'static str {
    match response {
        IpcResponse::Status { .. } => "status",
        IpcResponse::WfpStatus { .. } => "wfp_status",
        IpcResponse::RedirConfig { .. } => "redir_config",
        IpcResponse::Ack { .. } => "ack",
        IpcResponse::Error { .. } => "error",
    }
}

fn print_json<T: serde::Serialize>(value: &T) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    println!("{text}");
    Ok(())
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

fn parse_args(args: impl Iterator<Item = String>) -> Result<CliArgs, String> {
    let mut command = None;
    let mut policy_path = None;
    let mut pipe_name = None;
    let mut singbox_exe_path = None;
    let mut redir_exe_path = None;
    let mut redir_listen = None;
    let mut config_listen = None;
    let mut config_default_socks5 = None;
    let mut clear_config_default_socks5 = false;
    let mut config_connect_timeout_ms = None;
    let mut config_header_timeout_ms = None;
    let mut pending_flag: Option<String> = None;

    for arg in args {
        if let Some(flag) = pending_flag.take() {
            match flag.as_str() {
                "--policy-path" => {
                    policy_path = Some(PathBuf::from(arg));
                    continue;
                }
                "--pipe-name" => {
                    pipe_name = Some(arg);
                    continue;
                }
                "--singbox-exe-path" => {
                    singbox_exe_path = Some(PathBuf::from(arg));
                    continue;
                }
                "--redir-exe-path" => {
                    redir_exe_path = Some(PathBuf::from(arg));
                    continue;
                }
                "--redir-listen" => {
                    redir_listen = Some(arg);
                    continue;
                }
                "--config-listen" => {
                    config_listen = Some(arg);
                    continue;
                }
                "--config-default-socks5" => {
                    config_default_socks5 = Some(arg);
                    continue;
                }
                "--config-connect-timeout-ms" => {
                    config_connect_timeout_ms = Some(parse_u64_flag(&flag, &arg)?);
                    continue;
                }
                "--config-header-timeout-ms" => {
                    config_header_timeout_ms = Some(parse_u64_flag(&flag, &arg)?);
                    continue;
                }
                _ => return Err(format!("unsupported flag: {flag}")),
            }
        }

        match arg.as_str() {
            "status" => command = Some(Command::Status),
            "print-paths" => command = Some(Command::PrintPaths),
            "serve-stdio" => command = Some(Command::ServeStdio),
            "serve-pipe" => command = Some(Command::ServePipe),
            "pipe-status" => command = Some(Command::PipeStatus),
            "pipe-wfp-status" => command = Some(Command::PipeWfpStatus),
            "pipe-apply-wfp-baseline" => command = Some(Command::PipeApplyWfpBaseline),
            "pipe-remove-wfp-baseline" => command = Some(Command::PipeRemoveWfpBaseline),
            "pipe-get-redir-config" => command = Some(Command::PipeGetRedirConfig),
            "pipe-apply-redir-config" => command = Some(Command::PipeApplyRedirConfig),
            "pipe-start-redir" => command = Some(Command::PipeStartRedir),
            "pipe-stop-redir" => command = Some(Command::PipeStopRedir),
            "pipe-restart-redir" => command = Some(Command::PipeRestartRedir),
            "pipe-reload-redir-config" => command = Some(Command::PipeReloadRedirConfig),
            "pipe-start-singbox" => command = Some(Command::PipeStartSingbox),
            "pipe-stop-singbox" => command = Some(Command::PipeStopSingbox),
            "pipe-restart-singbox" => command = Some(Command::PipeRestartSingbox),
            "wfp-status" => command = Some(Command::WfpStatus),
            "apply-wfp-baseline" => command = Some(Command::ApplyWfpBaseline),
            "remove-wfp-baseline" => command = Some(Command::RemoveWfpBaseline),
            "write-default-policy" => command = Some(Command::WriteDefaultPolicy),
            "service-run" => command = Some(Command::ServiceRun),
            "--policy-path" => pending_flag = Some(arg),
            "--pipe-name" => pending_flag = Some(arg),
            "--singbox-exe-path" => pending_flag = Some(arg),
            "--redir-exe-path" => pending_flag = Some(arg),
            "--redir-listen" => pending_flag = Some(arg),
            "--config-listen" => pending_flag = Some(arg),
            "--config-default-socks5" => pending_flag = Some(arg),
            "--config-connect-timeout-ms" => pending_flag = Some(arg),
            "--config-header-timeout-ms" => pending_flag = Some(arg),
            "--clear-config-default-socks5" => clear_config_default_socks5 = true,
            "--help" | "-h" => return Err(help_text()),
            _ => return Err(format!("unknown argument: {arg}\n\n{}", help_text())),
        }
    }

    if let Some(flag) = pending_flag {
        return Err(format!("missing value for flag: {flag}"));
    }

    let command = command.unwrap_or(Command::Status);
    Ok(CliArgs {
        command,
        policy_path,
        pipe_name,
        singbox_exe_path,
        redir_exe_path,
        redir_listen,
        config_listen,
        config_default_socks5,
        clear_config_default_socks5,
        config_connect_timeout_ms,
        config_header_timeout_ms,
    })
}

fn help_text() -> String {
    [
        "today-policy-svc commands:",
        "  status [--policy-path <path>] [--pipe-name <name>]",
        "  print-paths [--policy-path <path>] [--pipe-name <name>]",
        "  serve-stdio [--policy-path <path>] [--pipe-name <name>]",
        "  serve-pipe [--policy-path <path>] [--pipe-name <name>]",
        "  pipe-status [--policy-path <path>] [--pipe-name <name>]",
        "  pipe-wfp-status [--pipe-name <name>]",
        "  pipe-apply-wfp-baseline [--pipe-name <name>]",
        "  pipe-remove-wfp-baseline [--pipe-name <name>]",
        "  pipe-get-redir-config [--policy-path <path>] [--pipe-name <name>]",
        "  pipe-apply-redir-config [--policy-path <path>] [--pipe-name <name>] [--config-listen <addr>] [--config-default-socks5 <addr>] [--clear-config-default-socks5] [--config-connect-timeout-ms <ms>] [--config-header-timeout-ms <ms>]",
        "  pipe-start-redir [--policy-path <path>] [--pipe-name <name>]",
        "  pipe-stop-redir [--policy-path <path>] [--pipe-name <name>]",
        "  pipe-restart-redir [--policy-path <path>] [--pipe-name <name>]",
        "  pipe-reload-redir-config [--policy-path <path>] [--pipe-name <name>]",
        "  pipe-start-singbox [--policy-path <path>] [--pipe-name <name>] [--singbox-exe-path <path>]",
        "  pipe-stop-singbox [--policy-path <path>] [--pipe-name <name>] [--singbox-exe-path <path>]",
        "  pipe-restart-singbox [--policy-path <path>] [--pipe-name <name>] [--singbox-exe-path <path>]",
        "  wfp-status",
        "  apply-wfp-baseline",
        "  remove-wfp-baseline",
        "  write-default-policy [--policy-path <path>] [--pipe-name <name>]",
        "  service-run [--policy-path <path>] [--pipe-name <name>] [--singbox-exe-path <path>] [--redir-exe-path <path>] [--redir-listen <addr>]",
    ]
    .join("\n")
}
