use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc,
    Arc, OnceLock,
};
use std::time::{SystemTime, UNIX_EPOCH};
use std::time::Duration;

use crate::ipc::{request_named_pipe, serve_named_pipe_until_stopped, IpcRequest};
use crate::driver::{
    clear_driver_redirect_target, configure_driver_redirect_target, DriverRedirectUpstreamMode,
};
use crate::redir::global_supervisor;
use crate::paths::{APP_DIR_NAME, SERVICE_NAME};
use crate::runtime::RuntimeState;
use crate::singbox::global_supervisor as global_singbox_supervisor;
use crate::watchdog::spawn_watchdog;
use crate::wfp::{apply_wfp_baseline, remove_wfp_baseline};

#[derive(Debug, Clone)]
struct ServiceConfig {
    policy_path: Option<PathBuf>,
    pipe_name: Option<String>,
    singbox_exe_path: Option<PathBuf>,
    redir_exe_path: Option<PathBuf>,
    redir_listen: Option<String>,
}

static SERVICE_CONFIG: OnceLock<ServiceConfig> = OnceLock::new();

pub(crate) fn service_log(message: &str) {
    let program_data_root = std::env::var_os("PROGRAMDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    let log_path = program_data_root.join(APP_DIR_NAME).join("today-policy-svc.log");
    if let Some(parent) = log_path.parent() {
        let _ = fs::create_dir_all(parent);
    }

    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis())
        .unwrap_or_default();

    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(log_path) {
        let _ = writeln!(file, "{timestamp} {message}");
    }
}

#[cfg(windows)]
pub fn run_service_dispatcher(
    policy_path: Option<PathBuf>,
    pipe_name: Option<String>,
    singbox_exe_path: Option<PathBuf>,
    redir_exe_path: Option<PathBuf>,
    redir_listen: Option<String>,
) -> Result<(), String> {
    let _ = SERVICE_CONFIG.set(ServiceConfig {
        policy_path,
        pipe_name,
        singbox_exe_path,
        redir_exe_path,
        redir_listen,
    });
    windows_impl::run_service_dispatcher()
}

#[cfg(not(windows))]
pub fn run_service_dispatcher(
    _policy_path: Option<PathBuf>,
    _pipe_name: Option<String>,
    _singbox_exe_path: Option<PathBuf>,
    _redir_exe_path: Option<PathBuf>,
    _redir_listen: Option<String>,
) -> Result<(), String> {
    Err("windows service mode is only supported on Windows".to_string())
}

#[cfg(windows)]
mod windows_impl {
    use std::ffi::OsString;
    use std::thread;

    use windows_service::define_windows_service;
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{
        self, ServiceControlHandlerResult, ServiceStatusHandle,
    };
    use windows_service::service_dispatcher;

    use super::*;

    define_windows_service!(ffi_service_main, service_main);

    pub fn run_service_dispatcher() -> Result<(), String> {
        service_dispatcher::start(SERVICE_NAME, ffi_service_main)
            .map_err(|e| format!("failed to start service dispatcher: {e}"))
    }

    fn service_main(_arguments: Vec<OsString>) {
        service_log("service_main: entered");
        if let Err(err) = run_service() {
            service_log(&format!("service_main: error: {err}"));
            eprintln!("today-policy-svc service error: {err}");
        }
    }

    fn run_service() -> Result<(), String> {
        service_log("run_service: begin");
        let stop_flag = Arc::new(AtomicBool::new(false));
        let (stop_tx, stop_rx) = mpsc::channel::<()>();
        let stop_flag_for_handler = stop_flag.clone();

        let status_handle = service_control_handler::register(
            SERVICE_NAME,
            move |control_event| match control_event {
                ServiceControl::Stop => {
                    stop_flag_for_handler.store(true, Ordering::SeqCst);
                    let _ = stop_tx.send(());
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            },
        )
        .map_err(|e| format!("failed to register service control handler: {e}"))?;
        service_log("run_service: control handler registered");

        let result = (|| {
            set_status(
                &status_handle,
                ServiceState::StartPending,
                ServiceControlAccept::empty(),
            )?;
            service_log("run_service: status=start_pending");

            let config = SERVICE_CONFIG.get().cloned().unwrap_or(ServiceConfig {
                policy_path: None,
                pipe_name: None,
                singbox_exe_path: None,
                redir_exe_path: None,
                redir_listen: None,
            });
            service_log("run_service: loading runtime");
            let runtime = RuntimeState::load(
                config.policy_path,
                config.pipe_name,
                config.singbox_exe_path,
                config.redir_exe_path,
                config.redir_listen,
            )?;
            service_log(&format!("run_service: runtime loaded pipe={}", runtime.pipe_name()));
            let expected_socks5 = runtime.redir_launch_plan().config.default_socks5.clone();
            let singbox_supervisor =
                global_singbox_supervisor(runtime.singbox_launch_plan(expected_socks5.clone()));
            service_log("run_service: sing-box supervisor ready");
            if expected_socks5.is_some() {
                let mut singbox_guard = singbox_supervisor
                    .lock()
                    .map_err(|_| "sing-box supervisor mutex is poisoned".to_string())?;
                service_log("run_service: ensuring sing-box readiness");
                singbox_guard.ensure_ready()?;
                let singbox_snapshot = singbox_guard.snapshot();
                service_log(&format!(
                    "run_service: sing-box ready running={} owned={} socks5_reachable={} pid={}",
                    singbox_snapshot.running,
                    singbox_snapshot.owned_by_service,
                    singbox_snapshot.socks5_reachable,
                    singbox_snapshot.process_id.unwrap_or_default()
                ));
            }
            let redir_supervisor = global_supervisor(runtime.redir_launch_plan());
            service_log("run_service: redir supervisor ready");
            {
                let mut guard = redir_supervisor
                    .lock()
                    .map_err(|_| "today-redir supervisor mutex is poisoned".to_string())?;
                service_log("run_service: starting today-redir");
                guard.start()?;
                let snapshot = guard.snapshot();
                if let Some(process_id) = snapshot.process_id {
                    let upstream_mode = if snapshot.default_socks5.is_some() {
                        DriverRedirectUpstreamMode::Socks5
                    } else {
                        DriverRedirectUpstreamMode::Direct
                    };
                    service_log(&format!(
                        "run_service: configuring redirect target pid={} listen={} upstream={}",
                        process_id,
                        snapshot.listen,
                        match upstream_mode {
                            DriverRedirectUpstreamMode::Direct => "direct",
                            DriverRedirectUpstreamMode::Socks5 => "socks5",
                        }
                    ));
                    configure_driver_redirect_target(process_id, &snapshot.listen, upstream_mode)?;
                    service_log("run_service: redirect target configured");
                } else {
                    return Err("today-redir started but did not expose a process id".to_string());
                }
            }
            service_log("run_service: today-redir started");
            service_log("run_service: applying wfp baseline");
            apply_wfp_baseline(runtime.policy_document())?;
            service_log("run_service: wfp baseline applied");
            let watchdog_thread = spawn_watchdog(runtime.clone(), stop_flag.clone());
            service_log("run_service: watchdog thread spawned");
            let pipe_name = runtime.pipe_name().to_string();
            let server_stop_flag = stop_flag.clone();
            let server_thread = thread::spawn(move || {
                serve_named_pipe_until_stopped(runtime, "windows_service", server_stop_flag)
            });
            service_log("run_service: pipe server thread spawned");

            set_status(
                &status_handle,
                ServiceState::Running,
                ServiceControlAccept::STOP,
            )?;
            service_log("run_service: status=running");

            let _ = stop_rx.recv();
            service_log("run_service: stop requested");
            set_status(
                &status_handle,
                ServiceState::StopPending,
                ServiceControlAccept::empty(),
            )?;
            service_log("run_service: status=stop_pending");

            let _ = request_named_pipe(&pipe_name, &IpcRequest::GetStatus, 250);
            service_log("run_service: pipe wakeup requested");

            service_log("run_service: joining watchdog");
            if watchdog_thread.join().is_err() {
                service_log("run_service: watchdog thread panicked");
            }

            service_log("run_service: removing wfp baseline");
            match remove_wfp_baseline() {
                Ok(_) => service_log("run_service: wfp baseline removed"),
                Err(err) => {
                    service_log(&format!("run_service: failed to remove wfp baseline: {err}"))
                }
            }
            service_log("run_service: clearing redirect target");
            match clear_driver_redirect_target() {
                Ok(_) => service_log("run_service: redirect target cleared"),
                Err(err) => {
                    service_log(&format!("run_service: failed to clear redirect target: {err}"))
                }
            }
            if let Ok(mut guard) = redir_supervisor.lock() {
                service_log("run_service: stopping today-redir");
                let _ = guard.stop();
            }
            service_log("run_service: today-redir stop requested");
            if let Ok(mut guard) = singbox_supervisor.lock() {
                service_log("run_service: stopping sing-box if owned");
                let _ = guard.stop();
            }
            service_log("run_service: sing-box stop requested");

            match server_thread.join() {
                Ok(server_result) => server_result?,
                Err(_) => return Err("pipe server thread panicked".to_string()),
            }
            service_log("run_service: pipe server joined");

            set_status(
                &status_handle,
                ServiceState::Stopped,
                ServiceControlAccept::empty(),
            )?;
            service_log("run_service: status=stopped");
            Ok(())
        })();

        if let Err(err) = &result {
            let _ = set_status(
                &status_handle,
                ServiceState::Stopped,
                ServiceControlAccept::empty(),
            );
            service_log(&format!("run_service: forced status=stopped after error: {err}"));
        }

        result
    }

    fn set_status(
        status_handle: &ServiceStatusHandle,
        current_state: ServiceState,
        controls_accepted: ServiceControlAccept,
    ) -> Result<(), String> {
        let status = ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state,
            controls_accepted,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::from_secs(5),
            process_id: None,
        };
        status_handle
            .set_service_status(status)
            .map_err(|e| format!("failed to update service status: {e}"))
    }
}
