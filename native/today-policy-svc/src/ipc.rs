use std::io::{self, BufRead, Write};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use serde::{Deserialize, Serialize};

use crate::redir::{
    apply_control_action, apply_runtime_config, current_runtime_config, ManagedRedirConfig,
    RedirControlAction,
};
use crate::runtime::{RuntimeState, StatusSnapshot};
use crate::singbox::{
    apply_control_action as apply_singbox_control_action, SingboxControlAction,
};
use crate::wfp::{apply_wfp_baseline, query_wfp_baseline_status, remove_wfp_baseline, WfpBaselineStatusSnapshot};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcRequest {
    GetStatus,
    GetWfpStatus,
    ApplyWfpBaseline,
    RemoveWfpBaseline,
    GetRedirConfig,
    ApplyRedirConfig { config: ManagedRedirConfig },
    StartRedir,
    StopRedir,
    RestartRedir,
    ReloadRedirConfig,
    StartSingbox,
    StopSingbox,
    RestartSingbox,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcResponse {
    Status { status: StatusSnapshot },
    WfpStatus { wfp: WfpBaselineStatusSnapshot },
    RedirConfig { config: ManagedRedirConfig },
    Ack { action: String, status: StatusSnapshot },
    Error { message: String },
}

pub fn handle_request(request: IpcRequest, runtime: &RuntimeState, service_mode: &str) -> IpcResponse {
    match request {
        IpcRequest::GetStatus => IpcResponse::Status {
            status: runtime.status_snapshot_with_mode(service_mode),
        },
        IpcRequest::GetWfpStatus => match query_wfp_baseline_status() {
            Ok(wfp) => IpcResponse::WfpStatus { wfp },
            Err(message) => IpcResponse::Error { message },
        },
        IpcRequest::ApplyWfpBaseline => handle_apply_wfp_baseline(runtime, service_mode),
        IpcRequest::RemoveWfpBaseline => {
            handle_wfp_action(runtime, service_mode, "remove_wfp_baseline", remove_wfp_baseline)
        }
        IpcRequest::GetRedirConfig => match current_runtime_config(runtime.redir_launch_plan()) {
            Ok(config) => IpcResponse::RedirConfig { config },
            Err(message) => IpcResponse::Error { message },
        },
        IpcRequest::ApplyRedirConfig { config } => {
            handle_apply_redir_config(runtime, service_mode, config)
        }
        IpcRequest::StartRedir => handle_redir_action(runtime, service_mode, RedirControlAction::Start),
        IpcRequest::StopRedir => handle_redir_action(runtime, service_mode, RedirControlAction::Stop),
        IpcRequest::RestartRedir => {
            handle_redir_action(runtime, service_mode, RedirControlAction::Restart)
        }
        IpcRequest::ReloadRedirConfig => {
            handle_redir_action(runtime, service_mode, RedirControlAction::ReloadConfig)
        }
        IpcRequest::StartSingbox => {
            handle_singbox_action(runtime, service_mode, SingboxControlAction::Start)
        }
        IpcRequest::StopSingbox => {
            handle_singbox_action(runtime, service_mode, SingboxControlAction::Stop)
        }
        IpcRequest::RestartSingbox => {
            handle_singbox_action(runtime, service_mode, SingboxControlAction::Restart)
        }
    }
}

fn handle_apply_wfp_baseline(runtime: &RuntimeState, service_mode: &str) -> IpcResponse {
    match apply_wfp_baseline(runtime.policy_document()) {
        Ok(_) => IpcResponse::Ack {
            action: "apply_wfp_baseline".to_string(),
            status: runtime.status_snapshot_with_mode(service_mode),
        },
        Err(message) => IpcResponse::Error { message },
    }
}

fn handle_wfp_action<F>(
    runtime: &RuntimeState,
    service_mode: &str,
    action: &str,
    operation: F,
) -> IpcResponse
where
    F: FnOnce() -> Result<WfpBaselineStatusSnapshot, String>,
{
    match operation() {
        Ok(_) => IpcResponse::Ack {
            action: action.to_string(),
            status: runtime.status_snapshot_with_mode(service_mode),
        },
        Err(message) => IpcResponse::Error { message },
    }
}

fn handle_apply_redir_config(
    runtime: &RuntimeState,
    service_mode: &str,
    config: ManagedRedirConfig,
) -> IpcResponse {
    match apply_runtime_config(runtime.redir_launch_plan(), config) {
        Ok(_) => IpcResponse::Ack {
            action: "apply_redir_config".to_string(),
            status: runtime.status_snapshot_with_mode(service_mode),
        },
        Err(message) => IpcResponse::Error { message },
    }
}

fn handle_redir_action(
    runtime: &RuntimeState,
    service_mode: &str,
    action: RedirControlAction,
) -> IpcResponse {
    match apply_control_action(runtime.redir_launch_plan(), action) {
        Ok(_) => IpcResponse::Ack {
            action: action.as_str().to_string(),
            status: runtime.status_snapshot_with_mode(service_mode),
        },
        Err(message) => IpcResponse::Error { message },
    }
}

fn handle_singbox_action(
    runtime: &RuntimeState,
    service_mode: &str,
    action: SingboxControlAction,
) -> IpcResponse {
    let redir = current_runtime_config(runtime.redir_launch_plan());
    let expected_socks5 = match redir {
        Ok(config) => config.default_socks5,
        Err(message) => {
            return IpcResponse::Error { message };
        }
    };

    match apply_singbox_control_action(runtime.singbox_launch_plan(expected_socks5), action) {
        Ok(_) => IpcResponse::Ack {
            action: action.as_str().to_string(),
            status: runtime.status_snapshot_with_mode(service_mode),
        },
        Err(message) => IpcResponse::Error { message },
    }
}

pub fn serve_stdio<F>(mut handler: F) -> Result<(), String>
where
    F: FnMut(IpcRequest) -> IpcResponse,
{
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut writer = io::BufWriter::new(stdout.lock());

    for line_result in stdin.lock().lines() {
        let line = line_result.map_err(|e| e.to_string())?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let response = match serde_json::from_str::<IpcRequest>(trimmed) {
            Ok(request) => handler(request),
            Err(err) => IpcResponse::Error {
                message: format!("invalid_request: {err}"),
            },
        };

        let payload = serde_json::to_string(&response).map_err(|e| e.to_string())?;
        writer
            .write_all(payload.as_bytes())
            .map_err(|e| e.to_string())?;
        writer.write_all(b"\n").map_err(|e| e.to_string())?;
        writer.flush().map_err(|e| e.to_string())?;
    }

    Ok(())
}

pub fn serve_named_pipe(runtime: RuntimeState, service_mode: &'static str) -> Result<(), String> {
    let stop_flag = Arc::new(AtomicBool::new(false));
    serve_named_pipe_until_stopped(runtime, service_mode, stop_flag)
}

pub fn serve_named_pipe_until_stopped(
    runtime: RuntimeState,
    service_mode: &'static str,
    stop_flag: Arc<AtomicBool>,
) -> Result<(), String> {
    #[cfg(windows)]
    {
        return serve_named_pipe_until_stopped_windows(runtime, service_mode, stop_flag);
    }

    #[allow(unreachable_code)]
    Err("named pipe transport is only supported on Windows".to_string())
}

pub fn request_named_pipe(
    pipe_name: &str,
    request: &IpcRequest,
    timeout_ms: u32,
) -> Result<IpcResponse, String> {
    #[cfg(windows)]
    {
        return request_named_pipe_windows(pipe_name, request, timeout_ms);
    }

    #[allow(unreachable_code)]
    Err("named pipe transport is only supported on Windows".to_string())
}

#[cfg(windows)]
fn serve_named_pipe_until_stopped_windows(
    runtime: RuntimeState,
    service_mode: &'static str,
    stop_flag: Arc<AtomicBool>,
) -> Result<(), String> {
    while !stop_flag.load(Ordering::SeqCst) {
        let handle = create_pipe_instance(runtime.pipe_name())?;
        let connect_result = unsafe {
            windows_sys::Win32::System::Pipes::ConnectNamedPipe(handle, std::ptr::null_mut())
        };
        if connect_result == 0 {
            let error = unsafe { windows_sys::Win32::Foundation::GetLastError() };
            if error != windows_sys::Win32::Foundation::ERROR_PIPE_CONNECTED {
                close_pipe_handle(handle);
                if stop_flag.load(Ordering::SeqCst) {
                    break;
                }
                return Err(format!("ConnectNamedPipe failed with error {error}"));
            }
        }

        let response = match read_pipe_message(handle)
            .and_then(|message| serde_json::from_str::<IpcRequest>(&message).map_err(|e| e.to_string()))
        {
            Ok(request) => handle_request(request, &runtime, service_mode),
            Err(err) => IpcResponse::Error {
                message: format!("invalid_request: {err}"),
            },
        };

        let payload = serde_json::to_vec(&response).map_err(|e| e.to_string())?;
        let write_result = write_pipe_message(handle, &payload);
        disconnect_pipe(handle);
        if let Err(err) = write_result {
            if stop_flag.load(Ordering::SeqCst) {
                break;
            }
            return Err(err);
        }
    }

    Ok(())
}

#[cfg(windows)]
fn request_named_pipe_windows(
    pipe_name: &str,
    request: &IpcRequest,
    timeout_ms: u32,
) -> Result<IpcResponse, String> {
    use std::thread::sleep;
    use std::time::{Duration, Instant};

    let pipe_name_wide = wide_null(pipe_name);
    let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);
    let retry_delay = Duration::from_millis(50);
    let handle = loop {
        let remaining_ms = deadline
            .checked_duration_since(Instant::now())
            .unwrap_or_default()
            .as_millis()
            .min(u32::MAX as u128) as u32;

        let wait_ok = unsafe {
            windows_sys::Win32::System::Pipes::WaitNamedPipeW(
                pipe_name_wide.as_ptr(),
                remaining_ms.max(1),
            )
        };
        if wait_ok == 0 {
            let error = unsafe { windows_sys::Win32::Foundation::GetLastError() };
            if (error == windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND
                || error == windows_sys::Win32::Foundation::ERROR_PIPE_BUSY)
                && Instant::now() < deadline
            {
                sleep(retry_delay);
                continue;
            }
            return Err(format!("WaitNamedPipeW failed with error {error}"));
        }

        let handle = unsafe {
            windows_sys::Win32::Storage::FileSystem::CreateFileW(
                pipe_name_wide.as_ptr(),
                windows_sys::Win32::Foundation::GENERIC_READ
                    | windows_sys::Win32::Foundation::GENERIC_WRITE,
                0,
                std::ptr::null(),
                windows_sys::Win32::Storage::FileSystem::OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        if handle != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            break handle;
        }

        let error = unsafe { windows_sys::Win32::Foundation::GetLastError() };
        if (error == windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND
            || error == windows_sys::Win32::Foundation::ERROR_PIPE_BUSY)
            && Instant::now() < deadline
        {
            sleep(retry_delay);
            continue;
        }
        return Err(format!("CreateFileW on named pipe failed with error {error}"));
    };

    let mut read_mode = windows_sys::Win32::System::Pipes::PIPE_READMODE_MESSAGE;
    let mode_result = unsafe {
        windows_sys::Win32::System::Pipes::SetNamedPipeHandleState(
            handle,
            &mut read_mode,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if mode_result == 0 {
        let error = unsafe { windows_sys::Win32::Foundation::GetLastError() };
        close_pipe_handle(handle);
        return Err(format!("SetNamedPipeHandleState failed with error {error}"));
    }

    let payload = serde_json::to_vec(request).map_err(|e| e.to_string())?;
    write_pipe_message(handle, &payload)?;
    let response_raw = read_pipe_message(handle)?;
    close_pipe_handle(handle);
    serde_json::from_str::<IpcResponse>(&response_raw)
        .map_err(|e| format!("failed to parse pipe response: {e}"))
}

#[cfg(windows)]
const PIPE_BUFFER_BYTES: usize = 16 * 1024;

#[cfg(windows)]
fn create_pipe_instance(pipe_name: &str) -> Result<windows_sys::Win32::Foundation::HANDLE, String> {
    let pipe_name_wide = wide_null(pipe_name);
    let handle = unsafe {
        windows_sys::Win32::System::Pipes::CreateNamedPipeW(
            pipe_name_wide.as_ptr(),
            windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX,
            windows_sys::Win32::System::Pipes::PIPE_TYPE_MESSAGE
                | windows_sys::Win32::System::Pipes::PIPE_READMODE_MESSAGE
                | windows_sys::Win32::System::Pipes::PIPE_WAIT
                | windows_sys::Win32::System::Pipes::PIPE_REJECT_REMOTE_CLIENTS,
            1,
            PIPE_BUFFER_BYTES as u32,
            PIPE_BUFFER_BYTES as u32,
            1000,
            std::ptr::null_mut(),
        )
    };
    if handle == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
        let error = unsafe { windows_sys::Win32::Foundation::GetLastError() };
        return Err(format!("CreateNamedPipeW failed with error {error}"));
    }
    Ok(handle)
}

#[cfg(windows)]
fn read_pipe_message(handle: windows_sys::Win32::Foundation::HANDLE) -> Result<String, String> {
    let mut payload = Vec::new();
    loop {
        let mut buffer = vec![0u8; PIPE_BUFFER_BYTES];
        let mut bytes_read = 0u32;
        let read_ok = unsafe {
            windows_sys::Win32::Storage::FileSystem::ReadFile(
                handle,
                buffer.as_mut_ptr() as *mut _,
                buffer.len() as u32,
                &mut bytes_read,
                std::ptr::null_mut(),
            )
        };
        payload.extend_from_slice(&buffer[..bytes_read as usize]);
        if read_ok != 0 {
            break;
        }

        let error = unsafe { windows_sys::Win32::Foundation::GetLastError() };
        if error == windows_sys::Win32::Foundation::ERROR_MORE_DATA {
            continue;
        }
        return Err(format!("ReadFile on named pipe failed with error {error}"));
    }

    String::from_utf8(payload).map_err(|e| format!("pipe payload is not valid utf-8: {e}"))
}

#[cfg(windows)]
fn write_pipe_message(
    handle: windows_sys::Win32::Foundation::HANDLE,
    payload: &[u8],
) -> Result<(), String> {
    let mut bytes_written = 0u32;
    let write_ok = unsafe {
        windows_sys::Win32::Storage::FileSystem::WriteFile(
            handle,
            payload.as_ptr() as *const _,
            payload.len() as u32,
            &mut bytes_written,
            std::ptr::null_mut(),
        )
    };
    if write_ok == 0 {
        let error = unsafe { windows_sys::Win32::Foundation::GetLastError() };
        return Err(format!("WriteFile on named pipe failed with error {error}"));
    }
    Ok(())
}

#[cfg(windows)]
fn disconnect_pipe(handle: windows_sys::Win32::Foundation::HANDLE) {
    unsafe {
        let _ = windows_sys::Win32::Storage::FileSystem::FlushFileBuffers(handle);
        let _ = windows_sys::Win32::System::Pipes::DisconnectNamedPipe(handle);
    }
    close_pipe_handle(handle);
}

#[cfg(windows)]
fn close_pipe_handle(handle: windows_sys::Win32::Foundation::HANDLE) {
    unsafe {
        let _ = windows_sys::Win32::Foundation::CloseHandle(handle);
    }
}

#[cfg(windows)]
fn wide_null(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}
