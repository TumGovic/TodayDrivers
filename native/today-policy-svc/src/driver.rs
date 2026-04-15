use std::env;
use std::mem::{size_of, MaybeUninit};
use std::net::SocketAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

pub const DRIVER_SERVICE_NAME: &str = "TodayWfp";
pub const DRIVER_DISPLAY_NAME: &str = "TodayClient WFP Callout Driver";
pub const DRIVER_CONTROL_DEVICE_PATH: &str = r"\\.\TodayWfpControl";

const TODAY_WFP_DEVICE_TYPE: u32 = 0x8012;
const TODAY_WFP_IOCTL_GET_STATUS: u32 =
    (TODAY_WFP_DEVICE_TYPE << 16) | (0 << 14) | (0x801 << 2) | 0;
const TODAY_WFP_IOCTL_SET_REDIRECT_TARGET: u32 =
    (TODAY_WFP_DEVICE_TYPE << 16) | (0 << 14) | (0x802 << 2) | 0;
const TODAY_WFP_REDIRECT_TARGET_CONFIG_VERSION: u32 = 3;
const TODAY_WFP_STATUS_VERSION_REDIRECT_V3: u32 = 3;
const TODAY_WFP_STATUS_VERSION_REDIRECT_V4: u32 = 4;
const TODAY_WFP_STATUS_VERSION_REDIRECT_V5: u32 = 5;
const TODAY_WFP_STATUS_VERSION_REDIRECT_V6: u32 = 6;
const TODAY_WFP_STATUS_VERSION_REDIRECT_V7: u32 = 7;
const TODAY_WFP_REDIRECT_UPSTREAM_NONE: u8 = 0;
const TODAY_WFP_REDIRECT_UPSTREAM_DIRECT: u8 = 1;
const TODAY_WFP_REDIRECT_UPSTREAM_SOCKS5: u8 = 2;
const TODAY_WFP_REDIRECT_ADDRESS_FAMILY_NONE: u8 = 0;
const TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV4: u8 = 4;
const TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV6: u8 = 6;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DriverIoctlStatusSnapshot {
    pub version: u32,
    pub size: u32,
    pub bfe_state: u32,
    pub bfe_state_name: String,
    pub runtime_callout_count: u32,
    pub runtime_callouts_registered: u32,
    pub managed_callouts_installed: u32,
    pub filters_installed: u32,
    pub engine_open: bool,
    pub provider_added: bool,
    pub sublayer_added: bool,
    pub last_layer_id: u32,
    pub last_process_id: u32,
    pub last_remote_port: u32,
    pub last_decision: u32,
    pub last_decision_name: String,
    pub last_rule_tag: u32,
    pub last_priority: u32,
    pub classify_count: u64,
    pub vpn_inspect_classify_count: u64,
    pub last_filter_id: u64,
    pub last_filter_context: u64,
    pub redirect_target_configured: bool,
    pub redirect_address_family: u8,
    pub redirect_address_family_name: String,
    pub redirect_upstream_mode: u8,
    pub redirect_upstream_mode_name: String,
    pub redirect_target_process_id: u32,
    pub redirect_target_port: u16,
    pub redirect_classify_count: u64,
    pub active_udp_flows: u32,
    pub udp_flow_track_count: u64,
    pub udp_flow_lookup_count: u64,
    pub udp_flow_lookup_hit_count: u64,
    pub udp_datagram_classify_count: u64,
    pub udp_datagram_match_count: u64,
    pub queued_udp_datagrams: u32,
    pub udp_datagram_dequeue_count: u64,
    pub udp_datagram_inject_request_count: u64,
    pub udp_datagram_inject_success_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DriverStatusSnapshot {
    pub service_name: String,
    pub display_name: String,
    pub service_installed: bool,
    pub service_state: String,
    pub service_running: bool,
    pub driver_path: String,
    pub driver_path_exists: bool,
    pub device_path: String,
    pub device_accessible: bool,
    #[serde(default)]
    pub ioctl_status: Option<DriverIoctlStatusSnapshot>,
    #[serde(default)]
    pub service_error: Option<String>,
    #[serde(default)]
    pub device_error: Option<String>,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct TodayWfpDriverStatusRaw {
    version: u32,
    size: u32,
    bfe_state: u32,
    runtime_callout_count: u32,
    runtime_callouts_registered: u32,
    managed_callouts_installed: u32,
    filters_installed: u32,
    reserved: u32,
    engine_open: u8,
    provider_added: u8,
    sublayer_added: u8,
    reserved_flags: u8,
    last_layer_id: u32,
    last_process_id: u32,
    last_remote_port: u32,
    last_decision: u32,
    last_rule_tag: u32,
    last_priority: u32,
    classify_count: u64,
    vpn_inspect_classify_count: u64,
    last_filter_id: u64,
    last_filter_context: u64,
    redirect_target_configured: u8,
    redirect_address_family: u8,
    redirect_upstream_mode: u8,
    reserved_status_flags: u8,
    redirect_target_process_id: u32,
    redirect_target_port: u16,
    reserved_status0: u16,
    redirect_classify_count: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct TodayWfpDriverStatusRawV4 {
    version: u32,
    size: u32,
    bfe_state: u32,
    runtime_callout_count: u32,
    runtime_callouts_registered: u32,
    managed_callouts_installed: u32,
    filters_installed: u32,
    reserved: u32,
    engine_open: u8,
    provider_added: u8,
    sublayer_added: u8,
    reserved_flags: u8,
    last_layer_id: u32,
    last_process_id: u32,
    last_remote_port: u32,
    last_decision: u32,
    last_rule_tag: u32,
    last_priority: u32,
    classify_count: u64,
    vpn_inspect_classify_count: u64,
    last_filter_id: u64,
    last_filter_context: u64,
    redirect_target_configured: u8,
    redirect_address_family: u8,
    redirect_upstream_mode: u8,
    reserved_status_flags: u8,
    redirect_target_process_id: u32,
    redirect_target_port: u16,
    reserved_status0: u16,
    redirect_classify_count: u64,
    active_udp_flows: u32,
    reserved_status1: u32,
    udp_flow_track_count: u64,
    udp_flow_lookup_count: u64,
    udp_flow_lookup_hit_count: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct TodayWfpDriverStatusRawV5 {
    version: u32,
    size: u32,
    bfe_state: u32,
    runtime_callout_count: u32,
    runtime_callouts_registered: u32,
    managed_callouts_installed: u32,
    filters_installed: u32,
    reserved: u32,
    engine_open: u8,
    provider_added: u8,
    sublayer_added: u8,
    reserved_flags: u8,
    last_layer_id: u32,
    last_process_id: u32,
    last_remote_port: u32,
    last_decision: u32,
    last_rule_tag: u32,
    last_priority: u32,
    classify_count: u64,
    vpn_inspect_classify_count: u64,
    last_filter_id: u64,
    last_filter_context: u64,
    redirect_target_configured: u8,
    redirect_address_family: u8,
    redirect_upstream_mode: u8,
    reserved_status_flags: u8,
    redirect_target_process_id: u32,
    redirect_target_port: u16,
    reserved_status0: u16,
    redirect_classify_count: u64,
    active_udp_flows: u32,
    reserved_status1: u32,
    udp_flow_track_count: u64,
    udp_flow_lookup_count: u64,
    udp_flow_lookup_hit_count: u64,
    udp_datagram_classify_count: u64,
    udp_datagram_match_count: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct TodayWfpDriverStatusRawV6 {
    version: u32,
    size: u32,
    bfe_state: u32,
    runtime_callout_count: u32,
    runtime_callouts_registered: u32,
    managed_callouts_installed: u32,
    filters_installed: u32,
    reserved: u32,
    engine_open: u8,
    provider_added: u8,
    sublayer_added: u8,
    reserved_flags: u8,
    last_layer_id: u32,
    last_process_id: u32,
    last_remote_port: u32,
    last_decision: u32,
    last_rule_tag: u32,
    last_priority: u32,
    classify_count: u64,
    vpn_inspect_classify_count: u64,
    last_filter_id: u64,
    last_filter_context: u64,
    redirect_target_configured: u8,
    redirect_address_family: u8,
    redirect_upstream_mode: u8,
    reserved_status_flags: u8,
    redirect_target_process_id: u32,
    redirect_target_port: u16,
    reserved_status0: u16,
    redirect_classify_count: u64,
    active_udp_flows: u32,
    reserved_status1: u32,
    udp_flow_track_count: u64,
    udp_flow_lookup_count: u64,
    udp_flow_lookup_hit_count: u64,
    udp_datagram_classify_count: u64,
    udp_datagram_match_count: u64,
    queued_udp_datagrams: u32,
    reserved_status2: u32,
    udp_datagram_dequeue_count: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct TodayWfpDriverStatusRawV7 {
    version: u32,
    size: u32,
    bfe_state: u32,
    runtime_callout_count: u32,
    runtime_callouts_registered: u32,
    managed_callouts_installed: u32,
    filters_installed: u32,
    reserved: u32,
    engine_open: u8,
    provider_added: u8,
    sublayer_added: u8,
    reserved_flags: u8,
    last_layer_id: u32,
    last_process_id: u32,
    last_remote_port: u32,
    last_decision: u32,
    last_rule_tag: u32,
    last_priority: u32,
    classify_count: u64,
    vpn_inspect_classify_count: u64,
    last_filter_id: u64,
    last_filter_context: u64,
    redirect_target_configured: u8,
    redirect_address_family: u8,
    redirect_upstream_mode: u8,
    reserved_status_flags: u8,
    redirect_target_process_id: u32,
    redirect_target_port: u16,
    reserved_status0: u16,
    redirect_classify_count: u64,
    active_udp_flows: u32,
    reserved_status1: u32,
    udp_flow_track_count: u64,
    udp_flow_lookup_count: u64,
    udp_flow_lookup_hit_count: u64,
    udp_datagram_classify_count: u64,
    udp_datagram_match_count: u64,
    queued_udp_datagrams: u32,
    reserved_status2: u32,
    udp_datagram_dequeue_count: u64,
    udp_datagram_inject_request_count: u64,
    udp_datagram_inject_success_count: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct TodayWfpRedirectTargetConfigRaw {
    version: u32,
    size: u32,
    enabled: u8,
    upstream_mode: u8,
    address_family: u8,
    reserved_flags: u8,
    process_id: u32,
    port: u16,
    reserved0: u16,
    address: [u8; 16],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverRedirectUpstreamMode {
    Direct,
    Socks5,
}

pub fn query_driver_status_snapshot() -> DriverStatusSnapshot {
    let driver_path = installed_driver_path();
    let mut snapshot = DriverStatusSnapshot {
        service_name: DRIVER_SERVICE_NAME.to_string(),
        display_name: DRIVER_DISPLAY_NAME.to_string(),
        service_installed: false,
        service_state: "not_installed".to_string(),
        service_running: false,
        driver_path: driver_path.to_string_lossy().to_string(),
        driver_path_exists: driver_path.exists(),
        device_path: DRIVER_CONTROL_DEVICE_PATH.to_string(),
        device_accessible: false,
        ioctl_status: None,
        service_error: None,
        device_error: None,
    };

    match query_driver_service_state() {
        Ok(Some(service_state)) => {
            snapshot.service_installed = true;
            snapshot.service_running = service_state.running;
            snapshot.service_state = service_state.state_name;
        }
        Ok(None) => {}
        Err(message) => {
            snapshot.service_state = "query_failed".to_string();
            snapshot.service_error = Some(message);
        }
    }

    match query_driver_ioctl_status() {
        Ok(ioctl_status) => {
            snapshot.device_accessible = true;
            snapshot.ioctl_status = Some(ioctl_status);
        }
        Err(message) => {
            snapshot.device_error = Some(message);
        }
    }

    snapshot
}

pub fn configure_driver_redirect_target(
    process_id: u32,
    listen: &str,
    upstream_mode: DriverRedirectUpstreamMode,
) -> Result<(), String> {
    let listen_addr = listen
        .parse::<SocketAddr>()
        .map_err(|e| format!("invalid today-redir listen address {listen}: {e}"))?;
    let (address_family, address, port) = match listen_addr {
        SocketAddr::V4(addr) => {
            let mut address = [0u8; 16];
            address[..4].copy_from_slice(&addr.ip().octets());
            (TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV4, address, addr.port())
        }
        SocketAddr::V6(addr) => {
            let address = addr.ip().octets();
            (TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV6, address, addr.port())
        }
    };

    let raw = TodayWfpRedirectTargetConfigRaw {
        version: TODAY_WFP_REDIRECT_TARGET_CONFIG_VERSION,
        size: size_of::<TodayWfpRedirectTargetConfigRaw>() as u32,
        enabled: 1,
        upstream_mode: match upstream_mode {
            DriverRedirectUpstreamMode::Direct => TODAY_WFP_REDIRECT_UPSTREAM_DIRECT,
            DriverRedirectUpstreamMode::Socks5 => TODAY_WFP_REDIRECT_UPSTREAM_SOCKS5,
        },
        address_family,
        reserved_flags: 0,
        process_id,
        port,
        reserved0: 0,
        address,
    };

    send_driver_ioctl(
        TODAY_WFP_IOCTL_SET_REDIRECT_TARGET,
        (&raw as *const TodayWfpRedirectTargetConfigRaw).cast_mut().cast(),
        size_of::<TodayWfpRedirectTargetConfigRaw>() as u32,
        std::ptr::null_mut(),
        0,
    )
    .map(|_| ())
}

pub fn clear_driver_redirect_target() -> Result<(), String> {
    let raw = TodayWfpRedirectTargetConfigRaw {
        version: TODAY_WFP_REDIRECT_TARGET_CONFIG_VERSION,
        size: size_of::<TodayWfpRedirectTargetConfigRaw>() as u32,
        enabled: 0,
        upstream_mode: TODAY_WFP_REDIRECT_UPSTREAM_NONE,
        address_family: TODAY_WFP_REDIRECT_ADDRESS_FAMILY_NONE,
        reserved_flags: 0,
        process_id: 0,
        port: 0,
        reserved0: 0,
        address: [0u8; 16],
    };

    send_driver_ioctl(
        TODAY_WFP_IOCTL_SET_REDIRECT_TARGET,
        (&raw as *const TodayWfpRedirectTargetConfigRaw).cast_mut().cast(),
        size_of::<TodayWfpRedirectTargetConfigRaw>() as u32,
        std::ptr::null_mut(),
        0,
    )
    .map(|_| ())
}

fn installed_driver_path() -> PathBuf {
    env::var_os("WINDIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join(r"System32\drivers\todaywfp.sys")
}

#[derive(Debug, Clone)]
struct ServiceStateInfo {
    state_name: String,
    running: bool,
}

#[cfg(windows)]
fn query_driver_service_state() -> Result<Option<ServiceStateInfo>, String> {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_SERVICE_DOES_NOT_EXIST};
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx,
        SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
        SERVICE_STATUS_PROCESS,
    };

    let manager_handle =
        unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    if manager_handle.is_null() {
        let error = unsafe { GetLastError() };
        return Err(format!("OpenSCManagerW failed with error {error}"));
    }

    let service_name = wide_null(DRIVER_SERVICE_NAME);
    let service_handle =
        unsafe { OpenServiceW(manager_handle, service_name.as_ptr(), SERVICE_QUERY_STATUS) };
    if service_handle.is_null() {
        let error = unsafe { GetLastError() };
        unsafe {
            CloseServiceHandle(manager_handle);
        }
        if error == ERROR_SERVICE_DOES_NOT_EXIST {
            return Ok(None);
        }
        return Err(format!(
            "OpenServiceW({DRIVER_SERVICE_NAME}) failed with error {error}"
        ));
    }

    let mut status = MaybeUninit::<SERVICE_STATUS_PROCESS>::zeroed();
    let mut bytes_needed = 0u32;
    let ok = unsafe {
        QueryServiceStatusEx(
            service_handle,
            SC_STATUS_PROCESS_INFO,
            status.as_mut_ptr() as *mut u8,
            size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut bytes_needed,
        )
    };
    let result = if ok == 0 {
        let error = unsafe { GetLastError() };
        Err(format!(
            "QueryServiceStatusEx({DRIVER_SERVICE_NAME}) failed with error {error}"
        ))
    } else {
        let status = unsafe { status.assume_init() };
        let state = status.dwCurrentState;
        Ok(Some(ServiceStateInfo {
            state_name: service_state_name(state).to_string(),
            running: state == SERVICE_RUNNING,
        }))
    };

    unsafe {
        CloseServiceHandle(service_handle);
        CloseServiceHandle(manager_handle);
    }

    result
}

#[cfg(not(windows))]
fn query_driver_service_state() -> Result<Option<ServiceStateInfo>, String> {
    Ok(None)
}

#[cfg(windows)]
fn query_driver_ioctl_status() -> Result<DriverIoctlStatusSnapshot, String> {
    let mut buffer = [0u8; size_of::<TodayWfpDriverStatusRawV7>()];
    let bytes_returned = send_driver_ioctl(
        TODAY_WFP_IOCTL_GET_STATUS,
        std::ptr::null_mut(),
        0,
        buffer.as_mut_ptr() as *mut _,
        buffer.len() as u32,
    )?;

    if bytes_returned < size_of::<TodayWfpDriverStatusRaw>() as u32 {
        return Err(format!(
            "DeviceIoControl(TODAY_WFP_IOCTL_GET_STATUS) returned {} bytes, expected at least {}",
            bytes_returned,
            size_of::<TodayWfpDriverStatusRaw>()
        ));
    }

    let version = u32::from_ne_bytes(buffer[0..4].try_into().unwrap());
    if version >= TODAY_WFP_STATUS_VERSION_REDIRECT_V7
        && bytes_returned >= size_of::<TodayWfpDriverStatusRawV7>() as u32
    {
        let raw = unsafe { std::ptr::read_unaligned(buffer.as_ptr() as *const TodayWfpDriverStatusRawV7) };
        return Ok(DriverIoctlStatusSnapshot {
            version: raw.version,
            size: raw.size,
            bfe_state: raw.bfe_state,
            bfe_state_name: bfe_state_name(raw.bfe_state).to_string(),
            runtime_callout_count: raw.runtime_callout_count,
            runtime_callouts_registered: raw.runtime_callouts_registered,
            managed_callouts_installed: raw.managed_callouts_installed,
            filters_installed: raw.filters_installed,
            engine_open: raw.engine_open != 0,
            provider_added: raw.provider_added != 0,
            sublayer_added: raw.sublayer_added != 0,
            last_layer_id: raw.last_layer_id,
            last_process_id: raw.last_process_id,
            last_remote_port: raw.last_remote_port,
            last_decision: raw.last_decision,
            last_decision_name: decision_name(raw.last_decision).to_string(),
            last_rule_tag: raw.last_rule_tag,
            last_priority: raw.last_priority,
            classify_count: raw.classify_count,
            vpn_inspect_classify_count: raw.vpn_inspect_classify_count,
            last_filter_id: raw.last_filter_id,
            last_filter_context: raw.last_filter_context,
            redirect_target_configured: raw.redirect_target_configured != 0,
            redirect_address_family: raw.redirect_address_family,
            redirect_address_family_name: redirect_address_family_name(raw.redirect_address_family)
                .to_string(),
            redirect_upstream_mode: raw.redirect_upstream_mode,
            redirect_upstream_mode_name: redirect_upstream_mode_name(raw.redirect_upstream_mode)
                .to_string(),
            redirect_target_process_id: raw.redirect_target_process_id,
            redirect_target_port: raw.redirect_target_port,
            redirect_classify_count: raw.redirect_classify_count,
            active_udp_flows: raw.active_udp_flows,
            udp_flow_track_count: raw.udp_flow_track_count,
            udp_flow_lookup_count: raw.udp_flow_lookup_count,
            udp_flow_lookup_hit_count: raw.udp_flow_lookup_hit_count,
            udp_datagram_classify_count: raw.udp_datagram_classify_count,
            udp_datagram_match_count: raw.udp_datagram_match_count,
            queued_udp_datagrams: raw.queued_udp_datagrams,
            udp_datagram_dequeue_count: raw.udp_datagram_dequeue_count,
            udp_datagram_inject_request_count: raw.udp_datagram_inject_request_count,
            udp_datagram_inject_success_count: raw.udp_datagram_inject_success_count,
        });
    }

    if version >= TODAY_WFP_STATUS_VERSION_REDIRECT_V6
        && bytes_returned >= size_of::<TodayWfpDriverStatusRawV6>() as u32
    {
        let raw = unsafe { std::ptr::read_unaligned(buffer.as_ptr() as *const TodayWfpDriverStatusRawV6) };
        return Ok(DriverIoctlStatusSnapshot {
            version: raw.version,
            size: raw.size,
            bfe_state: raw.bfe_state,
            bfe_state_name: bfe_state_name(raw.bfe_state).to_string(),
            runtime_callout_count: raw.runtime_callout_count,
            runtime_callouts_registered: raw.runtime_callouts_registered,
            managed_callouts_installed: raw.managed_callouts_installed,
            filters_installed: raw.filters_installed,
            engine_open: raw.engine_open != 0,
            provider_added: raw.provider_added != 0,
            sublayer_added: raw.sublayer_added != 0,
            last_layer_id: raw.last_layer_id,
            last_process_id: raw.last_process_id,
            last_remote_port: raw.last_remote_port,
            last_decision: raw.last_decision,
            last_decision_name: decision_name(raw.last_decision).to_string(),
            last_rule_tag: raw.last_rule_tag,
            last_priority: raw.last_priority,
            classify_count: raw.classify_count,
            vpn_inspect_classify_count: raw.vpn_inspect_classify_count,
            last_filter_id: raw.last_filter_id,
            last_filter_context: raw.last_filter_context,
            redirect_target_configured: raw.redirect_target_configured != 0,
            redirect_address_family: raw.redirect_address_family,
            redirect_address_family_name: redirect_address_family_name(raw.redirect_address_family)
                .to_string(),
            redirect_upstream_mode: raw.redirect_upstream_mode,
            redirect_upstream_mode_name: redirect_upstream_mode_name(raw.redirect_upstream_mode)
                .to_string(),
            redirect_target_process_id: raw.redirect_target_process_id,
            redirect_target_port: raw.redirect_target_port,
            redirect_classify_count: raw.redirect_classify_count,
            active_udp_flows: raw.active_udp_flows,
            udp_flow_track_count: raw.udp_flow_track_count,
            udp_flow_lookup_count: raw.udp_flow_lookup_count,
            udp_flow_lookup_hit_count: raw.udp_flow_lookup_hit_count,
            udp_datagram_classify_count: raw.udp_datagram_classify_count,
            udp_datagram_match_count: raw.udp_datagram_match_count,
            queued_udp_datagrams: raw.queued_udp_datagrams,
            udp_datagram_dequeue_count: raw.udp_datagram_dequeue_count,
            udp_datagram_inject_request_count: 0,
            udp_datagram_inject_success_count: 0,
        });
    }

    if version >= TODAY_WFP_STATUS_VERSION_REDIRECT_V5
        && bytes_returned >= size_of::<TodayWfpDriverStatusRawV5>() as u32
    {
        let raw = unsafe { std::ptr::read_unaligned(buffer.as_ptr() as *const TodayWfpDriverStatusRawV5) };
        return Ok(DriverIoctlStatusSnapshot {
            version: raw.version,
            size: raw.size,
            bfe_state: raw.bfe_state,
            bfe_state_name: bfe_state_name(raw.bfe_state).to_string(),
            runtime_callout_count: raw.runtime_callout_count,
            runtime_callouts_registered: raw.runtime_callouts_registered,
            managed_callouts_installed: raw.managed_callouts_installed,
            filters_installed: raw.filters_installed,
            engine_open: raw.engine_open != 0,
            provider_added: raw.provider_added != 0,
            sublayer_added: raw.sublayer_added != 0,
            last_layer_id: raw.last_layer_id,
            last_process_id: raw.last_process_id,
            last_remote_port: raw.last_remote_port,
            last_decision: raw.last_decision,
            last_decision_name: decision_name(raw.last_decision).to_string(),
            last_rule_tag: raw.last_rule_tag,
            last_priority: raw.last_priority,
            classify_count: raw.classify_count,
            vpn_inspect_classify_count: raw.vpn_inspect_classify_count,
            last_filter_id: raw.last_filter_id,
            last_filter_context: raw.last_filter_context,
            redirect_target_configured: raw.redirect_target_configured != 0,
            redirect_address_family: raw.redirect_address_family,
            redirect_address_family_name: redirect_address_family_name(raw.redirect_address_family)
                .to_string(),
            redirect_upstream_mode: raw.redirect_upstream_mode,
            redirect_upstream_mode_name: redirect_upstream_mode_name(raw.redirect_upstream_mode)
                .to_string(),
            redirect_target_process_id: raw.redirect_target_process_id,
            redirect_target_port: raw.redirect_target_port,
            redirect_classify_count: raw.redirect_classify_count,
            active_udp_flows: raw.active_udp_flows,
            udp_flow_track_count: raw.udp_flow_track_count,
            udp_flow_lookup_count: raw.udp_flow_lookup_count,
            udp_flow_lookup_hit_count: raw.udp_flow_lookup_hit_count,
            udp_datagram_classify_count: raw.udp_datagram_classify_count,
            udp_datagram_match_count: raw.udp_datagram_match_count,
            queued_udp_datagrams: 0,
            udp_datagram_dequeue_count: 0,
            udp_datagram_inject_request_count: 0,
            udp_datagram_inject_success_count: 0,
        });
    }

    if version >= TODAY_WFP_STATUS_VERSION_REDIRECT_V4
        && bytes_returned >= size_of::<TodayWfpDriverStatusRawV4>() as u32
    {
        let raw = unsafe { std::ptr::read_unaligned(buffer.as_ptr() as *const TodayWfpDriverStatusRawV4) };
        return Ok(DriverIoctlStatusSnapshot {
            version: raw.version,
            size: raw.size,
            bfe_state: raw.bfe_state,
            bfe_state_name: bfe_state_name(raw.bfe_state).to_string(),
            runtime_callout_count: raw.runtime_callout_count,
            runtime_callouts_registered: raw.runtime_callouts_registered,
            managed_callouts_installed: raw.managed_callouts_installed,
            filters_installed: raw.filters_installed,
            engine_open: raw.engine_open != 0,
            provider_added: raw.provider_added != 0,
            sublayer_added: raw.sublayer_added != 0,
            last_layer_id: raw.last_layer_id,
            last_process_id: raw.last_process_id,
            last_remote_port: raw.last_remote_port,
            last_decision: raw.last_decision,
            last_decision_name: decision_name(raw.last_decision).to_string(),
            last_rule_tag: raw.last_rule_tag,
            last_priority: raw.last_priority,
            classify_count: raw.classify_count,
            vpn_inspect_classify_count: raw.vpn_inspect_classify_count,
            last_filter_id: raw.last_filter_id,
            last_filter_context: raw.last_filter_context,
            redirect_target_configured: raw.redirect_target_configured != 0,
            redirect_address_family: raw.redirect_address_family,
            redirect_address_family_name: redirect_address_family_name(raw.redirect_address_family)
                .to_string(),
            redirect_upstream_mode: raw.redirect_upstream_mode,
            redirect_upstream_mode_name: redirect_upstream_mode_name(raw.redirect_upstream_mode)
                .to_string(),
            redirect_target_process_id: raw.redirect_target_process_id,
            redirect_target_port: raw.redirect_target_port,
            redirect_classify_count: raw.redirect_classify_count,
            active_udp_flows: raw.active_udp_flows,
            udp_flow_track_count: raw.udp_flow_track_count,
            udp_flow_lookup_count: raw.udp_flow_lookup_count,
        udp_flow_lookup_hit_count: raw.udp_flow_lookup_hit_count,
        udp_datagram_classify_count: 0,
        udp_datagram_match_count: 0,
        queued_udp_datagrams: 0,
        udp_datagram_dequeue_count: 0,
        udp_datagram_inject_request_count: 0,
        udp_datagram_inject_success_count: 0,
    });
    }

    if version != TODAY_WFP_STATUS_VERSION_REDIRECT_V3 {
        return Err(format!(
            "DeviceIoControl(TODAY_WFP_IOCTL_GET_STATUS) returned unsupported version {}",
            version
        ));
    }

    let raw = unsafe { std::ptr::read_unaligned(buffer.as_ptr() as *const TodayWfpDriverStatusRaw) };
    Ok(DriverIoctlStatusSnapshot {
        version: raw.version,
        size: raw.size,
        bfe_state: raw.bfe_state,
        bfe_state_name: bfe_state_name(raw.bfe_state).to_string(),
        runtime_callout_count: raw.runtime_callout_count,
        runtime_callouts_registered: raw.runtime_callouts_registered,
        managed_callouts_installed: raw.managed_callouts_installed,
        filters_installed: raw.filters_installed,
        engine_open: raw.engine_open != 0,
        provider_added: raw.provider_added != 0,
        sublayer_added: raw.sublayer_added != 0,
        last_layer_id: raw.last_layer_id,
        last_process_id: raw.last_process_id,
        last_remote_port: raw.last_remote_port,
        last_decision: raw.last_decision,
        last_decision_name: decision_name(raw.last_decision).to_string(),
        last_rule_tag: raw.last_rule_tag,
        last_priority: raw.last_priority,
        classify_count: raw.classify_count,
        vpn_inspect_classify_count: raw.vpn_inspect_classify_count,
        last_filter_id: raw.last_filter_id,
        last_filter_context: raw.last_filter_context,
        redirect_target_configured: raw.redirect_target_configured != 0,
        redirect_address_family: raw.redirect_address_family,
        redirect_address_family_name: redirect_address_family_name(raw.redirect_address_family)
            .to_string(),
        redirect_upstream_mode: raw.redirect_upstream_mode,
        redirect_upstream_mode_name: redirect_upstream_mode_name(raw.redirect_upstream_mode)
            .to_string(),
        redirect_target_process_id: raw.redirect_target_process_id,
        redirect_target_port: raw.redirect_target_port,
        redirect_classify_count: raw.redirect_classify_count,
        active_udp_flows: 0,
        udp_flow_track_count: 0,
        udp_flow_lookup_count: 0,
        udp_flow_lookup_hit_count: 0,
        udp_datagram_classify_count: 0,
        udp_datagram_match_count: 0,
        queued_udp_datagrams: 0,
        udp_datagram_dequeue_count: 0,
        udp_datagram_inject_request_count: 0,
        udp_datagram_inject_success_count: 0,
    })
}

#[cfg(windows)]
fn send_driver_ioctl(
    io_control_code: u32,
    in_buffer: *mut core::ffi::c_void,
    in_buffer_size: u32,
    out_buffer: *mut core::ffi::c_void,
    out_buffer_size: u32,
) -> Result<u32, String> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_ATTRIBUTE_NORMAL, OPEN_EXISTING};
    use windows_sys::Win32::System::IO::DeviceIoControl;

    let device_name = wide_null(DRIVER_CONTROL_DEVICE_PATH);
    let handle = unsafe {
        CreateFileW(
            device_name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        let error = unsafe { GetLastError() };
        return Err(format!(
            "CreateFileW({DRIVER_CONTROL_DEVICE_PATH}) failed with error {error}"
        ));
    }

    let mut bytes_returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            io_control_code,
            in_buffer,
            in_buffer_size,
            out_buffer,
            out_buffer_size,
            &mut bytes_returned,
            std::ptr::null_mut(),
        )
    };

    let result = if ok == 0 {
        let error = unsafe { GetLastError() };
        Err(format!(
            "DeviceIoControl(0x{io_control_code:08X}) failed with error {error}"
        ))
    } else {
        Ok(bytes_returned)
    };

    unsafe {
        CloseHandle(handle);
    }

    result
}

#[cfg(not(windows))]
fn query_driver_ioctl_status() -> Result<DriverIoctlStatusSnapshot, String> {
    Err("driver ioctl status is only supported on Windows".to_string())
}

#[cfg(windows)]
fn wide_null(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn service_state_name(state: u32) -> &'static str {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Services::{
            SERVICE_CONTINUE_PENDING, SERVICE_PAUSE_PENDING, SERVICE_PAUSED, SERVICE_RUNNING,
            SERVICE_START_PENDING, SERVICE_STOP_PENDING, SERVICE_STOPPED,
        };

        return match state {
            SERVICE_STOPPED => "stopped",
            SERVICE_START_PENDING => "start_pending",
            SERVICE_STOP_PENDING => "stop_pending",
            SERVICE_RUNNING => "running",
            SERVICE_CONTINUE_PENDING => "continue_pending",
            SERVICE_PAUSE_PENDING => "pause_pending",
            SERVICE_PAUSED => "paused",
            _ => "unknown",
        };
    }

    #[allow(unreachable_code)]
    "unknown"
}

fn bfe_state_name(state: u32) -> &'static str {
    match state {
        0 => "stopped",
        1 => "start_pending",
        2 => "stop_pending",
        3 => "running",
        _ => "unknown",
    }
}

fn decision_name(decision: u32) -> &'static str {
    match decision {
        1 => "vpn_inspect",
        2 => "block",
        _ => "unknown",
    }
}

fn redirect_upstream_mode_name(mode: u8) -> &'static str {
    match mode {
        TODAY_WFP_REDIRECT_UPSTREAM_NONE => "none",
        TODAY_WFP_REDIRECT_UPSTREAM_DIRECT => "direct",
        TODAY_WFP_REDIRECT_UPSTREAM_SOCKS5 => "socks5",
        _ => "unknown",
    }
}

fn redirect_address_family_name(family: u8) -> &'static str {
    match family {
        TODAY_WFP_REDIRECT_ADDRESS_FAMILY_NONE => "none",
        TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV4 => "ipv4",
        TODAY_WFP_REDIRECT_ADDRESS_FAMILY_IPV6 => "ipv6",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bfe_state_name_matches_driver_enum_layout() {
        assert_eq!(bfe_state_name(0), "stopped");
        assert_eq!(bfe_state_name(1), "start_pending");
        assert_eq!(bfe_state_name(2), "stop_pending");
        assert_eq!(bfe_state_name(3), "running");
        assert_eq!(bfe_state_name(999), "unknown");
    }

    #[test]
    fn installed_driver_path_points_to_system32_drivers() {
        let path = installed_driver_path();
        let normalized = path.to_string_lossy().to_ascii_lowercase();
        assert!(normalized.ends_with(r"\system32\drivers\todaywfp.sys"));
    }

    #[test]
    fn redirect_mode_names_match_expected_values() {
        assert_eq!(redirect_upstream_mode_name(0), "none");
        assert_eq!(redirect_upstream_mode_name(1), "direct");
        assert_eq!(redirect_upstream_mode_name(2), "socks5");
        assert_eq!(redirect_address_family_name(0), "none");
        assert_eq!(redirect_address_family_name(4), "ipv4");
        assert_eq!(redirect_address_family_name(6), "ipv6");
    }
}
