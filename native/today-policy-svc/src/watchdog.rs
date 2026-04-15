use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex, OnceLock,
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::driver::{configure_driver_redirect_target, DriverRedirectUpstreamMode};
use crate::redir::{
    apply_control_action as apply_redir_control_action, current_runtime_config,
    snapshot_from_global_or_plan as redir_snapshot_from_global_or_plan, RedirControlAction,
};
use crate::runtime::RuntimeState;
use crate::service::service_log;
use crate::singbox::{
    apply_control_action as apply_singbox_control_action,
    snapshot_from_global_or_plan as singbox_snapshot_from_global_or_plan, SingboxControlAction,
};
use crate::wfp::{apply_wfp_baseline, query_wfp_baseline_status};

const WATCHDOG_INTERVAL_MS: u64 = 1_500;
const WATCHDOG_SLEEP_SLICE_MS: u64 = 150;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WatchdogStatusSnapshot {
    pub enabled: bool,
    pub interval_ms: u64,
    pub tick_count: u64,
    pub repair_count: u64,
    pub redir_restart_count: u64,
    pub singbox_restart_count: u64,
    pub redirect_reprogram_count: u64,
    pub baseline_reapply_count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_tick_unix_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_repair_action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Default)]
struct WatchdogState {
    enabled: bool,
    interval_ms: u64,
    tick_count: u64,
    repair_count: u64,
    redir_restart_count: u64,
    singbox_restart_count: u64,
    redirect_reprogram_count: u64,
    baseline_reapply_count: u64,
    last_tick_unix_ms: Option<u64>,
    last_repair_action: Option<String>,
    last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RedirectTargetSignature {
    process_id: u32,
    listen: String,
    upstream_mode: DriverRedirectUpstreamMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RepairKind {
    RedirRestart,
    SingboxRestart,
    RedirectReprogram,
    BaselineReapply,
}

static WATCHDOG_STATE: OnceLock<Arc<Mutex<WatchdogState>>> = OnceLock::new();

pub fn spawn_watchdog(runtime: RuntimeState, stop_flag: Arc<AtomicBool>) -> JoinHandle<()> {
    let state = global_watchdog_state();
    {
        let mut guard = state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.enabled = true;
        guard.interval_ms = WATCHDOG_INTERVAL_MS;
        guard.last_error = None;
        guard.last_repair_action = None;
    }

    thread::spawn(move || {
        let mut last_redirect_signature: Option<RedirectTargetSignature> =
            derive_redirect_signature(&runtime);

        while !stop_flag.load(Ordering::SeqCst) {
            record_tick();
            match watchdog_tick(&runtime, &mut last_redirect_signature) {
                Ok(()) => clear_error(),
                Err(message) => {
                    record_error(message.clone());
                    service_log(&format!("watchdog: {message}"));
                }
            }

            if stop_flag.load(Ordering::SeqCst) {
                break;
            }
            sleep_until_next_tick(&stop_flag, Duration::from_millis(WATCHDOG_INTERVAL_MS));
        }

        let mut guard = state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.enabled = false;
    })
}

pub fn snapshot() -> WatchdogStatusSnapshot {
    let state = global_watchdog_state();
    let guard = state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    WatchdogStatusSnapshot {
        enabled: guard.enabled,
        interval_ms: guard.interval_ms,
        tick_count: guard.tick_count,
        repair_count: guard.repair_count,
        redir_restart_count: guard.redir_restart_count,
        singbox_restart_count: guard.singbox_restart_count,
        redirect_reprogram_count: guard.redirect_reprogram_count,
        baseline_reapply_count: guard.baseline_reapply_count,
        last_tick_unix_ms: guard.last_tick_unix_ms,
        last_repair_action: guard.last_repair_action.clone(),
        last_error: guard.last_error.clone(),
    }
}

fn watchdog_tick(
    runtime: &RuntimeState,
    last_redirect_signature: &mut Option<RedirectTargetSignature>,
) -> Result<(), String> {
    let mut errors = Vec::new();

    let redir_plan = runtime.redir_launch_plan();
    let redir_config = match current_runtime_config(redir_plan.clone()) {
        Ok(config) => config,
        Err(message) => {
            errors.push(format!("today-redir config: {message}"));
            redir_plan.config.clone()
        }
    };
    let singbox_plan = runtime.singbox_launch_plan(redir_config.default_socks5.clone());

    if redir_config.default_socks5.is_some() {
        let before = singbox_snapshot_from_global_or_plan(singbox_plan.clone());
        if !before.running || !before.socks5_reachable {
            match apply_singbox_control_action(singbox_plan.clone(), SingboxControlAction::Start) {
                Ok(after) => {
                    if (!before.running && after.running)
                        || (!before.socks5_reachable && after.socks5_reachable)
                    {
                        record_repair(
                            RepairKind::SingboxRestart,
                            format!(
                                "watchdog recovered sing-box pid={} socks5={}",
                                after.process_id.unwrap_or_default(),
                                after.expected_socks5.as_deref().unwrap_or("n/a")
                            ),
                        );
                        service_log("watchdog: recovered sing-box readiness");
                    }
                }
                Err(message) => errors.push(format!("sing-box: {message}")),
            }
        }
    }

    let before_redir = redir_snapshot_from_global_or_plan(redir_plan.clone());
    let redir_snapshot = if before_redir.running {
        before_redir
    } else {
        match apply_redir_control_action(redir_plan.clone(), RedirControlAction::Start) {
            Ok(after) => {
                record_repair(
                    RepairKind::RedirRestart,
                    format!(
                        "watchdog restarted today-redir pid={} listen={}",
                        after.process_id.unwrap_or_default(),
                        after.listen
                    ),
                );
                service_log("watchdog: restarted today-redir");
                after
            }
            Err(message) => {
                errors.push(format!("today-redir: {message}"));
                before_redir
            }
        }
    };

    if let Some(process_id) = redir_snapshot.process_id {
        let upstream_mode = if redir_snapshot.default_socks5.is_some() {
            DriverRedirectUpstreamMode::Socks5
        } else {
            DriverRedirectUpstreamMode::Direct
        };
        let signature = RedirectTargetSignature {
            process_id,
            listen: redir_snapshot.listen.clone(),
            upstream_mode,
        };

        if last_redirect_signature.as_ref() != Some(&signature) {
            match configure_driver_redirect_target(process_id, &redir_snapshot.listen, upstream_mode) {
                Ok(()) => {
                    record_repair(
                        RepairKind::RedirectReprogram,
                        format!(
                            "watchdog reprogrammed redirect pid={} listen={} upstream={}",
                            process_id,
                            redir_snapshot.listen,
                            redirect_mode_name(upstream_mode)
                        ),
                    );
                    service_log("watchdog: reprogrammed driver redirect target");
                    *last_redirect_signature = Some(signature);
                }
                Err(message) => errors.push(format!("redirect-target: {message}")),
            }
        }
    } else {
        errors.push("today-redir has no process id".to_string());
    }

    match query_wfp_baseline_status() {
        Ok(status)
            if !status.baseline_applied || status.callouts_present == 0 || status.filters_present == 0 =>
        {
            match apply_wfp_baseline(runtime.policy_document()) {
                Ok(_) => {
                    record_repair(
                        RepairKind::BaselineReapply,
                        "watchdog reapplied WFP baseline".to_string(),
                    );
                    service_log("watchdog: reapplied WFP baseline");
                }
                Err(message) => errors.push(format!("wfp-baseline: {message}")),
            }
        }
        Ok(_) => {}
        Err(message) => errors.push(format!("wfp-status: {message}")),
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

fn derive_redirect_signature(runtime: &RuntimeState) -> Option<RedirectTargetSignature> {
    let redir = redir_snapshot_from_global_or_plan(runtime.redir_launch_plan());
    let process_id = redir.process_id?;
    let upstream_mode = if redir.default_socks5.is_some() {
        DriverRedirectUpstreamMode::Socks5
    } else {
        DriverRedirectUpstreamMode::Direct
    };
    Some(RedirectTargetSignature {
        process_id,
        listen: redir.listen,
        upstream_mode,
    })
}

fn global_watchdog_state() -> Arc<Mutex<WatchdogState>> {
    WATCHDOG_STATE
        .get_or_init(|| Arc::new(Mutex::new(WatchdogState::default())))
        .clone()
}

fn record_tick() {
    let state = global_watchdog_state();
    let mut guard = state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.tick_count += 1;
    guard.last_tick_unix_ms = Some(unix_millis_now());
}

fn clear_error() {
    let state = global_watchdog_state();
    let mut guard = state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.last_error = None;
}

fn record_error(message: String) {
    let state = global_watchdog_state();
    let mut guard = state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.last_error = Some(message);
}

fn record_repair(kind: RepairKind, action: String) {
    let state = global_watchdog_state();
    let mut guard = state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.repair_count += 1;
    guard.last_repair_action = Some(action);
    match kind {
        RepairKind::RedirRestart => guard.redir_restart_count += 1,
        RepairKind::SingboxRestart => guard.singbox_restart_count += 1,
        RepairKind::RedirectReprogram => guard.redirect_reprogram_count += 1,
        RepairKind::BaselineReapply => guard.baseline_reapply_count += 1,
    }
}

fn sleep_until_next_tick(stop_flag: &AtomicBool, duration: Duration) {
    let deadline = SystemTime::now() + duration;
    while !stop_flag.load(Ordering::SeqCst) {
        if SystemTime::now() >= deadline {
            break;
        }
        thread::sleep(Duration::from_millis(WATCHDOG_SLEEP_SLICE_MS));
    }
}

fn unix_millis_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or_default()
}

fn redirect_mode_name(mode: DriverRedirectUpstreamMode) -> &'static str {
    match mode {
        DriverRedirectUpstreamMode::Direct => "direct",
        DriverRedirectUpstreamMode::Socks5 => "socks5",
    }
}

