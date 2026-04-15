use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::driver::{query_driver_status_snapshot, DriverStatusSnapshot};
use crate::legacy_bridge::synchronize_from_source_config;
use crate::paths::PolicyPaths;
use crate::policy::{bootstrap_policy_document, FailurePolicy, TodayPolicyDocument};
use crate::redir::{
    load_or_default_config, snapshot_from_global_or_plan, ManagedRedirConfig, RedirLaunchPlan,
    RedirStatusSnapshot,
};
use crate::singbox::{
    snapshot_from_global_or_plan as singbox_snapshot_from_global_or_plan, SingboxLaunchPlan,
    SingboxStatusSnapshot,
};
use crate::watchdog::{snapshot as watchdog_snapshot, WatchdogStatusSnapshot};
use crate::wfp::{query_wfp_baseline_status, WfpBaselineStatusSnapshot};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PolicyHealthState {
    Ready,
    Degraded,
    Down,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyHealthSnapshot {
    pub state: PolicyHealthState,
    pub policy_mode_ready: bool,
    pub driver_ready: bool,
    pub wfp_ready: bool,
    pub redir_ready: bool,
    pub singbox_ready: bool,
    pub redirect_ready: bool,
    pub watchdog_enabled: bool,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StatusSnapshot {
    pub service_mode: String,
    pub supported_schema_version: u8,
    pub pipe_name: String,
    pub program_data_root: String,
    pub app_root: String,
    pub policy_path: String,
    pub policy_exists: bool,
    pub policy_loaded: bool,
    pub active_rule_count: usize,
    pub total_rule_count: usize,
    pub default_failure_policy: FailurePolicy,
    pub driver: DriverStatusSnapshot,
    pub wfp: WfpBaselineStatusSnapshot,
    pub redir: RedirStatusSnapshot,
    pub singbox: SingboxStatusSnapshot,
    pub health: PolicyHealthSnapshot,
    pub watchdog: WatchdogStatusSnapshot,
}

#[derive(Debug, Clone)]
pub struct RuntimeState {
    paths: PolicyPaths,
    policy: TodayPolicyDocument,
    policy_loaded: bool,
    redir_config: ManagedRedirConfig,
    singbox_runtime_config_path: PathBuf,
}

impl RuntimeState {
    pub fn load(
        policy_override: Option<PathBuf>,
        pipe_override: Option<String>,
        singbox_exe_override: Option<PathBuf>,
        redir_exe_override: Option<PathBuf>,
        redir_listen_override: Option<String>,
    ) -> Result<Self, String> {
        let paths = PolicyPaths::resolve(
            policy_override,
            pipe_override,
            singbox_exe_override,
            redir_exe_override,
            redir_listen_override,
        );
        let legacy_artifacts = synchronize_from_source_config(&paths)?;
        let (policy, policy_loaded, singbox_runtime_config_path) =
            if let Some(artifacts) = legacy_artifacts {
                (
                    artifacts.policy,
                    artifacts.policy_loaded,
                    artifacts.singbox_runtime_config_path,
                )
            } else {
                let (policy, policy_loaded) = load_policy_document(&paths.policy_path)?;
                let singbox_runtime_config_path = if paths.singbox_config_path.exists() {
                    paths.singbox_config_path.clone()
                } else {
                    paths.singbox_source_config_path.clone()
                };
                (policy, policy_loaded, singbox_runtime_config_path)
            };
        let (redir_config, _redir_config_loaded) =
            load_or_default_config(&paths.redir_config_path, &paths.redir_listen)?;

        Ok(Self {
            paths,
            policy,
            policy_loaded,
            redir_config,
            singbox_runtime_config_path,
        })
    }

    pub fn status_snapshot_with_mode(&self, service_mode: &str) -> StatusSnapshot {
        let active_rule_count = self.policy.rules.iter().filter(|rule| rule.enabled).count();
        let redir = snapshot_from_global_or_plan(self.redir_launch_plan());
        let watchdog = watchdog_snapshot();
        let singbox = singbox_snapshot_from_global_or_plan(
            self.singbox_launch_plan(redir.default_socks5.clone()),
        );
        let driver = query_driver_status_snapshot();
        let wfp = query_wfp_baseline_status()
            .unwrap_or_else(|message| WfpBaselineStatusSnapshot::unavailable(message));
        let health = build_health_snapshot(
            self.policy_loaded,
            active_rule_count,
            &driver,
            &wfp,
            &redir,
            &singbox,
            &watchdog,
        );
        StatusSnapshot {
            service_mode: service_mode.to_string(),
            supported_schema_version: self.policy.version,
            pipe_name: self.paths.pipe_name.clone(),
            program_data_root: self.paths.program_data_root.to_string_lossy().to_string(),
            app_root: self.paths.app_root.to_string_lossy().to_string(),
            policy_path: self.paths.policy_path.to_string_lossy().to_string(),
            policy_exists: self.paths.policy_path.exists(),
            policy_loaded: self.policy_loaded,
            active_rule_count,
            total_rule_count: self.policy.rules.len(),
            default_failure_policy: self.policy.default_failure_policy.clone(),
            driver,
            wfp,
            redir,
            singbox,
            health,
            watchdog,
        }
    }

    pub fn pipe_name(&self) -> &str {
        &self.paths.pipe_name
    }

    pub fn policy_document(&self) -> &TodayPolicyDocument {
        &self.policy
    }

    pub fn redir_launch_plan(&self) -> RedirLaunchPlan {
        RedirLaunchPlan {
            exe_path: self.paths.redir_exe_path.clone(),
            config_path: self.paths.redir_config_path.clone(),
            stdout_log_path: self.paths.redir_stdout_log_path.clone(),
            stderr_log_path: self.paths.redir_stderr_log_path.clone(),
            config: self.redir_config.clone(),
        }
    }

    pub fn singbox_launch_plan(&self, expected_socks5: Option<String>) -> SingboxLaunchPlan {
        SingboxLaunchPlan {
            exe_path: self.paths.singbox_exe_path.clone(),
            config_path: self.singbox_runtime_config_path.clone(),
            stdout_log_path: self.paths.singbox_stdout_log_path.clone(),
            stderr_log_path: self.paths.singbox_stderr_log_path.clone(),
            socks5_addr: expected_socks5,
            startup_timeout_ms: 8_000,
        }
    }

    pub fn write_bootstrap_policy(&mut self) -> Result<(), String> {
        if let Some(parent) = self.paths.policy_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create policy directory {:?}: {e}", parent))?;
        }
        let document = bootstrap_policy_document().normalized();
        let payload = serde_json::to_string_pretty(&document).map_err(|e| e.to_string())?;
        fs::write(&self.paths.policy_path, format!("{payload}\n")).map_err(|e| {
            format!(
                "failed to write bootstrap policy {:?}: {e}",
                self.paths.policy_path
            )
        })?;
        self.policy = document;
        self.policy_loaded = true;
        Ok(())
    }
}

fn build_health_snapshot(
    policy_loaded: bool,
    active_rule_count: usize,
    driver: &DriverStatusSnapshot,
    wfp: &WfpBaselineStatusSnapshot,
    redir: &RedirStatusSnapshot,
    singbox: &SingboxStatusSnapshot,
    watchdog: &WatchdogStatusSnapshot,
) -> PolicyHealthSnapshot {
    let driver_ready = driver.service_running && driver.device_accessible;
    let wfp_ready = wfp.baseline_applied && wfp.callouts_present > 0 && wfp.filters_present > 0;
    let redir_ready = redir.running && redir.process_id.is_some();
    let singbox_required = redir.default_socks5.is_some();
    let singbox_ready = if singbox_required {
        singbox.running && singbox.socks5_reachable
    } else {
        true
    };
    let redirect_ready = driver
        .ioctl_status
        .as_ref()
        .map(|status| {
            status.redirect_target_configured
                && status.redirect_target_process_id > 0
                && status.redirect_target_port > 0
        })
        .unwrap_or(false);
    let policy_mode_ready = driver_ready && wfp_ready && redir_ready && singbox_ready && redirect_ready;

    let (state, summary) = if !driver.service_running {
        (PolicyHealthState::Down, "TodayWfp не запущен".to_string())
    } else if !driver.device_accessible {
        (
            PolicyHealthState::Down,
            "Control device TodayWfp недоступен".to_string(),
        )
    } else if !wfp.baseline_applied {
        (
            PolicyHealthState::Down,
            "WFP baseline не применён".to_string(),
        )
    } else if !redir_ready {
        (
            PolicyHealthState::Down,
            "today-redir не запущен или не отдал PID".to_string(),
        )
    } else if singbox_required && !singbox_ready {
        (
            PolicyHealthState::Down,
            "SOCKS5 upstream sing-box недоступен".to_string(),
        )
    } else if !redirect_ready {
        (
            PolicyHealthState::Down,
            "Driver redirect target не запрограммирован".to_string(),
        )
    } else if !policy_loaded || active_rule_count == 0 {
        (
            PolicyHealthState::Degraded,
            "Policy-mode поднят, но policy пустая или не загружена".to_string(),
        )
    } else if driver.service_error.is_some()
        || driver.device_error.is_some()
        || redir.last_error.is_some()
        || singbox.last_error.is_some()
        || wfp.last_error.is_some()
        || watchdog.last_error.is_some()
    {
        (
            PolicyHealthState::Degraded,
            "Policy-mode работает, но есть ошибки recovery/diagnostics".to_string(),
        )
    } else {
        (PolicyHealthState::Ready, "Policy-mode готов".to_string())
    };

    PolicyHealthSnapshot {
        state,
        policy_mode_ready,
        driver_ready,
        wfp_ready,
        redir_ready,
        singbox_ready,
        redirect_ready,
        watchdog_enabled: watchdog.enabled,
        summary,
    }
}

fn load_policy_document(path: &Path) -> Result<(TodayPolicyDocument, bool), String> {
    if !path.exists() {
        return Ok((TodayPolicyDocument::default().normalized(), false));
    }

    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read policy document {:?}: {e}", path))?;
    let normalized_raw = raw.trim_start_matches('\u{feff}');
    let document: TodayPolicyDocument = serde_json::from_str(normalized_raw)
        .map_err(|e| format!("failed to parse policy document {:?}: {e}", path))?;
    Ok((document.normalized(), true))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_policy_returns_default_document() {
        let unique = format!(
            "today-policy-missing-{}-{}.json",
            std::process::id(),
            chrono_like_timestamp()
        );
        let path = std::env::temp_dir().join(unique);
        let (document, loaded) = load_policy_document(&path).expect("default document");
        assert!(!loaded);
        assert_eq!(document.version, 1);
        assert!(document.rules.is_empty());
    }

    #[test]
    fn bootstrap_write_creates_policy_file() {
        let unique_dir = std::env::temp_dir().join(format!(
            "today-policy-test-{}-{}",
            std::process::id(),
            chrono_like_timestamp()
        ));
        let path = unique_dir.join("policy.json");
        let mut runtime =
            RuntimeState::load(Some(path.clone()), None, None, None, None).expect("runtime load");
        runtime.write_bootstrap_policy().expect("bootstrap policy");
        assert!(path.exists());
    }

    #[test]
    fn build_health_snapshot_marks_ready_path() {
        let driver = DriverStatusSnapshot {
            service_name: "TodayWfp".to_string(),
            display_name: "TodayWfp".to_string(),
            service_installed: true,
            service_state: "running".to_string(),
            service_running: true,
            driver_path: "C:\\Windows\\System32\\drivers\\todaywfp.sys".to_string(),
            driver_path_exists: true,
            device_path: r"\\.\TodayWfpControl".to_string(),
            device_accessible: true,
            ioctl_status: Some(crate::driver::DriverIoctlStatusSnapshot {
                version: 5,
                size: 0,
                bfe_state: 3,
                bfe_state_name: "running".to_string(),
                runtime_callout_count: 6,
                runtime_callouts_registered: 6,
                managed_callouts_installed: 0,
                filters_installed: 8,
                engine_open: false,
                provider_added: false,
                sublayer_added: false,
                last_layer_id: 0,
                last_process_id: 0,
                last_remote_port: 0,
                last_decision: 0,
                last_decision_name: "unknown".to_string(),
                last_rule_tag: 0,
                last_priority: 0,
                classify_count: 0,
                vpn_inspect_classify_count: 0,
                last_filter_id: 0,
                last_filter_context: 0,
                redirect_target_configured: true,
                redirect_address_family: 4,
                redirect_address_family_name: "ipv4".to_string(),
                redirect_upstream_mode: 2,
                redirect_upstream_mode_name: "socks5".to_string(),
                redirect_target_process_id: 1234,
                redirect_target_port: 19090,
                redirect_classify_count: 0,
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
            }),
            service_error: None,
            device_error: None,
        };
        let wfp = WfpBaselineStatusSnapshot {
            session_mode: "user_mode".to_string(),
            provider_present: true,
            sublayer_present: true,
            callouts_present: 4,
            filters_present: 6,
            baseline_applied: true,
            last_error: None,
        };
        let redir = RedirStatusSnapshot {
            exe_path: "today-redir.exe".to_string(),
            exe_exists: true,
            config_path: "today-redir.json".to_string(),
            stdout_log_path: "today-redir.stdout.log".to_string(),
            stderr_log_path: "today-redir.stderr.log".to_string(),
            listen: "127.0.0.1:19090".to_string(),
            default_socks5: Some("127.0.0.1:7891".to_string()),
            running: true,
            process_id: Some(1234),
            last_exit_code: None,
            last_error: None,
        };
        let singbox = SingboxStatusSnapshot {
            exe_path: "sing-box.exe".to_string(),
            exe_exists: true,
            config_path: "config.json".to_string(),
            config_exists: true,
            expected_socks5: Some("127.0.0.1:7891".to_string()),
            running: true,
            owned_by_service: true,
            socks5_reachable: true,
            process_id: Some(5678),
            last_exit_code: None,
            last_error: None,
        };
        let watchdog = WatchdogStatusSnapshot {
            enabled: true,
            interval_ms: 1500,
            tick_count: 1,
            repair_count: 0,
            redir_restart_count: 0,
            singbox_restart_count: 0,
            redirect_reprogram_count: 0,
            baseline_reapply_count: 0,
            last_tick_unix_ms: Some(1),
            last_repair_action: None,
            last_error: None,
        };

        let health = build_health_snapshot(true, 1, &driver, &wfp, &redir, &singbox, &watchdog);
        assert_eq!(health.state, PolicyHealthState::Ready);
        assert!(health.policy_mode_ready);
    }

    fn chrono_like_timestamp() -> u128 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos()
    }
}
