use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManagedRedirConfig {
    pub listen: String,
    #[serde(default)]
    pub default_socks5: Option<String>,
    pub connect_timeout_ms: u64,
    pub header_timeout_ms: u64,
}

#[derive(Debug, Clone)]
pub struct RedirLaunchPlan {
    pub exe_path: PathBuf,
    pub config_path: PathBuf,
    pub stdout_log_path: PathBuf,
    pub stderr_log_path: PathBuf,
    pub config: ManagedRedirConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RedirStatusSnapshot {
    pub exe_path: String,
    pub exe_exists: bool,
    pub config_path: String,
    pub stdout_log_path: String,
    pub stderr_log_path: String,
    pub listen: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_socks5: Option<String>,
    pub running: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

impl Default for ManagedRedirConfig {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:19090".to_string(),
            default_socks5: None,
            connect_timeout_ms: 5_000,
            header_timeout_ms: 3_000,
        }
    }
}

impl ManagedRedirConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.listen.trim().is_empty() {
            return Err("today-redir listen must not be empty".to_string());
        }
        if self.connect_timeout_ms == 0 {
            return Err("today-redir connect_timeout_ms must be greater than zero".to_string());
        }
        if self.header_timeout_ms == 0 {
            return Err("today-redir header_timeout_ms must be greater than zero".to_string());
        }
        Ok(())
    }
}

impl RedirStatusSnapshot {
    pub fn from_plan(plan: &RedirLaunchPlan) -> Self {
        Self {
            exe_path: plan.exe_path.to_string_lossy().to_string(),
            exe_exists: plan.exe_path.exists(),
            config_path: plan.config_path.to_string_lossy().to_string(),
            stdout_log_path: plan.stdout_log_path.to_string_lossy().to_string(),
            stderr_log_path: plan.stderr_log_path.to_string_lossy().to_string(),
            listen: plan.config.listen.clone(),
            default_socks5: plan.config.default_socks5.clone(),
            running: false,
            process_id: None,
            last_exit_code: None,
            last_error: None,
        }
    }
}

pub struct RedirSupervisor {
    plan: RedirLaunchPlan,
    child: Option<Child>,
    last_exit_code: Option<i32>,
    last_error: Option<String>,
}

static GLOBAL_SUPERVISOR: OnceLock<Arc<Mutex<RedirSupervisor>>> = OnceLock::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirControlAction {
    Start,
    Stop,
    Restart,
    ReloadConfig,
}

impl RedirControlAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start_redir",
            Self::Stop => "stop_redir",
            Self::Restart => "restart_redir",
            Self::ReloadConfig => "reload_redir_config",
        }
    }
}

pub fn global_supervisor(plan: RedirLaunchPlan) -> Arc<Mutex<RedirSupervisor>> {
    GLOBAL_SUPERVISOR
        .get_or_init(|| Arc::new(Mutex::new(RedirSupervisor::new(plan))))
        .clone()
}

pub fn snapshot_from_global_or_plan(plan: RedirLaunchPlan) -> RedirStatusSnapshot {
    let supervisor = global_supervisor(plan.clone());
    with_supervisor(supervisor, {
        let updated_plan = plan.clone();
        move |guard| {
            guard.update_plan(updated_plan);
            Ok(guard.snapshot())
        }
    })
    .unwrap_or_else(|message| {
        let mut snapshot = RedirStatusSnapshot::from_plan(&plan);
        snapshot.last_error = Some(message);
        snapshot
    })
}

pub fn apply_control_action(
    plan: RedirLaunchPlan,
    action: RedirControlAction,
) -> Result<RedirStatusSnapshot, String> {
    let supervisor = global_supervisor(plan.clone());
    with_supervisor(supervisor, move |guard| {
        guard.update_plan(plan);
        match action {
            RedirControlAction::Start => {
                guard.start()?;
                Ok(guard.snapshot())
            }
            RedirControlAction::Stop => {
                guard.stop()?;
                Ok(guard.snapshot())
            }
            RedirControlAction::Restart => {
                guard.restart()?;
                Ok(guard.snapshot())
            }
            RedirControlAction::ReloadConfig => {
                guard.reload_config()?;
                Ok(guard.snapshot())
            }
        }
    })
}

pub fn load_or_default_config(
    config_path: &Path,
    default_listen: &str,
) -> Result<(ManagedRedirConfig, bool), String> {
    if !config_path.exists() {
        let config = ManagedRedirConfig {
            listen: default_listen.to_string(),
            ..ManagedRedirConfig::default()
        };
        config.validate()?;
        return Ok((config, false));
    }

    let raw = fs::read_to_string(config_path)
        .map_err(|e| format!("failed to read today-redir config {:?}: {e}", config_path))?;
    let normalized_raw = raw.trim_start_matches('\u{feff}');
    if normalized_raw.trim().is_empty() {
        let config = ManagedRedirConfig {
            listen: default_listen.to_string(),
            ..ManagedRedirConfig::default()
        };
        config.validate()?;
        return Ok((config, false));
    }
    let config: ManagedRedirConfig = serde_json::from_str(normalized_raw)
        .map_err(|e| format!("failed to parse today-redir config {:?}: {e}", config_path))?;
    config.validate()?;
    Ok((config, true))
}

pub fn current_runtime_config(plan: RedirLaunchPlan) -> Result<ManagedRedirConfig, String> {
    let supervisor = global_supervisor(plan.clone());
    with_supervisor(supervisor, move |guard| {
        guard.update_plan(plan);
        Ok(guard.current_config())
    })
}

pub fn apply_runtime_config(
    plan: RedirLaunchPlan,
    config: ManagedRedirConfig,
) -> Result<RedirStatusSnapshot, String> {
    config.validate()?;
    let supervisor = global_supervisor(plan.clone());
    with_supervisor(supervisor, move |guard| {
        guard.update_plan(plan);
        guard.apply_config(config)?;
        Ok(guard.snapshot())
    })
}

impl RedirSupervisor {
    pub fn new(plan: RedirLaunchPlan) -> Self {
        Self {
            plan,
            child: None,
            last_exit_code: None,
            last_error: None,
        }
    }

    pub fn start(&mut self) -> Result<(), String> {
        self.refresh_child_state();
        if self.child.is_some() {
            return Ok(());
        }

        write_config(&self.plan)?;
        if !self.plan.exe_path.exists() {
            let message = format!("today-redir executable does not exist: {:?}", self.plan.exe_path);
            self.last_error = Some(message.clone());
            return Err(message);
        }

        if let Some(parent) = self.plan.stdout_log_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create today-redir log directory {:?}: {e}", parent))?;
        }

        let stdout = File::create(&self.plan.stdout_log_path).map_err(|e| {
            format!(
                "failed to create today-redir stdout log {:?}: {e}",
                self.plan.stdout_log_path
            )
        })?;
        let stderr = File::create(&self.plan.stderr_log_path).map_err(|e| {
            format!(
                "failed to create today-redir stderr log {:?}: {e}",
                self.plan.stderr_log_path
            )
        })?;

        let mut child = Command::new(&self.plan.exe_path)
            .arg("serve")
            .arg("--config-path")
            .arg(&self.plan.config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr))
            .spawn()
            .map_err(|e| format!("failed to spawn today-redir {:?}: {e}", self.plan.exe_path))?;

        std::thread::sleep(Duration::from_millis(250));
        match child.try_wait() {
            Ok(Some(status)) => {
                self.last_exit_code = normalize_exit_code(status);
                let message = format!("today-redir exited during startup: {:?}", status.code());
                self.last_error = Some(message.clone());
                Err(message)
            }
            Ok(None) => {
                self.last_exit_code = None;
                self.last_error = None;
                self.child = Some(child);
                Ok(())
            }
            Err(err) => {
                let message = format!("failed to query today-redir startup state: {err}");
                self.last_error = Some(message.clone());
                Err(message)
            }
        }
    }

    pub fn update_plan(&mut self, plan: RedirLaunchPlan) {
        self.plan = plan;
    }

    pub fn stop(&mut self) -> Result<(), String> {
        let Some(mut child) = self.child.take() else {
            self.last_error = None;
            return Ok(());
        };

        if let Err(err) = child.kill() {
            if err.kind() != std::io::ErrorKind::InvalidInput {
                let message = format!("failed to stop today-redir: {err}");
                self.last_error = Some(message.clone());
                return Err(message);
            }
        }

        match child.wait() {
            Ok(_status) => {
                self.last_exit_code = None;
                self.last_error = None;
                Ok(())
            }
            Err(err) => {
                let message = format!("failed to wait for today-redir shutdown: {err}");
                self.last_error = Some(message.clone());
                Err(message)
            }
        }
    }

    pub fn snapshot(&mut self) -> RedirStatusSnapshot {
        self.refresh_child_state();
        let mut snapshot = RedirStatusSnapshot::from_plan(&self.plan);
        if let Some(child) = self.child.as_ref() {
            snapshot.running = true;
            snapshot.process_id = Some(child.id());
        } else {
            snapshot.last_exit_code = self.last_exit_code;
        }
        snapshot.last_error = self.last_error.clone();
        snapshot
    }

    pub fn current_config(&self) -> ManagedRedirConfig {
        self.plan.config.clone()
    }

    pub fn restart(&mut self) -> Result<(), String> {
        self.stop()?;
        self.start()
    }

    pub fn reload_config(&mut self) -> Result<(), String> {
        if self.child.is_some() {
            self.restart()
        } else {
            write_config(&self.plan)?;
            self.last_error = None;
            Ok(())
        }
    }

    pub fn apply_config(&mut self, config: ManagedRedirConfig) -> Result<(), String> {
        config.validate()?;
        self.plan.config = config;
        if self.child.is_some() {
            self.restart()
        } else {
            write_config(&self.plan)?;
            self.last_error = None;
            Ok(())
        }
    }

    fn refresh_child_state(&mut self) {
        let Some(child) = self.child.as_mut() else {
            return;
        };

        match child.try_wait() {
            Ok(Some(status)) => {
                self.last_exit_code = normalize_exit_code(status);
                self.child = None;
            }
            Ok(None) => {}
            Err(err) => {
                self.last_error = Some(format!("failed to query today-redir process: {err}"));
            }
        }
    }
}

impl Drop for RedirSupervisor {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn write_config(plan: &RedirLaunchPlan) -> Result<(), String> {
    plan.config.validate()?;
    if let Some(parent) = plan.config_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create today-redir config directory {:?}: {e}", parent))?;
    }
    let payload = serde_json::to_string_pretty(&plan.config).map_err(|e| e.to_string())?;
    fs::write(&plan.config_path, format!("{payload}\n")).map_err(|e| {
        format!(
            "failed to write today-redir config {:?}: {e}",
            plan.config_path
        )
    })
}

fn normalize_exit_code(status: ExitStatus) -> Option<i32> {
    status.code()
}

fn with_supervisor<T>(
    supervisor: Arc<Mutex<RedirSupervisor>>,
    action: impl FnOnce(&mut RedirSupervisor) -> Result<T, String>,
) -> Result<T, String> {
    let mut guard = supervisor
        .lock()
        .map_err(|_| "today-redir supervisor mutex is poisoned".to_string())?;
    action(&mut guard)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_from_plan_is_stopped_by_default() {
        let plan = RedirLaunchPlan {
            exe_path: PathBuf::from(r"C:\temp\today-redir.exe"),
            config_path: PathBuf::from(r"C:\temp\today-redir.json"),
            stdout_log_path: PathBuf::from(r"C:\temp\today-redir.stdout.log"),
            stderr_log_path: PathBuf::from(r"C:\temp\today-redir.stderr.log"),
            config: ManagedRedirConfig::default(),
        };

        let snapshot = RedirStatusSnapshot::from_plan(&plan);
        assert!(!snapshot.running);
        assert_eq!(snapshot.listen, "127.0.0.1:19090");
    }

    #[test]
    fn write_config_persists_json_file() {
        let unique_dir = std::env::temp_dir().join(format!(
            "today-redir-config-test-{}-{}",
            std::process::id(),
            chrono_like_timestamp()
        ));
        let plan = RedirLaunchPlan {
            exe_path: unique_dir.join("today-redir.exe"),
            config_path: unique_dir.join("today-redir.json"),
            stdout_log_path: unique_dir.join("today-redir.stdout.log"),
            stderr_log_path: unique_dir.join("today-redir.stderr.log"),
            config: ManagedRedirConfig {
                listen: "127.0.0.1:19999".to_string(),
                default_socks5: Some("127.0.0.1:7891".to_string()),
                connect_timeout_ms: 2_000,
                header_timeout_ms: 1_000,
            },
        };

        write_config(&plan).unwrap();
        let raw = fs::read_to_string(&plan.config_path).unwrap();
        assert!(raw.contains("\"listen\": \"127.0.0.1:19999\""));
        assert!(raw.contains("\"default_socks5\": \"127.0.0.1:7891\""));
    }

    fn chrono_like_timestamp() -> u128 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos()
    }
}
