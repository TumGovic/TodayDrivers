use std::fs::{self, File};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW_FLAGS: u32 = 0x0800_0000 | 0x0000_0008;

#[derive(Debug, Clone)]
pub struct SingboxLaunchPlan {
    pub exe_path: PathBuf,
    pub config_path: PathBuf,
    pub stdout_log_path: PathBuf,
    pub stderr_log_path: PathBuf,
    pub socks5_addr: Option<String>,
    pub startup_timeout_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SingboxStatusSnapshot {
    pub exe_path: String,
    pub exe_exists: bool,
    pub config_path: String,
    pub config_exists: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_socks5: Option<String>,
    pub running: bool,
    pub owned_by_service: bool,
    pub socks5_reachable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

pub struct SingboxSupervisor {
    plan: SingboxLaunchPlan,
    child: Option<Child>,
    owned_by_service: bool,
    last_exit_code: Option<i32>,
    last_error: Option<String>,
}

static GLOBAL_SUPERVISOR: OnceLock<Arc<Mutex<SingboxSupervisor>>> = OnceLock::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SingboxControlAction {
    Start,
    Stop,
    Restart,
}

impl SingboxControlAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start_singbox",
            Self::Stop => "stop_singbox",
            Self::Restart => "restart_singbox",
        }
    }
}

pub fn global_supervisor(plan: SingboxLaunchPlan) -> Arc<Mutex<SingboxSupervisor>> {
    GLOBAL_SUPERVISOR
        .get_or_init(|| Arc::new(Mutex::new(SingboxSupervisor::new(plan))))
        .clone()
}

pub fn snapshot_from_global_or_plan(plan: SingboxLaunchPlan) -> SingboxStatusSnapshot {
    let supervisor = global_supervisor(plan.clone());
    with_supervisor(supervisor, {
        let updated_plan = plan.clone();
        move |guard| {
        guard.update_plan(updated_plan);
        Ok(guard.snapshot())
    }
    })
    .unwrap_or_else(|message| {
        let mut snapshot = SingboxStatusSnapshot::from_plan(&plan);
        snapshot.last_error = Some(message);
        snapshot
    })
}

pub fn apply_control_action(
    plan: SingboxLaunchPlan,
    action: SingboxControlAction,
) -> Result<SingboxStatusSnapshot, String> {
    let supervisor = global_supervisor(plan.clone());
    with_supervisor(supervisor, move |guard| {
        guard.update_plan(plan);
        match action {
            SingboxControlAction::Start => {
                guard.ensure_ready()?;
                Ok(guard.snapshot())
            }
            SingboxControlAction::Stop => {
                guard.stop()?;
                Ok(guard.snapshot())
            }
            SingboxControlAction::Restart => {
                guard.restart()?;
                Ok(guard.snapshot())
            }
        }
    })
}

impl SingboxStatusSnapshot {
    pub fn from_plan(plan: &SingboxLaunchPlan) -> Self {
        Self {
            exe_path: plan.exe_path.to_string_lossy().to_string(),
            exe_exists: plan.exe_path.exists(),
            config_path: plan.config_path.to_string_lossy().to_string(),
            config_exists: plan.config_path.exists(),
            expected_socks5: plan.socks5_addr.clone(),
            running: false,
            owned_by_service: false,
            socks5_reachable: endpoint_reachable(plan.socks5_addr.as_deref()).unwrap_or(false),
            process_id: None,
            last_exit_code: None,
            last_error: None,
        }
    }
}

impl SingboxSupervisor {
    pub fn new(plan: SingboxLaunchPlan) -> Self {
        Self {
            plan,
            child: None,
            owned_by_service: false,
            last_exit_code: None,
            last_error: None,
        }
    }

    pub fn update_plan(&mut self, plan: SingboxLaunchPlan) {
        self.plan = plan;
    }

    pub fn ensure_ready(&mut self) -> Result<(), String> {
        self.refresh_child_state();

        if self.child.is_none() || !self.owned_by_service {
            if let Some(external) = query_external_process(self.service_owned_pid())? {
                let message = external_process_conflict_message(
                    external.pid,
                    self.plan.socks5_addr.as_deref(),
                    endpoint_reachable(self.plan.socks5_addr.as_deref())?,
                );
                self.last_error = Some(message.clone());
                return Err(message);
            }
        }

        if endpoint_reachable(self.plan.socks5_addr.as_deref())? {
            self.last_error = None;
            return Ok(());
        }

        self.start_owned()?;
        self.wait_until_ready()
    }

    pub fn stop(&mut self) -> Result<(), String> {
        self.refresh_child_state();
        let Some(mut child) = self.child.take() else {
            self.owned_by_service = false;
            self.last_error = None;
            return Ok(());
        };

        if let Err(err) = child.kill() {
            if err.kind() != std::io::ErrorKind::InvalidInput {
                let message = format!("failed to stop sing-box: {err}");
                self.last_error = Some(message.clone());
                return Err(message);
            }
        }

        match child.wait() {
            Ok(_status) => {
                self.owned_by_service = false;
                self.last_exit_code = None;
                self.last_error = None;
                Ok(())
            }
            Err(err) => {
                let message = format!("failed to wait for sing-box shutdown: {err}");
                self.last_error = Some(message.clone());
                Err(message)
            }
        }
    }

    pub fn restart(&mut self) -> Result<(), String> {
        self.refresh_child_state();
        if self.child.is_none() && query_external_process(self.service_owned_pid())?.is_some() {
            let message =
                "cannot restart sing-box because the running instance is not owned by TodayPolicySvc"
                    .to_string();
            self.last_error = Some(message.clone());
            return Err(message);
        }
        self.stop()?;
        self.ensure_ready()
    }

    pub fn snapshot(&mut self) -> SingboxStatusSnapshot {
        self.refresh_child_state();

        let external = query_external_process(self.service_owned_pid()).ok().flatten();
        let mut snapshot = SingboxStatusSnapshot::from_plan(&self.plan);
        snapshot.socks5_reachable = endpoint_reachable(self.plan.socks5_addr.as_deref()).unwrap_or(false);
        let external_message = external.as_ref().map(|process| {
            external_process_conflict_message(
                process.pid,
                self.plan.socks5_addr.as_deref(),
                snapshot.socks5_reachable,
            )
        });

        if let Some(child) = self.child.as_ref() {
            snapshot.running = true;
            snapshot.owned_by_service = self.owned_by_service;
            snapshot.process_id = Some(child.id());
        } else if let Some(process) = external {
            snapshot.running = true;
            snapshot.owned_by_service = false;
            snapshot.process_id = Some(process.pid);
            snapshot.last_exit_code = self.last_exit_code;
        } else {
            snapshot.last_exit_code = self.last_exit_code;
        }

        snapshot.last_error = self.last_error.clone().or(external_message);
        snapshot
    }

    fn start_owned(&mut self) -> Result<(), String> {
        self.refresh_child_state();
        if self.child.is_some() {
            return Ok(());
        }

        if !self.plan.exe_path.exists() {
            let message = format!("sing-box executable does not exist: {:?}", self.plan.exe_path);
            self.last_error = Some(message.clone());
            return Err(message);
        }
        if !self.plan.config_path.exists() {
            let message = format!("sing-box config does not exist: {:?}", self.plan.config_path);
            self.last_error = Some(message.clone());
            return Err(message);
        }

        if let Some(parent) = self.plan.stdout_log_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create sing-box log directory {:?}: {e}", parent))?;
        }

        let stdout = File::create(&self.plan.stdout_log_path).map_err(|e| {
            format!(
                "failed to create sing-box stdout log {:?}: {e}",
                self.plan.stdout_log_path
            )
        })?;
        let stderr = File::create(&self.plan.stderr_log_path).map_err(|e| {
            format!(
                "failed to create sing-box stderr log {:?}: {e}",
                self.plan.stderr_log_path
            )
        })?;

        let mut command = Command::new(&self.plan.exe_path);
        command
            .arg("run")
            .arg("-c")
            .arg(&self.plan.config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr));
        #[cfg(windows)]
        {
            command.creation_flags(CREATE_NO_WINDOW_FLAGS);
        }

        let mut child = command
            .spawn()
            .map_err(|e| format!("failed to spawn sing-box {:?}: {e}", self.plan.exe_path))?;

        std::thread::sleep(Duration::from_millis(250));
        match child.try_wait() {
            Ok(Some(status)) => {
                self.last_exit_code = normalize_exit_code(status);
                let message = format!("sing-box exited during startup: {:?}", status.code());
                self.last_error = Some(message.clone());
                Err(message)
            }
            Ok(None) => {
                self.child = Some(child);
                self.owned_by_service = true;
                self.last_exit_code = None;
                self.last_error = None;
                Ok(())
            }
            Err(err) => {
                let message = format!("failed to query sing-box startup state: {err}");
                self.last_error = Some(message.clone());
                Err(message)
            }
        }
    }

    fn wait_until_ready(&mut self) -> Result<(), String> {
        let Some(expected_addr) = self.plan.socks5_addr.clone() else {
            self.last_error = None;
            return Ok(());
        };

        let deadline = Instant::now() + Duration::from_millis(self.plan.startup_timeout_ms.max(500));
        loop {
            self.refresh_child_state();
            if endpoint_reachable(Some(expected_addr.as_str()))? {
                self.last_error = None;
                return Ok(());
            }
            if self.child.is_none() {
                let message = format!(
                    "sing-box stopped before SOCKS5 endpoint {} became reachable",
                    expected_addr
                );
                self.last_error = Some(message.clone());
                return Err(message);
            }
            if Instant::now() >= deadline {
                let message = format!(
                    "timed out waiting for sing-box SOCKS5 endpoint {}",
                    expected_addr
                );
                self.last_error = Some(message.clone());
                return Err(message);
            }
            std::thread::sleep(Duration::from_millis(150));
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
                self.owned_by_service = false;
            }
            Ok(None) => {}
            Err(err) => {
                self.last_error = Some(format!("failed to query sing-box process: {err}"));
            }
        }
    }

    fn service_owned_pid(&self) -> Option<u32> {
        if self.owned_by_service {
            self.child.as_ref().map(|child| child.id())
        } else {
            None
        }
    }
}

impl Drop for SingboxSupervisor {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn endpoint_reachable(address: Option<&str>) -> Result<bool, String> {
    let Some(address) = address else {
        return Ok(false);
    };

    let mut last_error = None;
    for candidate in address
        .to_socket_addrs()
        .map_err(|e| format!("failed to resolve sing-box endpoint {address}: {e}"))?
    {
        match TcpStream::connect_timeout(&candidate, Duration::from_millis(250)) {
            Ok(stream) => {
                let _ = stream.shutdown(std::net::Shutdown::Both);
                return Ok(true);
            }
            Err(err) => last_error = Some(err),
        }
    }

    let _ = last_error;
    Ok(false)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExternalProcess {
    pid: u32,
}

fn external_process_conflict_message(
    pid: u32,
    endpoint: Option<&str>,
    endpoint_reachable: bool,
) -> String {
    let endpoint = endpoint.unwrap_or("<not configured>");
    if endpoint_reachable {
        format!(
            "external sing-box process is already running (pid={pid}) and owns or may own SOCKS5 endpoint {endpoint}; stop TodayClient or any external sing-box before starting TodayPolicySvc"
        )
    } else {
        format!(
            "external sing-box process is running (pid={pid}) but expected SOCKS5 endpoint {endpoint} is not reachable; stop TodayClient or any external sing-box before starting TodayPolicySvc"
        )
    }
}

fn query_external_process(ignored_pid: Option<u32>) -> Result<Option<ExternalProcess>, String> {
    if !cfg!(windows) {
        return Ok(None);
    }

    let output = Command::new("tasklist")
        .args(["/FI", "IMAGENAME eq sing-box.exe", "/FO", "CSV", "/NH"])
        .output()
        .map_err(|e| format!("failed to run tasklist for sing-box: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if stderr.is_empty() {
            "tasklist failed while querying sing-box".to_string()
        } else {
            stderr
        });
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(parse_tasklist_external_process(stdout.as_ref(), ignored_pid))
}

fn parse_tasklist_external_process(stdout: &str, ignored_pid: Option<u32>) -> Option<ExternalProcess> {
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("INFO:") {
            continue;
        }
        if let Some(pid) = parse_tasklist_csv_pid(trimmed) {
            if Some(pid) == ignored_pid {
                continue;
            }
            return Some(ExternalProcess { pid });
        }
    }
    None
}

fn parse_tasklist_csv_pid(line: &str) -> Option<u32> {
    let normalized = line.trim();
    if !normalized.starts_with('"') {
        return None;
    }
    let fields: Vec<String> = normalized
        .trim_matches('\r')
        .split("\",\"")
        .map(|value| value.trim_matches('"').to_string())
        .collect();
    if fields.len() < 2 {
        return None;
    }
    fields[1].parse::<u32>().ok()
}

fn normalize_exit_code(status: ExitStatus) -> Option<i32> {
    status.code()
}

fn with_supervisor<T>(
    supervisor: Arc<Mutex<SingboxSupervisor>>,
    action: impl FnOnce(&mut SingboxSupervisor) -> Result<T, String>,
) -> Result<T, String> {
    let mut guard = supervisor
        .lock()
        .map_err(|_| "sing-box supervisor mutex is poisoned".to_string())?;
    action(&mut guard)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_from_plan_is_stopped_by_default() {
        let plan = SingboxLaunchPlan {
            exe_path: PathBuf::from(r"C:\temp\sing-box.exe"),
            config_path: PathBuf::from(r"C:\temp\config.json"),
            stdout_log_path: PathBuf::from(r"C:\temp\sing-box.stdout.log"),
            stderr_log_path: PathBuf::from(r"C:\temp\sing-box.stderr.log"),
            socks5_addr: Some("127.0.0.1:7891".to_string()),
            startup_timeout_ms: 5_000,
        };

        let snapshot = SingboxStatusSnapshot::from_plan(&plan);
        assert!(!snapshot.running);
        assert_eq!(snapshot.expected_socks5.as_deref(), Some("127.0.0.1:7891"));
    }

    #[test]
    fn parse_tasklist_csv_pid_handles_standard_output() {
        let pid = parse_tasklist_csv_pid("\"sing-box.exe\",\"1234\",\"Console\",\"1\",\"12,000 K\"");
        assert_eq!(pid, Some(1234));
    }

    #[test]
    fn external_process_conflict_message_mentions_endpoint_owner_when_reachable() {
        let message = external_process_conflict_message(4321, Some("127.0.0.1:7891"), true);
        assert!(message.contains("pid=4321"));
        assert!(message.contains("127.0.0.1:7891"));
        assert!(message.contains("TodayPolicySvc"));
    }

    #[test]
    fn parse_tasklist_external_process_skips_ignored_pid() {
        let stdout = "\"sing-box.exe\",\"21416\",\"Console\",\"1\",\"12,000 K\"\r\n\"sing-box.exe\",\"9999\",\"Console\",\"1\",\"12,000 K\"\r\n";
        let process = parse_tasklist_external_process(stdout, Some(21416));
        assert_eq!(process.map(|entry| entry.pid), Some(9999));
    }
}
