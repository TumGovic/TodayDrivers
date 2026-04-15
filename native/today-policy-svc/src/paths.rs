use std::env;
use std::path::PathBuf;

pub const APP_DIR_NAME: &str = "TodayClient";
pub const POLICY_FILE_NAME: &str = "policy.json";
pub const SINGBOX_SOURCE_CONFIG_FILE_NAME: &str = "config.json";
pub const SINGBOX_POLICY_MODE_CONFIG_FILE_NAME: &str = "config.policy-mode.json";
pub const REDIR_CONFIG_FILE_NAME: &str = "today-redir.json";
pub const SINGBOX_STDOUT_LOG_FILE_NAME: &str = "sing-box.stdout.log";
pub const SINGBOX_STDERR_LOG_FILE_NAME: &str = "sing-box.stderr.log";
pub const REDIR_STDOUT_LOG_FILE_NAME: &str = "today-redir.stdout.log";
pub const REDIR_STDERR_LOG_FILE_NAME: &str = "today-redir.stderr.log";
pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\TodayClientPolicySvc";
pub const SERVICE_NAME: &str = "TodayPolicySvc";
pub const DEFAULT_REDIR_LISTEN: &str = "127.0.0.1:19090";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyPaths {
    pub program_data_root: PathBuf,
    pub app_root: PathBuf,
    pub policy_path: PathBuf,
    pub pipe_name: String,
    pub singbox_exe_path: PathBuf,
    pub singbox_source_config_path: PathBuf,
    pub singbox_config_path: PathBuf,
    pub singbox_stdout_log_path: PathBuf,
    pub singbox_stderr_log_path: PathBuf,
    pub redir_exe_path: PathBuf,
    pub redir_config_path: PathBuf,
    pub redir_stdout_log_path: PathBuf,
    pub redir_stderr_log_path: PathBuf,
    pub redir_listen: String,
}

impl PolicyPaths {
    pub fn resolve(
        policy_override: Option<PathBuf>,
        pipe_override: Option<String>,
        singbox_exe_override: Option<PathBuf>,
        redir_exe_override: Option<PathBuf>,
        redir_listen_override: Option<String>,
    ) -> Self {
        let program_data_root = env::var_os("PROGRAMDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        let app_root = program_data_root.join(APP_DIR_NAME);
        let policy_path = policy_override.unwrap_or_else(|| app_root.join(POLICY_FILE_NAME));
        let singbox_exe_path =
            singbox_exe_override.unwrap_or_else(default_singbox_executable_path);
        let redir_exe_path = redir_exe_override.unwrap_or_else(default_redir_executable_path);

        Self {
            program_data_root,
            app_root: app_root.clone(),
            policy_path,
            pipe_name: pipe_override.unwrap_or_else(|| DEFAULT_PIPE_NAME.to_string()),
            singbox_exe_path,
            singbox_source_config_path: app_root.join(SINGBOX_SOURCE_CONFIG_FILE_NAME),
            singbox_config_path: app_root.join(SINGBOX_POLICY_MODE_CONFIG_FILE_NAME),
            singbox_stdout_log_path: app_root.join(SINGBOX_STDOUT_LOG_FILE_NAME),
            singbox_stderr_log_path: app_root.join(SINGBOX_STDERR_LOG_FILE_NAME),
            redir_exe_path,
            redir_config_path: app_root.join(REDIR_CONFIG_FILE_NAME),
            redir_stdout_log_path: app_root.join(REDIR_STDOUT_LOG_FILE_NAME),
            redir_stderr_log_path: app_root.join(REDIR_STDERR_LOG_FILE_NAME),
            redir_listen: redir_listen_override.unwrap_or_else(|| DEFAULT_REDIR_LISTEN.to_string()),
        }
    }
}

fn default_redir_executable_path() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(|dir| dir.join(redir_executable_name())))
        .unwrap_or_else(|| PathBuf::from(redir_executable_name()))
}

fn default_singbox_executable_path() -> PathBuf {
    let exe_name = singbox_executable_name();
    let mut candidates = Vec::new();

    if let Ok(current_exe) = std::env::current_exe() {
        if let Some(parent) = current_exe.parent() {
            candidates.push(parent.join(exe_name));
            candidates.push(parent.join("resources").join(exe_name));
        }
    }

    if let Some(local_app_data) = env::var_os("LOCALAPPDATA") {
        candidates.push(
            PathBuf::from(local_app_data)
                .join(APP_DIR_NAME)
                .join("resources")
                .join(exe_name),
        );
    }

    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join(exe_name));
        candidates.push(cwd.join("resources").join(exe_name));
        candidates.push(cwd.join("src-tauri").join("resources").join(exe_name));
    }

    for candidate in candidates {
        if candidate.exists() {
            return candidate;
        }
    }

    PathBuf::from(exe_name)
}

fn singbox_executable_name() -> &'static str {
    if cfg!(windows) {
        "sing-box.exe"
    } else {
        "sing-box"
    }
}

fn redir_executable_name() -> &'static str {
    if cfg!(windows) {
        "today-redir.exe"
    } else {
        "today-redir"
    }
}
