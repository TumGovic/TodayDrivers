#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompiledFilterAction {
    VpnInspect,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledWfpFilterSpec {
    pub action: CompiledFilterAction,
    pub rule_id: String,
    pub rule_name: String,
    pub path: String,
    pub app_id: Vec<u8>,
    pub priority: u32,
    pub rule_tag: u32,
    pub path_tag: u32,
}

#[cfg(windows)]
mod windows_impl {
    use super::{CompiledFilterAction, CompiledWfpFilterSpec};
    use crate::policy::{PolicyMatch, TodayPolicyDocument, TrafficDecision};
    use std::collections::{BTreeMap, BTreeSet};
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_NO_MORE_FILES, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FwpmFreeMemory0, FwpmGetAppIdFromFileName0, FWP_BYTE_BLOB,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    pub fn compile_policy_filters(
        policy: &TodayPolicyDocument,
    ) -> Result<Vec<CompiledWfpFilterSpec>, String> {
        let running_paths = resolve_running_process_paths()?;
        let mut seen = BTreeSet::<String>::new();
        let mut compiled = Vec::new();

        for rule in policy.rules.iter().filter(|rule| rule.enabled) {
            let action = match rule.decision {
                TrafficDecision::Vpn => CompiledFilterAction::VpnInspect,
                TrafficDecision::Block => CompiledFilterAction::Block,
                TrafficDecision::Direct => continue,
            };

            let paths = resolve_rule_paths(&rule.match_config, &running_paths);
            for path in paths {
                let app_id = match app_id_from_filename(&path) {
                    Ok(value) => value,
                    Err(_) => continue,
                };
                let fingerprint = format!(
                    "{}|{}|{}",
                    rule.id,
                    match action {
                        CompiledFilterAction::VpnInspect => "vpn",
                        CompiledFilterAction::Block => "block",
                    },
                    path.to_ascii_lowercase()
                );
                if !seen.insert(fingerprint) {
                    continue;
                }

                compiled.push(CompiledWfpFilterSpec {
                    action,
                    rule_id: rule.id.clone(),
                    rule_name: rule.name.clone(),
                    path_tag: stable_tag(&path.to_ascii_lowercase()),
                    path,
                    app_id,
                    priority: rule.priority,
                    rule_tag: stable_tag(&rule.id),
                });
            }
        }

        Ok(compiled)
    }

    fn resolve_rule_paths(
        rule_match: &PolicyMatch,
        running_paths: &BTreeMap<String, BTreeSet<String>>,
    ) -> BTreeSet<String> {
        let mut paths = BTreeSet::new();

        for path in &rule_match.exe_paths {
            let trimmed = path.trim();
            if !trimmed.is_empty() {
                paths.insert(trimmed.to_string());
            }
        }

        for app_id in &rule_match.app_ids {
            let trimmed = app_id.trim();
            if looks_like_windows_exe_path(trimmed) {
                paths.insert(trimmed.to_string());
            }
        }

        for exe_name in &rule_match.exe_names {
            let key = exe_name.trim().to_ascii_lowercase();
            if let Some(found) = running_paths.get(&key) {
                paths.extend(found.iter().cloned());
            }
        }

        paths
    }

    fn looks_like_windows_exe_path(value: &str) -> bool {
        value.len() > 4
            && value.as_bytes().get(1) == Some(&b':')
            && value.contains('\\')
            && value.to_ascii_lowercase().ends_with(".exe")
    }

    fn stable_tag(value: &str) -> u32 {
        // FNV-1a 32-bit is enough here: we only need a stable opaque tag for kernel logs/stats.
        let mut hash = 0x811C9DC5u32;
        for byte in value.as_bytes() {
            hash ^= u32::from(*byte);
            hash = hash.wrapping_mul(0x0100_0193);
        }
        hash
    }

    fn resolve_running_process_paths() -> Result<BTreeMap<String, BTreeSet<String>>, String> {
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snapshot == INVALID_HANDLE_VALUE {
            let error = unsafe { windows_sys::Win32::Foundation::GetLastError() };
            return Err(format!("CreateToolhelp32Snapshot failed with error {error}"));
        }

        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut results = BTreeMap::<String, BTreeSet<String>>::new();

        let first_ok = unsafe { Process32FirstW(snapshot, &mut entry) };
        if first_ok == 0 {
            let error = unsafe { windows_sys::Win32::Foundation::GetLastError() };
            unsafe {
                CloseHandle(snapshot);
            }
            if error == ERROR_NO_MORE_FILES {
                return Ok(results);
            }
            return Err(format!("Process32FirstW failed with error {error}"));
        }

        loop {
            let exe_name = utf16_cstr_to_string(&entry.szExeFile);
            if !exe_name.is_empty() {
                if let Some(path) = query_process_image_path(entry.th32ProcessID) {
                    results
                        .entry(exe_name.to_ascii_lowercase())
                        .or_default()
                        .insert(path);
                }
            }

            let next_ok = unsafe { Process32NextW(snapshot, &mut entry) };
            if next_ok == 0 {
                let error = unsafe { windows_sys::Win32::Foundation::GetLastError() };
                unsafe {
                    CloseHandle(snapshot);
                }
                if error == ERROR_NO_MORE_FILES {
                    break;
                }
                return Err(format!("Process32NextW failed with error {error}"));
            }
        }

        Ok(results)
    }

    fn query_process_image_path(process_id: u32) -> Option<String> {
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, process_id) };
        if handle.is_null() {
            return None;
        }

        let mut size = 32768u32;
        let mut buffer = vec![0u16; size as usize];
        let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut size) };
        unsafe {
            CloseHandle(handle);
        }
        if ok == 0 || size == 0 {
            return None;
        }

        Some(String::from_utf16_lossy(&buffer[..size as usize]))
    }

    fn app_id_from_filename(path: &str) -> Result<Vec<u8>, String> {
        let wide = wide_null(path);
        let mut blob_ptr: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        let status = unsafe { FwpmGetAppIdFromFileName0(wide.as_ptr(), &mut blob_ptr) };
        if status != 0 {
            return Err(format!("FwpmGetAppIdFromFileName0 failed with 0x{status:08X}"));
        }
        if blob_ptr.is_null() {
            return Err(format!("FwpmGetAppIdFromFileName0 returned null app id for {path}"));
        }

        let blob = unsafe { &*blob_ptr };
        let bytes = unsafe { std::slice::from_raw_parts(blob.data, blob.size as usize) }.to_vec();
        let mut free_ptr = blob_ptr as *mut core::ffi::c_void;
        unsafe {
            FwpmFreeMemory0(&mut free_ptr);
        }
        Ok(bytes)
    }

    fn utf16_cstr_to_string(buffer: &[u16]) -> String {
        let length = buffer.iter().position(|value| *value == 0).unwrap_or(buffer.len());
        String::from_utf16_lossy(&buffer[..length])
    }

    fn wide_null(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }
}

#[cfg(windows)]
pub use windows_impl::compile_policy_filters;

#[cfg(not(windows))]
pub fn compile_policy_filters(
    _policy: &crate::policy::TodayPolicyDocument,
) -> Result<Vec<CompiledWfpFilterSpec>, String> {
    Ok(Vec::new())
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::policy::{
        DnsMode, FailurePolicy, PolicyMatch, PolicyRule, TodayPolicyDocument, TrafficClass,
        TrafficDecision,
    };

    #[test]
    fn compile_policy_filters_resolves_explicit_exe_paths() {
        let policy = TodayPolicyDocument {
            version: 1,
            default_failure_policy: FailurePolicy::FailClosed,
            rules: vec![
                PolicyRule {
                    id: "vpn-powershell".to_string(),
                    name: "PowerShell".to_string(),
                    description: String::new(),
                    enabled: true,
                    decision: TrafficDecision::Vpn,
                    traffic_class: TrafficClass::Interactive,
                    failure_policy: FailurePolicy::FailClosed,
                    dns_mode: DnsMode::ForceVpnDns,
                    priority: 100,
                    match_config: PolicyMatch {
                        exe_names: vec![],
                        exe_paths: vec![r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_string()],
                        app_ids: vec![],
                    },
                },
                PolicyRule {
                    id: "block-cmd".to_string(),
                    name: "Cmd".to_string(),
                    description: String::new(),
                    enabled: true,
                    decision: TrafficDecision::Block,
                    traffic_class: TrafficClass::Background,
                    failure_policy: FailurePolicy::FailClosed,
                    dns_mode: DnsMode::Inherit,
                    priority: 200,
                    match_config: PolicyMatch {
                        exe_names: vec![],
                        exe_paths: vec![r"C:\Windows\System32\cmd.exe".to_string()],
                        app_ids: vec![],
                    },
                },
            ],
        };

        let compiled = compile_policy_filters(&policy).expect("compiled filters");
        assert_eq!(compiled.len(), 2);
        assert!(compiled.iter().any(|item| item.rule_id == "vpn-powershell"));
        assert!(compiled.iter().any(|item| item.rule_id == "block-cmd"));
        assert!(compiled.iter().all(|item| !item.app_id.is_empty()));
    }
}
