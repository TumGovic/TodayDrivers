use std::fs;
use std::path::PathBuf;

use serde_json::{Map, Value};

use crate::paths::PolicyPaths;
use crate::policy::{
    DnsMode, FailurePolicy, PolicyMatch, PolicyRule, TodayPolicyDocument, TrafficClass,
    TrafficDecision,
};

#[derive(Debug, Clone)]
pub struct LegacyBridgeArtifacts {
    pub policy: TodayPolicyDocument,
    pub policy_loaded: bool,
    pub singbox_runtime_config_path: PathBuf,
}

pub fn synchronize_from_source_config(
    paths: &PolicyPaths,
) -> Result<Option<LegacyBridgeArtifacts>, String> {
    if !paths.singbox_source_config_path.exists() {
        return Ok(None);
    }

    let source = read_json_value(&paths.singbox_source_config_path)?;
    let policy = import_policy_from_legacy_config(&source);
    let runtime_config = build_policy_mode_singbox_config(&source)?;

    write_json_pretty(&paths.policy_path, &policy)?;
    write_json_pretty(&paths.singbox_config_path, &runtime_config)?;

    Ok(Some(LegacyBridgeArtifacts {
        policy,
        policy_loaded: true,
        singbox_runtime_config_path: paths.singbox_config_path.clone(),
    }))
}

fn import_policy_from_legacy_config(source: &Value) -> TodayPolicyDocument {
    let mut rules = Vec::new();
    let route_rules = source
        .get("route")
        .and_then(|value| value.get("rules"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    for (index, rule) in route_rules.iter().enumerate() {
        if rule.get("action").and_then(Value::as_str) != Some("route") {
            continue;
        }

        let Some(outbound) = rule.get("outbound").and_then(Value::as_str) else {
            continue;
        };
        let Some(decision) = decision_from_outbound(outbound) else {
            continue;
        };

        let mut exe_names = string_vec(rule.get("process_name"));
        let mut exe_paths = string_vec(rule.get("process_path"));
        augment_known_companion_paths(&decision, &mut exe_names, &mut exe_paths);
        if exe_names.is_empty() && exe_paths.is_empty() {
            continue;
        }

        let (traffic_class, failure_policy, dns_mode) = match decision {
            TrafficDecision::Vpn => (
                TrafficClass::Interactive,
                FailurePolicy::FailClosed,
                DnsMode::ForceVpnDns,
            ),
            TrafficDecision::Direct => (
                TrafficClass::DirectBulk,
                FailurePolicy::FailOpen,
                DnsMode::ForceSystemDns,
            ),
            TrafficDecision::Block => (
                TrafficClass::Background,
                FailurePolicy::FailClosed,
                DnsMode::Inherit,
            ),
        };

        rules.push(PolicyRule {
            id: format!("legacy-route-{}-{}", index + 1, decision_slug(&decision)),
            name: format!("Legacy route {} -> {}", index + 1, outbound),
            description: format!(
                "Imported from legacy sing-box process rule #{}, outbound {}.",
                index + 1,
                outbound
            ),
            enabled: true,
            decision,
            traffic_class,
            failure_policy,
            dns_mode,
            priority: 100 + (index as u32 * 10),
            match_config: PolicyMatch {
                exe_names,
                exe_paths,
                app_ids: Vec::new(),
            },
        });
    }

    TodayPolicyDocument {
        version: 1,
        default_failure_policy: FailurePolicy::FailClosed,
        rules,
    }
    .normalized()
}

fn augment_known_companion_paths(
    decision: &TrafficDecision,
    exe_names: &mut Vec<String>,
    exe_paths: &mut Vec<String>,
) {
    if *decision != TrafficDecision::Vpn {
        return;
    }
    if !contains_case_insensitive(exe_names, "Discord.exe") {
        return;
    }

    exe_paths.extend(discover_discord_updater_paths());
    exe_paths.extend(discover_discord_app_paths());
}

fn contains_case_insensitive(values: &[String], needle: &str) -> bool {
    values.iter().any(|value| value.eq_ignore_ascii_case(needle))
}

fn discover_discord_updater_paths() -> Vec<String> {
    let mut paths = Vec::new();
    let users_root = PathBuf::from(r"C:\Users");
    let candidates = ["Discord", "DiscordPTB", "DiscordCanary"];

    let Ok(entries) = fs::read_dir(&users_root) else {
        return paths;
    };

    for entry in entries.flatten() {
        let user_root = entry.path();
        if !user_root.is_dir() {
            continue;
        }

        for candidate in candidates {
            let updater_path = user_root
                .join("AppData")
                .join("Local")
                .join(candidate)
                .join("Update.exe");
            if updater_path.is_file() {
                paths.push(updater_path.to_string_lossy().into_owned());
            }
        }
    }

    paths
}

fn discover_discord_app_paths() -> Vec<String> {
    let mut paths = Vec::new();
    let users_root = PathBuf::from(r"C:\Users");
    let candidates = ["Discord", "DiscordPTB", "DiscordCanary"];

    let Ok(entries) = fs::read_dir(&users_root) else {
        return paths;
    };

    for entry in entries.flatten() {
        let user_root = entry.path();
        if !user_root.is_dir() {
            continue;
        }

        for candidate in candidates {
            let app_root = user_root.join("AppData").join("Local").join(candidate);
            let Ok(app_entries) = fs::read_dir(&app_root) else {
                continue;
            };

            for app_entry in app_entries.flatten() {
                let app_path = app_entry.path();
                let Some(file_name) = app_path.file_name().and_then(|value| value.to_str()) else {
                    continue;
                };
                if !app_path.is_dir() || !file_name.starts_with("app-") {
                    continue;
                }

                let discord_exe = app_path.join("Discord.exe");
                if discord_exe.is_file() {
                    paths.push(discord_exe.to_string_lossy().into_owned());
                }
            }
        }
    }

    paths
}

fn build_policy_mode_singbox_config(source: &Value) -> Result<Value, String> {
    let root = source
        .as_object()
        .ok_or_else(|| "legacy sing-box config must be a JSON object".to_string())?;
    let outbounds = root
        .get("outbounds")
        .and_then(Value::as_array)
        .cloned()
        .ok_or_else(|| "legacy sing-box config does not contain outbounds".to_string())?;
    let inbounds = root
        .get("inbounds")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let vpn_outbound = select_vpn_outbound_tag(&outbounds)
        .ok_or_else(|| "legacy sing-box config does not expose a VPN selector outbound".to_string())?;
    let direct_outbound = select_direct_outbound_tag(&outbounds).unwrap_or_else(|| "direct".to_string());

    let filtered_inbounds: Vec<Value> = inbounds
        .into_iter()
        .filter(|inbound| inbound.get("type").and_then(Value::as_str) != Some("tun"))
        .collect();

    let mut route = Map::new();
    route.insert(
        "auto_detect_interface".to_string(),
        source
            .get("route")
            .and_then(|value| value.get("auto_detect_interface"))
            .cloned()
            .unwrap_or(Value::Bool(true)),
    );
    if let Some(default_domain_resolver) = source
        .get("route")
        .and_then(|value| value.get("default_domain_resolver"))
        .cloned()
    {
        route.insert("default_domain_resolver".to_string(), default_domain_resolver);
    }
    route.insert("final".to_string(), Value::String(direct_outbound.clone()));
    route.insert(
        "rules".to_string(),
        Value::Array(build_policy_mode_route_rules(&filtered_inbounds, &vpn_outbound, &direct_outbound)),
    );

    let mut result = Map::new();
    result.insert(
        "log".to_string(),
        sanitize_policy_mode_log_config(
            root.get("log")
                .cloned()
                .unwrap_or_else(|| Value::Object(Map::new())),
        ),
    );
    if let Some(outbounds) = root.get("outbounds").cloned() {
        result.insert(
            "outbounds".to_string(),
            sanitize_policy_mode_outbounds(outbounds),
        );
    }
    if let Some(value) = root.get("experimental").cloned() {
        result.insert("experimental".to_string(), value);
    }

    if let Some(dns) = root.get("dns").cloned() {
        result.insert("dns".to_string(), sanitize_dns_config(dns));
    }

    result.insert("inbounds".to_string(), Value::Array(filtered_inbounds));
    result.insert("route".to_string(), Value::Object(route));

    Ok(Value::Object(result))
}

fn sanitize_dns_config(value: Value) -> Value {
    let Some(mut dns) = value.as_object().cloned() else {
        return value;
    };

    if let Some(rules) = dns.get("rules").and_then(Value::as_array) {
        let filtered: Vec<Value> = rules
            .iter()
            .filter(|rule| !contains_inbound(rule, "tun-in"))
            .cloned()
            .collect();
        dns.insert("rules".to_string(), Value::Array(filtered));
    }

    Value::Object(dns)
}

fn sanitize_policy_mode_log_config(value: Value) -> Value {
    let Some(mut log) = value.as_object().cloned() else {
        return value;
    };

    log.insert("disabled".to_string(), Value::Bool(false));
    if !log.contains_key("level") {
        log.insert("level".to_string(), Value::String("info".to_string()));
    }

    Value::Object(log)
}

fn sanitize_policy_mode_outbounds(value: Value) -> Value {
    let Some(outbounds) = value.as_array() else {
        return value;
    };

    Value::Array(
        outbounds
            .iter()
            .map(|outbound| outbound.clone())
            .collect(),
    )
}

fn build_policy_mode_route_rules(
    inbounds: &[Value],
    vpn_outbound: &str,
    direct_outbound: &str,
) -> Vec<Value> {
    let mut rules = Vec::new();

    rules.push(json_object([
        ("action", Value::String("reject".to_string())),
        ("ip_version", Value::Number(6u64.into())),
    ]));
    rules.push(json_object([
        (
            "action",
            Value::String("route".to_string()),
        ),
        (
            "ip_cidr",
            Value::Array(
                [
                    "192.168.0.0/16",
                    "10.0.0.0/8",
                    "172.16.0.0/12",
                    "169.254.0.0/16",
                ]
                .iter()
                .map(|value| Value::String((*value).to_string()))
                .collect(),
            ),
        ),
        ("outbound", Value::String(direct_outbound.to_string())),
    ]));

    for inbound_tag in ["socks-in", "http-in", "mixed-in"] {
        if has_inbound_tag(inbounds, inbound_tag) {
            rules.push(json_object([
                ("action", Value::String("route".to_string())),
                (
                    "inbound",
                    Value::Array(vec![Value::String(inbound_tag.to_string())]),
                ),
                ("outbound", Value::String(vpn_outbound.to_string())),
            ]));
        }
    }

    rules
}


fn has_inbound_tag(inbounds: &[Value], tag: &str) -> bool {
    inbounds.iter().any(|inbound| inbound.get("tag").and_then(Value::as_str) == Some(tag))
}

fn contains_inbound(rule: &Value, expected: &str) -> bool {
    rule.get("inbound")
        .and_then(Value::as_array)
        .is_some_and(|items| items.iter().any(|item| item.as_str() == Some(expected)))
}

fn select_vpn_outbound_tag(outbounds: &[Value]) -> Option<String> {
    for preferred in ["VPN_GATE", "VPN"] {
        if outbounds.iter().any(|outbound| outbound.get("tag").and_then(Value::as_str) == Some(preferred)) {
            return Some(preferred.to_string());
        }
    }

    outbounds.iter().find_map(|outbound| {
        let tag = outbound.get("tag").and_then(Value::as_str)?;
        if tag.eq_ignore_ascii_case("direct") || tag.eq_ignore_ascii_case("block") {
            return None;
        }
        Some(tag.to_string())
    })
}

fn select_direct_outbound_tag(outbounds: &[Value]) -> Option<String> {
    outbounds.iter().find_map(|outbound| {
        let tag = outbound.get("tag").and_then(Value::as_str)?;
        if tag.eq_ignore_ascii_case("direct") {
            return Some(tag.to_string());
        }
        None
    })
}

fn decision_from_outbound(outbound: &str) -> Option<TrafficDecision> {
    if outbound.eq_ignore_ascii_case("direct") {
        return Some(TrafficDecision::Direct);
    }
    if outbound.eq_ignore_ascii_case("block") {
        return Some(TrafficDecision::Block);
    }
    if outbound.eq_ignore_ascii_case("VPN") || outbound.eq_ignore_ascii_case("VPN_GATE") {
        return Some(TrafficDecision::Vpn);
    }
    None
}

fn decision_slug(decision: &TrafficDecision) -> &'static str {
    match decision {
        TrafficDecision::Vpn => "vpn",
        TrafficDecision::Direct => "direct",
        TrafficDecision::Block => "block",
    }
}

fn string_vec(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(|item| item.to_string())
                .collect()
        })
        .unwrap_or_default()
}

fn json_object<const N: usize>(entries: [(&str, Value); N]) -> Value {
    let mut object = Map::new();
    for (key, value) in entries {
        object.insert(key.to_string(), value);
    }
    Value::Object(object)
}

fn read_json_value(path: &PathBuf) -> Result<Value, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read legacy sing-box config {:?}: {e}", path))?;
    let normalized = raw.trim_start_matches('\u{feff}');
    serde_json::from_str(normalized)
        .map_err(|e| format!("failed to parse legacy sing-box config {:?}: {e}", path))
}

fn write_json_pretty<T: serde::Serialize>(path: &PathBuf, value: &T) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create directory {:?}: {e}", parent))?;
    }
    let payload = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    fs::write(path, format!("{payload}\n"))
        .map_err(|e| format!("failed to write generated file {:?}: {e}", path))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config() -> Value {
        serde_json::json!({
            "inbounds": [
                { "type": "http", "tag": "http-in", "listen": "127.0.0.1", "listen_port": 7890 },
                { "type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": 7891 },
                { "type": "tun", "tag": "tun-in", "address": ["172.19.0.1/30"] }
            ],
            "outbounds": [
                { "type": "vless", "tag": "proxy-main", "server": "example.com", "server_port": 443, "uuid": "00000000-0000-0000-0000-000000000000" },
                { "type": "direct", "tag": "direct" },
                { "type": "block", "tag": "block" },
                { "type": "selector", "tag": "VPN", "outbounds": ["proxy-main", "direct"], "default": "proxy-main" },
                { "type": "selector", "tag": "VPN_GATE", "outbounds": ["VPN", "block"], "default": "VPN" }
            ],
            "route": {
                "auto_detect_interface": true,
                "final": "direct",
                "rules": [
                    { "action": "hijack-dns", "inbound": ["tun-in"], "port": 53 },
                    { "action": "route", "outbound": "direct", "process_name": ["fdm.exe", "qbittorrent.exe"] },
                    { "action": "route", "outbound": "VPN_GATE", "process_name": ["Discord.exe", "Telegram.exe"] }
                ]
            },
            "dns": {
                "rules": [
                    { "action": "route", "inbound": ["tun-in"], "server": "dns_direct" },
                    { "action": "route", "domain_suffix": ["discordapp.com"], "server": "dns_primary" }
                ]
            }
        })
    }

    #[test]
    fn import_policy_extracts_process_rules() {
        let policy = import_policy_from_legacy_config(&sample_config());
        assert_eq!(policy.rules.len(), 2);
        assert_eq!(policy.rules[0].decision, TrafficDecision::Direct);
        assert_eq!(policy.rules[1].decision, TrafficDecision::Vpn);
        assert!(policy.rules[1]
            .match_config
            .exe_names
            .iter()
            .any(|item| item == "Discord.exe"));
    }

    #[test]
    fn discord_vpn_rule_discovers_updater_path() {
        let users_root = PathBuf::from(r"C:\Users");
        let test_root = users_root.join("TodayClientLegacyBridgeTest");
        let updater_path = test_root
            .join("AppData")
            .join("Local")
            .join("Discord")
            .join("Update.exe");

        if let Some(parent) = updater_path.parent() {
            fs::create_dir_all(parent).expect("create updater dir");
        }
        fs::write(&updater_path, b"test").expect("write updater");

        let policy = import_policy_from_legacy_config(&sample_config());
        let vpn_rule = policy
            .rules
            .iter()
            .find(|rule| rule.id == "legacy-route-3-vpn")
            .expect("vpn rule");
        assert!(vpn_rule
            .match_config
            .exe_paths
            .iter()
            .any(|path| path.eq_ignore_ascii_case(&updater_path.to_string_lossy())));

        let _ = fs::remove_file(&updater_path);
        let _ = fs::remove_dir_all(&test_root);
    }

    #[test]
    fn discord_vpn_rule_discovers_installed_discord_app_path() {
        let users_root = PathBuf::from(r"C:\Users");
        let test_root = users_root.join("TodayClientLegacyBridgeAppPathTest");
        let discord_path = test_root
            .join("AppData")
            .join("Local")
            .join("Discord")
            .join("app-9.9.9")
            .join("Discord.exe");

        if let Some(parent) = discord_path.parent() {
            fs::create_dir_all(parent).expect("create app dir");
        }
        fs::write(&discord_path, b"test").expect("write discord app");

        let policy = import_policy_from_legacy_config(&sample_config());
        let vpn_rule = policy
            .rules
            .iter()
            .find(|rule| rule.id == "legacy-route-3-vpn")
            .expect("vpn rule");
        assert!(vpn_rule
            .match_config
            .exe_paths
            .iter()
            .any(|path| path.eq_ignore_ascii_case(&discord_path.to_string_lossy())));

        let _ = fs::remove_file(&discord_path);
        let _ = fs::remove_dir_all(&test_root);
    }

    #[test]
    fn generated_policy_mode_config_removes_tun_and_routes_socks_to_vpn() {
        let generated = build_policy_mode_singbox_config(&sample_config()).expect("generated");
        let inbounds = generated
            .get("inbounds")
            .and_then(Value::as_array)
            .expect("inbounds");
        assert!(inbounds
            .iter()
            .all(|inbound| inbound.get("type").and_then(Value::as_str) != Some("tun")));

        let route_rules = generated
            .get("route")
            .and_then(|value| value.get("rules"))
            .and_then(Value::as_array)
            .expect("route rules");
        assert!(route_rules.iter().any(|rule| {
            rule.get("outbound").and_then(Value::as_str) == Some("VPN_GATE")
                && contains_inbound(rule, "socks-in")
        }));

        let dns_rules = generated
            .get("dns")
            .and_then(|value| value.get("rules"))
            .and_then(Value::as_array)
            .expect("dns rules");
        assert!(dns_rules.iter().all(|rule| !contains_inbound(rule, "tun-in")));

        let log = generated.get("log").and_then(Value::as_object).expect("log");
        assert_eq!(log.get("disabled").and_then(Value::as_bool), Some(false));

        let outbounds = generated
            .get("outbounds")
            .and_then(Value::as_array)
            .expect("outbounds");
        let vpn = outbounds
            .iter()
            .find(|outbound| outbound.get("type").and_then(Value::as_str) == Some("vless"))
            .and_then(Value::as_object)
            .expect("vless outbound");
        assert_eq!(vpn.get("packet_encoding"), None);
    }
}
