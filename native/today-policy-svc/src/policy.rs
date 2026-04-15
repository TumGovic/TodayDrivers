use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FailurePolicy {
    FailOpen,
    FailClosed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TrafficDecision {
    Vpn,
    Direct,
    Block,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TrafficClass {
    Interactive,
    VpnBulk,
    DirectBulk,
    Background,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DnsMode {
    Inherit,
    RemoteResolve,
    LocalResolve,
    ForceVpnDns,
    ForceSystemDns,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct PolicyMatch {
    #[serde(default)]
    pub exe_names: Vec<String>,
    #[serde(default)]
    pub exe_paths: Vec<String>,
    #[serde(default)]
    pub app_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyRule {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub enabled: bool,
    pub decision: TrafficDecision,
    pub traffic_class: TrafficClass,
    pub failure_policy: FailurePolicy,
    pub dns_mode: DnsMode,
    pub priority: u32,
    #[serde(rename = "match")]
    pub match_config: PolicyMatch,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TodayPolicyDocument {
    pub version: u8,
    pub default_failure_policy: FailurePolicy,
    #[serde(default)]
    pub rules: Vec<PolicyRule>,
}

impl Default for TodayPolicyDocument {
    fn default() -> Self {
        Self {
            version: 1,
            default_failure_policy: FailurePolicy::FailClosed,
            rules: vec![],
        }
    }
}

impl TodayPolicyDocument {
    pub fn normalized(mut self) -> Self {
        self.rules.sort_by(|left, right| {
            left.priority
                .cmp(&right.priority)
                .then_with(|| left.name.cmp(&right.name))
                .then_with(|| left.id.cmp(&right.id))
        });

        for rule in &mut self.rules {
            dedup_keep_order(&mut rule.match_config.exe_names);
            dedup_keep_order(&mut rule.match_config.exe_paths);
            dedup_keep_order(&mut rule.match_config.app_ids);
        }

        self
    }
}

pub fn bootstrap_policy_document() -> TodayPolicyDocument {
    TodayPolicyDocument {
        version: 1,
        default_failure_policy: FailurePolicy::FailClosed,
        rules: vec![
            PolicyRule {
                id: "browser-vpn".to_string(),
                name: "Browser over VPN".to_string(),
                description: "Interactive browser traffic should prefer the VPN path."
                    .to_string(),
                enabled: true,
                decision: TrafficDecision::Vpn,
                traffic_class: TrafficClass::Interactive,
                failure_policy: FailurePolicy::FailClosed,
                dns_mode: DnsMode::ForceVpnDns,
                priority: 100,
                match_config: PolicyMatch {
                    exe_names: vec![
                        "browser.exe".to_string(),
                        "chrome.exe".to_string(),
                        "msedge.exe".to_string(),
                    ],
                    exe_paths: vec![],
                    app_ids: vec![],
                },
            },
            PolicyRule {
                id: "torrent-direct".to_string(),
                name: "Torrent direct".to_string(),
                description: "Bulk direct traffic should bypass the VPN redirect path."
                    .to_string(),
                enabled: true,
                decision: TrafficDecision::Direct,
                traffic_class: TrafficClass::DirectBulk,
                failure_policy: FailurePolicy::FailOpen,
                dns_mode: DnsMode::ForceSystemDns,
                priority: 200,
                match_config: PolicyMatch {
                    exe_names: vec!["qbittorrent.exe".to_string(), "fdm.exe".to_string()],
                    exe_paths: vec![],
                    app_ids: vec![],
                },
            },
            PolicyRule {
                id: "block-telemetry".to_string(),
                name: "Block telemetry helper".to_string(),
                description: "Example of a hard block rule.".to_string(),
                enabled: true,
                decision: TrafficDecision::Block,
                traffic_class: TrafficClass::Background,
                failure_policy: FailurePolicy::FailClosed,
                dns_mode: DnsMode::Inherit,
                priority: 300,
                match_config: PolicyMatch {
                    exe_names: vec![],
                    exe_paths: vec![r"C:\Program Files\Example\telemetry.exe".to_string()],
                    app_ids: vec![],
                },
            },
        ],
    }
    .normalized()
}

fn dedup_keep_order(values: &mut Vec<String>) {
    let mut seen: Vec<String> = Vec::new();
    values.retain(|value| {
        if seen.iter().any(|item| item.eq_ignore_ascii_case(value)) {
            return false;
        }
        seen.push(value.clone());
        true
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_policy_sorts_and_dedups_matchers() {
        let doc = TodayPolicyDocument {
            version: 1,
            default_failure_policy: FailurePolicy::FailClosed,
            rules: vec![
                PolicyRule {
                    id: "b".into(),
                    name: "Later".into(),
                    description: String::new(),
                    enabled: true,
                    decision: TrafficDecision::Direct,
                    traffic_class: TrafficClass::DirectBulk,
                    failure_policy: FailurePolicy::FailOpen,
                    dns_mode: DnsMode::Inherit,
                    priority: 20,
                    match_config: PolicyMatch {
                        exe_names: vec!["qbittorrent.exe".into(), "QBittorrent.exe".into()],
                        exe_paths: vec![],
                        app_ids: vec![],
                    },
                },
                PolicyRule {
                    id: "a".into(),
                    name: "First".into(),
                    description: String::new(),
                    enabled: true,
                    decision: TrafficDecision::Vpn,
                    traffic_class: TrafficClass::Interactive,
                    failure_policy: FailurePolicy::FailClosed,
                    dns_mode: DnsMode::ForceVpnDns,
                    priority: 10,
                    match_config: PolicyMatch::default(),
                },
            ],
        }
        .normalized();

        assert_eq!(doc.rules[0].id, "a");
        assert_eq!(doc.rules[1].match_config.exe_names.len(), 1);
        assert_eq!(doc.rules[1].match_config.exe_names[0], "qbittorrent.exe");
    }

    #[test]
    fn bootstrap_policy_contains_expected_rules() {
        let doc = bootstrap_policy_document();
        assert_eq!(doc.version, 1);
        assert_eq!(doc.rules.len(), 3);
        assert_eq!(doc.rules[0].id, "browser-vpn");
    }
}
