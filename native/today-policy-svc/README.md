# TodayPolicySvc

Purpose:
- host the control-plane for policy mode
- own policy persistence and normalization
- later program WFP provider/sublayer/filter state
- supervise `today-redir` as the local redirect proxy
- later supervise `sing-box`

Current state:
- can load a policy document from disk
- exposes a transport-agnostic JSON IPC contract
- exposes a real Windows named-pipe transport
- owns `today-redir` config/log paths under `C:\ProgramData\TodayClient`
- starts and stops `today-redir` in SCM service mode
- supports explicit `today-redir` lifecycle commands over IPC: `start`, `stop`, `restart`, `reload-config`
- supports explicit `today-redir` config commands over IPC: `get_redir_config`, `apply_redir_config`
- provides `status`, `print-paths`, `serve-stdio`, `serve-pipe`, `pipe-status`, and `write-default-policy`
- supports `service-run` for SCM-managed service mode
- imports legacy process rules from `C:\ProgramData\TodayClient\config.json` into `policy.json`
- generates a separate `C:\ProgramData\TodayClient\config.policy-mode.json` for service-owned `sing-box` without `tun-in`
- exposes driver health rich enough to debug UDP flow tracking (`active_udp_flows`, `udp_flow_track_count`, `udp_flow_lookup_count`, `udp_flow_lookup_hit_count`)

Near-term milestones:
1. manual live verification of UDP policy-mode flows
2. service install/start/stop hardening
3. diagnostics and structured logs
4. GUI integration

Current local smoke commands:
- `cargo run --manifest-path native/today-policy-svc/Cargo.toml -- status`
- `cargo run --manifest-path native/today-policy-svc/Cargo.toml -- write-default-policy`
- `echo {"type":"get_status"} | cargo run --manifest-path native/today-policy-svc/Cargo.toml -- serve-stdio`
- `cargo run --manifest-path native/today-policy-svc/Cargo.toml -- serve-pipe`
- `cargo run --manifest-path native/today-policy-svc/Cargo.toml -- pipe-status`
- `cargo run --manifest-path native/today-policy-svc/Cargo.toml -- pipe-get-redir-config`
- `cargo run --manifest-path native/today-policy-svc/Cargo.toml -- pipe-apply-redir-config --config-listen 127.0.0.1:19100 --config-default-socks5 127.0.0.1:7891`
- `cargo run --manifest-path native/today-policy-svc/Cargo.toml -- pipe-start-redir`
- `cargo run --manifest-path native/today-policy-svc/Cargo.toml -- pipe-stop-redir`
- `cargo run --manifest-path native/today-policy-svc/Cargo.toml -- pipe-restart-redir`
- `cargo run --manifest-path native/today-policy-svc/Cargo.toml -- pipe-reload-redir-config`

Dev service lifecycle:
- `powershell -ExecutionPolicy Bypass -File scripts/packaging/Invoke-PolicyService.ps1 -Action install`
- `powershell -ExecutionPolicy Bypass -File scripts/packaging/Invoke-PolicyService.ps1 -Action start`
- `powershell -ExecutionPolicy Bypass -File scripts/packaging/Invoke-PolicyService.ps1 -Action status`
- `powershell -ExecutionPolicy Bypass -File scripts/packaging/Invoke-PolicyService.ps1 -Action pipe-status`
- `powershell -ExecutionPolicy Bypass -File scripts/packaging/Invoke-PolicyService.ps1 -Action pipe-get-redir-config`
- `powershell -ExecutionPolicy Bypass -File scripts/packaging/Invoke-PolicyService.ps1 -Action pipe-apply-redir-config -ConfigListen 127.0.0.1:19100 -ConfigDefaultSocks5 127.0.0.1:7891`
- `powershell -ExecutionPolicy Bypass -File scripts/packaging/Invoke-PolicyService.ps1 -Action pipe-stop-redir`
- `powershell -ExecutionPolicy Bypass -File scripts/packaging/Invoke-PolicyService.ps1 -Action pipe-start-redir`
- `powershell -ExecutionPolicy Bypass -File scripts/packaging/Invoke-PolicyService.ps1 -Action pipe-restart-redir`
- `powershell -ExecutionPolicy Bypass -File scripts/packaging/Invoke-PolicyService.ps1 -Action pipe-reload-redir`
- `powershell -ExecutionPolicy Bypass -File scripts/packaging/Invoke-PolicyService.ps1 -Action stop`
- `powershell -ExecutionPolicy Bypass -File scripts/packaging/Invoke-PolicyService.ps1 -Action remove`
